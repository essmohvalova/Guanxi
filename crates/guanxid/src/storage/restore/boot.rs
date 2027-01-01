//! Durable boot-attempt marker, bounded retries, explicit confirmation, and fail-closed modes.

use std::path::Path;

use super::super::{StorageError, StorageTx};
use super::schema::{self, PersistedState};
use super::types::{
    fail, BootDecision, BootPhase, BuildKind, RestoreMode, RestoreState, TrustedChannel,
    TrustedRecoveryAuthority, MAX_BOOT_ATTEMPTS,
};
use super::verify;

fn reason_code(err: &StorageError) -> &'static str {
    match err {
        StorageError::TransactionFailed(msg) => match msg.strip_prefix("restore:") {
            Some("build_not_found") => "build_not_found",
            Some("unpinned_build") => "unpinned_build",
            Some("digest_mismatch") => "digest_mismatch",
            Some("envelope_digest_mismatch") => "envelope_digest_mismatch",
            Some("metadata_version_mismatch") => "metadata_version_mismatch",
            Some("revoked_build") => "revoked_build",
            Some("banned_plugin") => "banned_plugin",
            Some("artifact_missing") => "artifact_missing",
            Some("artifact_corrupt") => "artifact_corrupt",
            Some("artifact_content_mismatch") => "artifact_content_mismatch",
            Some("artifact_metadata_mismatch") => "artifact_metadata_mismatch",
            Some("incomplete_artifacts") => "incomplete_artifacts",
            Some("incompatible_contract") => "incompatible_contract",
            Some("incompatible_schema") => "incompatible_schema",
            _ => "verification_failed",
        },
        StorageError::IntegrityCheckFailed { .. } => "integrity_check_failed",
        StorageError::Database { .. } => "database_error",
        StorageError::Io(_) => "io_error",
        StorageError::ProfileMismatch => "profile_mismatch",
        StorageError::IncompatibleSchema { .. } => "schema_mismatch",
        StorageError::ForeignFile(_) => "foreign_file",
        StorageError::CodecUnavailable => "codec_unavailable",
        _ => "verification_failed",
    }
}

fn checked_epoch_bump(state: &PersistedState) -> Option<u64> {
    let next = state.generation_epoch.checked_add(1)?;
    (next <= i64::MAX as u64).then_some(next)
}

fn checked_sequence_bump(state: &PersistedState) -> Option<u64> {
    let next = state.attempt_sequence.checked_add(1)?;
    (next <= i64::MAX as u64).then_some(next)
}

fn enter_protected(
    tx: &mut StorageTx<'_>,
    state: PersistedState,
    index_metadata_version: u64,
    reason: &str,
    failures: u32,
) -> Result<BootDecision, StorageError> {
    let (new_epoch, reason_stored) = if state.mode == RestoreMode::Protected {
        (state.generation_epoch, reason.to_owned())
    } else {
        match checked_epoch_bump(&state) {
            Some(epoch) => (epoch, reason.to_owned()),
            None => (state.generation_epoch, format!("{reason}+epoch_overflow")),
        }
    };
    let next = PersistedState {
        profile_id: state.profile_id.clone(),
        owner_user_id: state.owner_user_id.clone(),
        schema_version: state.schema_version,
        index_metadata_version: state.index_metadata_version.max(index_metadata_version),
        active_generation_id: state.active_generation_id.clone(),
        verified_generation_id: state.verified_generation_id.clone(),
        builtin_safe_generation_id: state.builtin_safe_generation_id.clone(),
        generation_epoch: new_epoch,
        mode: RestoreMode::Protected,
        admission_open: false,
        attempt_sequence: state.attempt_sequence,
        attempt_generation_id: state.active_generation_id,
        attempt_epoch: new_epoch,
        boot_phase: BootPhase::Idle,
        consecutive_failures: failures.min(MAX_BOOT_ATTEMPTS),
        last_reason: Some(reason_stored),
    };
    schema::write_state(tx, &next)?;
    Ok(BootDecision {
        mode: RestoreMode::Protected,
        generation_epoch: new_epoch,
        attempt_epoch: new_epoch,
        attempt_sequence: next.attempt_sequence,
        admission_open: false,
        generation: None,
    })
}

fn enter_safe_or_protected(
    tx: &mut StorageTx<'_>,
    state: PersistedState,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
    reason: &str,
    failures: u32,
) -> Result<BootDecision, StorageError> {
    let safe_id = state.builtin_safe_generation_id.clone();
    if safe_id == state.active_generation_id {
        return enter_protected(
            tx,
            state,
            authority.index_metadata_version(),
            reason,
            failures,
        );
    }
    let safe_verified = match verify::verify_stored_build(
        tx,
        &state.profile_id,
        &safe_id,
        state.schema_version,
        root,
        authority,
    ) {
        Ok(verified) => verified,
        Err(err) => {
            let combined = format!("{reason}+safe_unavailable+{}", reason_code(&err));
            return enter_protected(
                tx,
                state,
                authority.index_metadata_version(),
                &combined,
                failures,
            );
        }
    };
    if safe_verified.row.build_kind != BuildKind::BuiltinSafe {
        return enter_protected(
            tx,
            state,
            authority.index_metadata_version(),
            "builtin_safe_invalid_kind",
            failures,
        );
    }
    let Some(new_epoch) = checked_epoch_bump(&state) else {
        return enter_protected(
            tx,
            state,
            authority.index_metadata_version(),
            "epoch_overflow",
            failures,
        );
    };
    let Some(new_sequence) = checked_sequence_bump(&state) else {
        return enter_protected(
            tx,
            state,
            authority.index_metadata_version(),
            "attempt_overflow",
            failures,
        );
    };
    let next = PersistedState {
        profile_id: state.profile_id.clone(),
        owner_user_id: state.owner_user_id.clone(),
        schema_version: state.schema_version,
        index_metadata_version: state
            .index_metadata_version
            .max(authority.index_metadata_version()),
        active_generation_id: safe_id.clone(),
        verified_generation_id: state.verified_generation_id.clone(),
        builtin_safe_generation_id: state.builtin_safe_generation_id.clone(),
        generation_epoch: new_epoch,
        mode: RestoreMode::SafeMode,
        admission_open: false,
        attempt_sequence: new_sequence,
        attempt_generation_id: safe_id,
        attempt_epoch: new_epoch,
        boot_phase: BootPhase::Started,
        consecutive_failures: 0,
        last_reason: Some(format!("{reason}+safe_mode")),
    };
    schema::write_state(tx, &next)?;
    let generation = safe_verified.into_verified_generation(new_epoch);
    Ok(BootDecision {
        mode: RestoreMode::SafeMode,
        generation_epoch: new_epoch,
        attempt_epoch: new_epoch,
        attempt_sequence: new_sequence,
        admission_open: false,
        generation: Some(generation),
    })
}

/// Starts a durable boot attempt before loading the selected generation.
///
/// Must be called on every process open and committed by the outer owner before any content is
/// loaded. Admission stays closed until [`confirm_boot_tx`] succeeds for this attempt.
pub fn boot_begin_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<BootDecision, StorageError> {
    let state = schema::load_state(tx, channel)?;
    if authority.index_metadata_version() < state.index_metadata_version {
        return enter_protected(
            tx,
            state,
            authority.index_metadata_version(),
            "metadata_rollback",
            0,
        );
    }
    if state.mode == RestoreMode::Protected {
        if authority.index_metadata_version() > state.index_metadata_version {
            schema::update_index_version(
                tx,
                &state.profile_id,
                authority.index_metadata_version(),
            )?;
        }
        return Ok(BootDecision {
            mode: RestoreMode::Protected,
            generation_epoch: state.generation_epoch,
            attempt_epoch: state.generation_epoch,
            attempt_sequence: state.attempt_sequence,
            admission_open: false,
            generation: None,
        });
    }

    let previous_started = state.boot_phase == BootPhase::Started;
    let failures = if previous_started {
        state.consecutive_failures.saturating_add(1)
    } else {
        0
    };
    if previous_started && failures >= MAX_BOOT_ATTEMPTS {
        return enter_safe_or_protected(
            tx,
            state,
            root,
            authority,
            "boot_retry_exhausted",
            failures,
        );
    }

    let verified = match verify::verify_stored_build(
        tx,
        &state.profile_id,
        &state.active_generation_id,
        state.schema_version,
        root,
        authority,
    ) {
        Ok(verified) => verified,
        Err(err) => {
            return enter_safe_or_protected(
                tx,
                state,
                root,
                authority,
                reason_code(&err),
                failures,
            );
        }
    };
    let active_kind = verified.row.build_kind;
    if state.mode == RestoreMode::SafeMode && active_kind != BuildKind::BuiltinSafe {
        return enter_safe_or_protected(
            tx,
            state,
            root,
            authority,
            "safe_mode_kind_mismatch",
            failures,
        );
    }
    let Some(new_sequence) = checked_sequence_bump(&state) else {
        return enter_protected(
            tx,
            state,
            authority.index_metadata_version(),
            "attempt_overflow",
            failures,
        );
    };
    let attempt_mode = if active_kind == BuildKind::BuiltinSafe {
        RestoreMode::SafeMode
    } else {
        RestoreMode::Active
    };
    let next = PersistedState {
        profile_id: state.profile_id.clone(),
        owner_user_id: state.owner_user_id.clone(),
        schema_version: state.schema_version,
        index_metadata_version: state
            .index_metadata_version
            .max(authority.index_metadata_version()),
        active_generation_id: state.active_generation_id.clone(),
        verified_generation_id: state.verified_generation_id.clone(),
        builtin_safe_generation_id: state.builtin_safe_generation_id.clone(),
        generation_epoch: state.generation_epoch,
        mode: attempt_mode,
        admission_open: false,
        attempt_sequence: new_sequence,
        attempt_generation_id: state.active_generation_id.clone(),
        attempt_epoch: state.generation_epoch,
        boot_phase: BootPhase::Started,
        consecutive_failures: failures,
        last_reason: previous_started.then(|| "prior_boot_unconfirmed".to_owned()),
    };
    schema::write_state(tx, &next)?;
    let generation = verified.into_verified_generation(state.generation_epoch);
    Ok(BootDecision {
        mode: attempt_mode,
        generation_epoch: state.generation_epoch,
        attempt_epoch: state.generation_epoch,
        attempt_sequence: new_sequence,
        admission_open: false,
        generation: Some(generation),
    })
}

/// Explicitly confirms successful start for the current durable attempt and generation.
pub fn confirm_boot_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    generation_id: &str,
    attempt_epoch: u64,
    attempt_sequence: u64,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError> {
    let state = schema::load_state(tx, channel)?;
    if state.mode == RestoreMode::Protected {
        return Err(fail("protected_mode"));
    }
    if state.boot_phase != BootPhase::Started {
        return Err(fail("boot_not_started"));
    }
    if state.attempt_generation_id.as_str() != generation_id
        || state.attempt_epoch != attempt_epoch
        || state.generation_epoch != attempt_epoch
        || state.active_generation_id.as_str() != generation_id
        || state.attempt_sequence != attempt_sequence
    {
        return Err(fail("boot_attempt_mismatch"));
    }
    if authority.index_metadata_version() < state.index_metadata_version {
        return Err(fail("metadata_rollback"));
    }
    let verified = verify::verify_stored_build(
        tx,
        &state.profile_id,
        &state.active_generation_id,
        state.schema_version,
        root,
        authority,
    )?;
    let kind_matches_mode = matches!(
        (state.mode, verified.row.build_kind),
        (RestoreMode::Active, BuildKind::UserBuild)
            | (RestoreMode::SafeMode, BuildKind::BuiltinSafe)
    );
    if !kind_matches_mode {
        return Err(fail("state_corrupt"));
    }
    let next = PersistedState {
        profile_id: state.profile_id.clone(),
        owner_user_id: state.owner_user_id.clone(),
        schema_version: state.schema_version,
        index_metadata_version: state
            .index_metadata_version
            .max(authority.index_metadata_version()),
        active_generation_id: state.active_generation_id.clone(),
        verified_generation_id: state.active_generation_id.clone(),
        builtin_safe_generation_id: state.builtin_safe_generation_id.clone(),
        generation_epoch: state.generation_epoch,
        mode: state.mode,
        admission_open: true,
        attempt_sequence: state.attempt_sequence,
        attempt_generation_id: state.attempt_generation_id.clone(),
        attempt_epoch: state.attempt_epoch,
        boot_phase: BootPhase::Confirmed,
        consecutive_failures: 0,
        last_reason: None,
    };
    schema::write_state(tx, &next)?;
    let persisted = schema::load_state(tx, channel)?;
    Ok(persisted.into_public())
}
