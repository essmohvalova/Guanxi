//! Transaction-bound lifecycle operations: init, prepare, CAS switch, state, epoch check, load.

use std::path::Path;

use super::super::{StorageError, StorageTx};
use super::schema::{self, PersistedState};
use super::store;
use super::types::{
    fail, safe_generation_id, BootPhase, BuildEnvelope, BuildKind, PreparedBuild,
    PreparedGeneration, RestoreMode, RestoreState, SwitchRequest, TrustedChannel,
    TrustedRecoveryAuthority, VerifiedGeneration,
};
use super::verify;

fn canonical_envelope_json(envelope: &BuildEnvelope) -> Result<String, StorageError> {
    let bytes = verify::canonical_envelope_bytes(envelope)?;
    String::from_utf8(bytes).map_err(|_| fail("canonical_envelope"))
}

/// Initializes the `restore_` tables and registers the built-in safe generation.
///
/// The database starts in safe mode with closed admission and epoch `1`; a subsequent
/// [`super::boot_begin_tx`] / [`super::confirm_boot_tx`] cycle is required before admission.
pub fn init_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    builtin_safe: &PreparedBuild,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError> {
    let meta = schema::verify_storage_meta(tx, channel)?;
    if schema::table_exists(tx, "restore_meta")? {
        return Err(fail("already_initialized"));
    }
    if builtin_safe.envelope.build_kind != BuildKind::BuiltinSafe {
        return Err(fail("builtin_safe_required"));
    }
    let envelope_sha256 = verify::verify_candidate(
        &meta.profile_id,
        &builtin_safe.envelope,
        &builtin_safe.digest_sha256,
        authority,
        meta.schema_version,
    )?;
    let artifacts =
        verify::validate_prepared_artifacts(&builtin_safe.envelope, &builtin_safe.artifacts)?;
    let envelope_json = canonical_envelope_json(&builtin_safe.envelope)?;
    schema::create_tables(tx)?;
    let published = store::publish_generation(root, &meta.profile_id, &builtin_safe.artifacts)?;
    if published != artifacts {
        return Err(fail("artifact_publish_mismatch"));
    }
    schema::insert_build(
        tx,
        &meta.profile_id,
        builtin_safe,
        &envelope_json,
        &envelope_sha256,
        &artifacts,
    )?;
    schema::insert_initial_state(
        tx,
        &meta.profile_id,
        channel.actor_user_id(),
        meta.schema_version,
        authority.index_metadata_version(),
        &builtin_safe.envelope.generation_id,
    )?;
    let state = schema::load_state(tx, channel)?;
    Ok(state.into_public())
}

/// Publishes and registers an immutable generation without changing active/verified pointers.
pub fn prepare_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    build: &PreparedBuild,
    authority: &TrustedRecoveryAuthority,
) -> Result<PreparedGeneration, StorageError> {
    let state = schema::load_state(tx, channel)?;
    if authority.index_metadata_version() < state.index_metadata_version {
        return Err(fail("metadata_rollback"));
    }
    let envelope_sha256 = verify::verify_candidate(
        &state.profile_id,
        &build.envelope,
        &build.digest_sha256,
        authority,
        state.schema_version,
    )?;
    let artifacts = verify::validate_prepared_artifacts(&build.envelope, &build.artifacts)?;
    let envelope_json = canonical_envelope_json(&build.envelope)?;
    let generation_id = build.envelope.generation_id.clone();

    if schema::build_exists(tx, &state.profile_id, &generation_id)? {
        let existing = verify::verify_stored_build(
            tx,
            &state.profile_id,
            &generation_id,
            state.schema_version,
            root,
            authority,
        )?;
        if existing.row.digest_sha256 != build.digest_sha256
            || existing.envelope_json != envelope_json
            || existing.artifacts != build.artifacts
        {
            return Err(fail("build_generation_conflict"));
        }
        if authority.index_metadata_version() > state.index_metadata_version {
            schema::update_index_version(
                tx,
                &state.profile_id,
                authority.index_metadata_version(),
            )?;
        }
        return Ok(PreparedGeneration {
            generation_id,
            digest_sha256: build.digest_sha256.clone(),
            envelope_sha256,
            artifacts,
        });
    }

    let published = store::publish_generation(root, &state.profile_id, &build.artifacts)?;
    if published != artifacts {
        return Err(fail("artifact_publish_mismatch"));
    }
    schema::insert_build(
        tx,
        &state.profile_id,
        build,
        &envelope_json,
        &envelope_sha256,
        &artifacts,
    )?;
    if authority.index_metadata_version() > state.index_metadata_version {
        schema::update_index_version(tx, &state.profile_id, authority.index_metadata_version())?;
    }
    Ok(PreparedGeneration {
        generation_id,
        digest_sha256: build.digest_sha256.clone(),
        envelope_sha256,
        artifacts,
    })
}

/// Atomically switches the active generation using the full CAS tuple and bumps the epoch.
///
/// `verified_generation_id` is preserved until a subsequent confirmed boot marks the new active
/// generation as verified. Admission is closed until that confirmation.
pub fn switch_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    request: &SwitchRequest,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError> {
    switch_tx_with_build(tx, channel, root, request, authority).map(|(state, _, _)| state)
}

pub(super) fn switch_tx_with_build(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    request: &SwitchRequest,
    authority: &TrustedRecoveryAuthority,
) -> Result<(RestoreState, String, String), StorageError> {
    let state = schema::load_state(tx, channel)?;
    if authority.index_metadata_version() < state.index_metadata_version {
        return Err(fail("metadata_rollback"));
    }
    if request.expected_epoch != state.generation_epoch
        || request.expected_generation_id.as_str() != state.active_generation_id.as_str()
    {
        return Err(fail("fencing_conflict"));
    }
    if !safe_generation_id(&request.target_generation_id) {
        return Err(fail("build_not_found"));
    }
    let verified = verify::verify_stored_build(
        tx,
        &state.profile_id,
        &request.target_generation_id,
        state.schema_version,
        root,
        authority,
    )?;
    let new_epoch = state
        .generation_epoch
        .checked_add(1)
        .ok_or_else(|| fail("epoch_overflow"))?;
    schema::checked_i64(new_epoch, "epoch_overflow")?;
    let next_mode = if verified.row.build_kind == BuildKind::BuiltinSafe {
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
        active_generation_id: request.target_generation_id.clone(),
        verified_generation_id: state.verified_generation_id.clone(),
        builtin_safe_generation_id: state.builtin_safe_generation_id.clone(),
        generation_epoch: new_epoch,
        mode: next_mode,
        admission_open: false,
        attempt_sequence: state.attempt_sequence,
        attempt_generation_id: request.target_generation_id.clone(),
        attempt_epoch: new_epoch,
        boot_phase: BootPhase::Idle,
        consecutive_failures: 0,
        last_reason: None,
    };
    schema::write_state(tx, &next)?;
    let persisted = schema::load_state(tx, channel)?;
    Ok((
        persisted.into_public(),
        verified.row.digest_sha256,
        verified.row.envelope_sha256,
    ))
}

/// Returns the current persisted restore state after strict profile/owner/schema verification.
pub fn state_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
) -> Result<RestoreState, StorageError> {
    let state = schema::load_state(tx, channel)?;
    Ok(state.into_public())
}

/// Admission-point epoch check. Rejects old epochs, old generations, closed admission, and
/// protected mode; the caller still combines the result with external `emergency_block`.
pub fn check_epoch_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    expected_generation_id: &str,
    expected_epoch: u64,
) -> Result<(), StorageError> {
    let state = schema::load_state(tx, channel)?;
    if state.mode == RestoreMode::Protected {
        return Err(fail("protected_mode"));
    }
    if !state.admission_open || state.boot_phase != BootPhase::Confirmed {
        return Err(fail("admission_closed"));
    }
    if expected_epoch != state.generation_epoch
        || expected_generation_id != state.active_generation_id.as_str()
    {
        return Err(fail("fencing_conflict"));
    }
    Ok(())
}

/// Verifies the confirmed active generation files again and returns owned verified bytes.
pub fn load_confirmed_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<VerifiedGeneration, StorageError> {
    let state = schema::load_state(tx, channel)?;
    if state.mode == RestoreMode::Protected {
        return Err(fail("protected_mode"));
    }
    if !state.admission_open || state.boot_phase != BootPhase::Confirmed {
        return Err(fail("admission_closed"));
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
    if authority.index_metadata_version() > state.index_metadata_version {
        schema::update_index_version(tx, &state.profile_id, authority.index_metadata_version())?;
    }
    Ok(verified.into_verified_generation(state.generation_epoch))
}
