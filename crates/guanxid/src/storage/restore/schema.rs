//! SQL schema, persistence mapping, and strict `main._guanxi_storage_meta` checks.
//!
//! Every table owned by this module has the `restore_` prefix. No statement starts a transaction,
//! changes PRAGMA state, touches `_guanxi_storage_meta`, or mutates unrelated profile tables.

use std::collections::BTreeMap;

use guanxi_contract::is_lower_sha256_hex;

use super::super::{SqlRow, SqlValue, StorageError, StorageTx};
use super::types::{
    fail, safe_generation_id, ArtifactDigest, ArtifactPart, BootPhase, BuildKind, PreparedBuild,
    RestoreMode, RestoreState, TrustedChannel, MAX_ARTIFACT_BYTES, MAX_BOOT_ATTEMPTS,
};

const META_TABLE: &str = "restore_meta";
const BOOT_TABLE: &str = "restore_boot";
const JOURNAL_TABLE: &str = "restore_journal";

#[derive(Debug, Clone)]
pub(super) struct JournalRow<'a> {
    pub journal_seq: u64,
    pub profile_id: &'a str,
    pub owner_user_id: &'a str,
    pub operation_key: &'a str,
    pub previous_generation_id: &'a str,
    pub previous_epoch: u64,
    pub target_generation_id: &'a str,
    pub new_epoch: u64,
    pub target_digest_sha256: &'a str,
    pub target_envelope_sha256: &'a str,
    pub index_metadata_version: u64,
    pub authority_revision: u64,
    pub outbox_event_id: &'a str,
}

#[derive(Debug, Clone)]
pub(super) struct StorageMeta {
    pub profile_id: String,
    pub schema_version: u32,
}

#[derive(Debug, Clone)]
pub(super) struct PersistedState {
    pub profile_id: String,
    pub owner_user_id: String,
    pub schema_version: u32,
    pub index_metadata_version: u64,
    pub active_generation_id: String,
    pub verified_generation_id: String,
    pub builtin_safe_generation_id: String,
    pub generation_epoch: u64,
    pub mode: RestoreMode,
    pub admission_open: bool,
    pub attempt_sequence: u64,
    pub attempt_generation_id: String,
    pub attempt_epoch: u64,
    pub boot_phase: BootPhase,
    pub consecutive_failures: u32,
    pub last_reason: Option<String>,
}

impl PersistedState {
    pub fn into_public(self) -> RestoreState {
        RestoreState {
            profile_id: self.profile_id,
            owner_user_id: self.owner_user_id,
            schema_version: self.schema_version,
            index_metadata_version: self.index_metadata_version,
            mode: self.mode,
            active_generation_id: self.active_generation_id,
            verified_generation_id: self.verified_generation_id,
            builtin_safe_generation_id: self.builtin_safe_generation_id,
            generation_epoch: self.generation_epoch,
            admission_open: self.admission_open,
            boot_phase: self.boot_phase,
            boot_attempt_generation_id: self.attempt_generation_id,
            boot_attempt_epoch: self.attempt_epoch,
            boot_attempt_sequence: self.attempt_sequence,
            consecutive_failures: self.consecutive_failures,
            last_reason: self.last_reason,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct BuildRow {
    pub profile_id: String,
    pub generation_id: String,
    pub digest_sha256: String,
    pub envelope_sha256: String,
    pub envelope_json: String,
    pub build_kind: BuildKind,
    pub built_at_ms: i64,
    pub contract_version: String,
    pub db_schema_min: u32,
    pub db_schema_max: u32,
    pub build_metadata_version: u64,
}

#[derive(Debug, Clone)]
pub(super) struct LoadedBuild {
    pub row: BuildRow,
    pub artifacts: BTreeMap<ArtifactPart, ArtifactDigest>,
}

pub(super) fn checked_i64(value: u64, code: &str) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| fail(code))
}

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.to_owned())
}

fn int(value: i64) -> SqlValue {
    SqlValue::Integer(value)
}

fn optional_text(value: &Option<String>) -> SqlValue {
    match value {
        Some(s) => SqlValue::Text(s.clone()),
        None => SqlValue::Null,
    }
}

fn optional_text_column(row: &SqlRow, idx: usize) -> Result<Option<String>, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Text(s)) => Ok(Some(s.clone())),
        _ => Err(fail("state_corrupt")),
    }
}

fn is_no_rows(err: &StorageError) -> bool {
    matches!(
        err,
        StorageError::TransactionFailed(msg) if msg.as_str() == "query returned no rows"
    )
}

fn bool_int(value: bool) -> i64 {
    if value {
        1
    } else {
        0
    }
}

pub(super) fn table_exists(tx: &StorageTx<'_>, name: &str) -> Result<bool, StorageError> {
    let row = tx.query_row(
        "SELECT count(*) FROM main.sqlite_schema WHERE type = 'table' AND name = ?1;",
        &[text(name)],
    )?;
    Ok(row.get_i64(0)? > 0)
}

pub(super) fn verify_storage_meta(
    tx: &StorageTx<'_>,
    channel: &TrustedChannel,
) -> Result<StorageMeta, StorageError> {
    let count_row = tx
        .query_row("SELECT count(*) FROM main._guanxi_storage_meta;", &[])
        .map_err(|_| fail("storage_meta_missing"))?;
    if count_row.get_i64(0)? != 1 {
        return Err(fail("storage_meta_invalid"));
    }
    let row = tx
        .query_row(
            "SELECT profile_id, schema_version FROM main._guanxi_storage_meta \
             WHERE singleton_id = 1;",
            &[],
        )
        .map_err(|_| fail("storage_meta_invalid"))?;
    let stored_profile = row.get_text(0)?.to_owned();
    if stored_profile != channel.profile_id().as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    let schema_i64 = row.get_i64(1)?;
    let schema_version = u32::try_from(schema_i64).map_err(|_| fail("invalid_schema_version"))?;
    if schema_version == 0 {
        return Err(fail("invalid_schema_version"));
    }
    Ok(StorageMeta {
        profile_id: stored_profile,
        schema_version,
    })
}

pub(super) fn create_tables(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    tx.execute(
        "CREATE TABLE restore_meta (
            singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
            profile_id TEXT NOT NULL,
            owner_user_id TEXT NOT NULL,
            db_schema_version INTEGER NOT NULL CHECK(db_schema_version >= 1),
            index_metadata_version INTEGER NOT NULL CHECK(index_metadata_version >= 1),
            active_generation_id TEXT NOT NULL,
            verified_generation_id TEXT NOT NULL,
            builtin_safe_generation_id TEXT NOT NULL,
            generation_epoch INTEGER NOT NULL CHECK(generation_epoch >= 1),
            mode TEXT NOT NULL CHECK(mode IN ('active', 'safe_mode', 'protected')),
            admission_open INTEGER NOT NULL CHECK(admission_open IN (0, 1))
        ) STRICT;",
        &[],
    )?;
    tx.execute(
        "CREATE TABLE restore_boot (
            singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
            profile_id TEXT NOT NULL,
            attempt_sequence INTEGER NOT NULL CHECK(attempt_sequence >= 0),
            attempt_generation_id TEXT NOT NULL,
            attempt_epoch INTEGER NOT NULL CHECK(attempt_epoch >= 1),
            phase TEXT NOT NULL CHECK(phase IN ('idle', 'started', 'confirmed')),
            consecutive_failures INTEGER NOT NULL
                CHECK(consecutive_failures >= 0 AND consecutive_failures <= 3),
            last_reason TEXT
        ) STRICT;",
        &[],
    )?;
    tx.execute(
        "CREATE TABLE restore_build (
            profile_id TEXT NOT NULL,
            generation_id TEXT NOT NULL,
            digest_sha256 TEXT NOT NULL,
            envelope_sha256 TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            build_kind TEXT NOT NULL CHECK(build_kind IN ('user_build', 'builtin_safe')),
            built_at_ms INTEGER NOT NULL CHECK(built_at_ms > 0),
            contract_version TEXT NOT NULL,
            db_schema_min INTEGER NOT NULL CHECK(db_schema_min >= 1),
            db_schema_max INTEGER NOT NULL CHECK(db_schema_max >= db_schema_min),
            build_metadata_version INTEGER NOT NULL CHECK(build_metadata_version >= 1),
            PRIMARY KEY(profile_id, generation_id)
        ) STRICT;",
        &[],
    )?;
    tx.execute(
        "CREATE TABLE restore_artifact (
            profile_id TEXT NOT NULL,
            generation_id TEXT NOT NULL,
            part TEXT NOT NULL CHECK(part IN (
                'theme', 'layout', 'ui_components', 'features',
                'plugins', 'dependency_versions', 'settings'
            )),
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
            PRIMARY KEY(profile_id, generation_id, part),
            FOREIGN KEY(profile_id, generation_id)
                REFERENCES restore_build(profile_id, generation_id) ON DELETE RESTRICT
        ) STRICT;",
        &[],
    )?;
    Ok(())
}

pub(super) fn insert_build(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    build: &PreparedBuild,
    envelope_json: &str,
    envelope_sha256: &str,
    artifacts: &BTreeMap<ArtifactPart, ArtifactDigest>,
) -> Result<(), StorageError> {
    let envelope = &build.envelope;
    let params = [
        text(profile_id),
        text(&envelope.generation_id),
        text(&build.digest_sha256),
        text(envelope_sha256),
        text(envelope_json),
        text(envelope.build_kind.as_str()),
        int(envelope.built_at_ms),
        text(&envelope.contract_version),
        int(i64::from(envelope.db_schema_min)),
        int(i64::from(envelope.db_schema_max)),
        int(checked_i64(
            envelope.build_metadata_version,
            "metadata_version_overflow",
        )?),
    ];
    tx.execute(
        "INSERT INTO restore_build (
            profile_id, generation_id, digest_sha256, envelope_sha256, envelope_json,
            build_kind, built_at_ms, contract_version, db_schema_min, db_schema_max,
            build_metadata_version
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
        &params,
    )?;
    for part in ArtifactPart::ALL {
        let artifact = artifacts
            .get(&part)
            .ok_or_else(|| fail("incomplete_artifacts"))?;
        tx.execute(
            "INSERT INTO restore_artifact (
                profile_id, generation_id, part, sha256, size_bytes
            ) VALUES (?1, ?2, ?3, ?4, ?5);",
            &[
                text(profile_id),
                text(&envelope.generation_id),
                text(part.as_str()),
                text(&artifact.sha256),
                int(checked_i64(artifact.size_bytes, "artifact_too_large")?),
            ],
        )?;
    }
    Ok(())
}

pub(super) fn insert_initial_state(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    owner_user_id: &str,
    schema_version: u32,
    index_metadata_version: u64,
    safe_generation_id: &str,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO restore_meta (
            singleton_id, profile_id, owner_user_id, db_schema_version,
            index_metadata_version, active_generation_id, verified_generation_id,
            builtin_safe_generation_id, generation_epoch, mode, admission_open
        ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?5, ?5, 1, 'safe_mode', 0);",
        &[
            text(profile_id),
            text(owner_user_id),
            int(i64::from(schema_version)),
            int(checked_i64(
                index_metadata_version,
                "metadata_version_overflow",
            )?),
            text(safe_generation_id),
        ],
    )?;
    tx.execute(
        "INSERT INTO restore_boot (
            singleton_id, profile_id, attempt_sequence, attempt_generation_id,
            attempt_epoch, phase, consecutive_failures, last_reason
        ) VALUES (1, ?1, 0, ?2, 1, 'idle', 0, NULL);",
        &[text(profile_id), text(safe_generation_id)],
    )?;
    Ok(())
}

pub(super) fn load_state(
    tx: &StorageTx<'_>,
    channel: &TrustedChannel,
) -> Result<PersistedState, StorageError> {
    let meta = verify_storage_meta(tx, channel)?;
    if !table_exists(tx, META_TABLE)? {
        return Err(fail("not_initialized"));
    }
    let row = match tx.query_row(
        "SELECT profile_id, owner_user_id, db_schema_version, index_metadata_version,
                active_generation_id, verified_generation_id, builtin_safe_generation_id,
                generation_epoch, mode, admission_open
         FROM restore_meta WHERE singleton_id = 1;",
        &[],
    ) {
        Ok(row) => row,
        Err(err) if is_no_rows(&err) => return Err(fail("not_initialized")),
        Err(err) => return Err(err),
    };
    let profile_id = row.get_text(0)?.to_owned();
    if profile_id != meta.profile_id {
        return Err(fail("state_profile_mismatch"));
    }
    let owner_user_id = row.get_text(1)?.to_owned();
    if owner_user_id.as_str() != channel.actor_user_id() {
        return Err(fail("forbidden_owner"));
    }
    let stored_schema = u32::try_from(row.get_i64(2)?).map_err(|_| fail("state_corrupt"))?;
    if stored_schema != meta.schema_version {
        return Err(StorageError::IncompatibleSchema {
            found: meta.schema_version,
            expected: stored_schema,
        });
    }
    let index_metadata_version =
        u64::try_from(row.get_i64(3)?).map_err(|_| fail("state_corrupt"))?;
    if index_metadata_version == 0 {
        return Err(fail("state_corrupt"));
    }
    let active_generation_id = row.get_text(4)?.to_owned();
    let verified_generation_id = row.get_text(5)?.to_owned();
    let builtin_safe_generation_id = row.get_text(6)?.to_owned();
    if !safe_generation_id(&active_generation_id)
        || !safe_generation_id(&verified_generation_id)
        || !safe_generation_id(&builtin_safe_generation_id)
    {
        return Err(fail("state_corrupt"));
    }
    let generation_epoch = u64::try_from(row.get_i64(7)?).map_err(|_| fail("state_corrupt"))?;
    if generation_epoch == 0 {
        return Err(fail("state_corrupt"));
    }
    let mode = RestoreMode::parse(row.get_text(8)?).ok_or_else(|| fail("state_corrupt"))?;
    let admission_open = match row.get_i64(9)? {
        0 => false,
        1 => true,
        _ => return Err(fail("state_corrupt")),
    };

    if !table_exists(tx, BOOT_TABLE)? {
        return Err(fail("state_corrupt"));
    }
    let boot = tx
        .query_row(
            "SELECT profile_id, attempt_sequence, attempt_generation_id, attempt_epoch,
                    phase, consecutive_failures, last_reason
             FROM restore_boot WHERE singleton_id = 1;",
            &[],
        )
        .map_err(|_| fail("state_corrupt"))?;
    if boot.get_text(0)? != meta.profile_id.as_str() {
        return Err(fail("state_profile_mismatch"));
    }
    let attempt_sequence = u64::try_from(boot.get_i64(1)?).map_err(|_| fail("state_corrupt"))?;
    let attempt_generation_id = boot.get_text(2)?.to_owned();
    if !safe_generation_id(&attempt_generation_id) {
        return Err(fail("state_corrupt"));
    }
    let attempt_epoch = u64::try_from(boot.get_i64(3)?).map_err(|_| fail("state_corrupt"))?;
    if attempt_epoch == 0 {
        return Err(fail("state_corrupt"));
    }
    let boot_phase = BootPhase::parse(boot.get_text(4)?).ok_or_else(|| fail("state_corrupt"))?;
    let failures_i64 = boot.get_i64(5)?;
    let consecutive_failures = u32::try_from(failures_i64).map_err(|_| fail("state_corrupt"))?;
    if consecutive_failures > MAX_BOOT_ATTEMPTS {
        return Err(fail("state_corrupt"));
    }
    let last_reason = optional_text_column(&boot, 6)?;
    if admission_open && (boot_phase != BootPhase::Confirmed || mode == RestoreMode::Protected) {
        return Err(fail("state_corrupt"));
    }

    Ok(PersistedState {
        profile_id,
        owner_user_id,
        schema_version: meta.schema_version,
        index_metadata_version,
        active_generation_id,
        verified_generation_id,
        builtin_safe_generation_id,
        generation_epoch,
        mode,
        admission_open,
        attempt_sequence,
        attempt_generation_id,
        attempt_epoch,
        boot_phase,
        consecutive_failures,
        last_reason,
    })
}

pub(super) fn build_exists(
    tx: &StorageTx<'_>,
    profile_id: &str,
    generation_id: &str,
) -> Result<bool, StorageError> {
    let row = tx.query_row(
        "SELECT count(*) FROM restore_build WHERE profile_id = ?1 AND generation_id = ?2;",
        &[text(profile_id), text(generation_id)],
    )?;
    match row.get_i64(0)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(fail("state_corrupt")),
    }
}

pub(super) fn load_build(
    tx: &StorageTx<'_>,
    profile_id: &str,
    generation_id: &str,
) -> Result<LoadedBuild, StorageError> {
    let row = match tx.query_row(
        "SELECT profile_id, generation_id, digest_sha256, envelope_sha256, envelope_json,
                build_kind, built_at_ms, contract_version, db_schema_min, db_schema_max,
                build_metadata_version
         FROM restore_build WHERE profile_id = ?1 AND generation_id = ?2;",
        &[text(profile_id), text(generation_id)],
    ) {
        Ok(row) => row,
        Err(err) if is_no_rows(&err) => return Err(fail("build_not_found")),
        Err(err) => return Err(err),
    };
    let stored_profile = row.get_text(0)?.to_owned();
    if stored_profile.as_str() != profile_id {
        return Err(fail("state_profile_mismatch"));
    }
    let stored_generation = row.get_text(1)?.to_owned();
    let digest_sha256 = row.get_text(2)?.to_owned();
    let envelope_sha256 = row.get_text(3)?.to_owned();
    if !is_lower_sha256_hex(&digest_sha256) || !is_lower_sha256_hex(&envelope_sha256) {
        return Err(fail("state_corrupt"));
    }
    let envelope_json = row.get_text(4)?.to_owned();
    let build_kind = BuildKind::parse(row.get_text(5)?).ok_or_else(|| fail("state_corrupt"))?;
    let built_at_ms = row.get_i64(6)?;
    if built_at_ms <= 0 {
        return Err(fail("state_corrupt"));
    }
    let contract_version = row.get_text(7)?.to_owned();
    let db_schema_min = u32::try_from(row.get_i64(8)?).map_err(|_| fail("state_corrupt"))?;
    let db_schema_max = u32::try_from(row.get_i64(9)?).map_err(|_| fail("state_corrupt"))?;
    if db_schema_min == 0 || db_schema_max < db_schema_min {
        return Err(fail("state_corrupt"));
    }
    let build_metadata_version =
        u64::try_from(row.get_i64(10)?).map_err(|_| fail("state_corrupt"))?;
    if build_metadata_version == 0 {
        return Err(fail("state_corrupt"));
    }

    let count_row = tx.query_row(
        "SELECT count(*) FROM restore_artifact
         WHERE profile_id = ?1 AND generation_id = ?2;",
        &[text(profile_id), text(generation_id)],
    )?;
    if count_row.get_i64(0)? != ArtifactPart::ALL.len() as i64 {
        return Err(fail("incomplete_artifacts"));
    }
    let mut artifacts = BTreeMap::new();
    for part in ArtifactPart::ALL {
        let artifact_row = match tx.query_row(
            "SELECT sha256, size_bytes FROM restore_artifact
             WHERE profile_id = ?1 AND generation_id = ?2 AND part = ?3;",
            &[text(profile_id), text(generation_id), text(part.as_str())],
        ) {
            Ok(row) => row,
            Err(err) if is_no_rows(&err) => return Err(fail("incomplete_artifacts")),
            Err(err) => return Err(err),
        };
        let sha256 = artifact_row.get_text(0)?.to_owned();
        let size_bytes =
            u64::try_from(artifact_row.get_i64(1)?).map_err(|_| fail("state_corrupt"))?;
        if !is_lower_sha256_hex(&sha256) || size_bytes > MAX_ARTIFACT_BYTES as u64 {
            return Err(fail("state_corrupt"));
        }
        artifacts.insert(part, ArtifactDigest { sha256, size_bytes });
    }
    Ok(LoadedBuild {
        row: BuildRow {
            profile_id: stored_profile,
            generation_id: stored_generation,
            digest_sha256,
            envelope_sha256,
            envelope_json,
            build_kind,
            built_at_ms,
            contract_version,
            db_schema_min,
            db_schema_max,
            build_metadata_version,
        },
        artifacts,
    })
}

pub(super) fn write_state(
    tx: &mut StorageTx<'_>,
    state: &PersistedState,
) -> Result<(), StorageError> {
    let meta_params = [
        int(checked_i64(
            state.index_metadata_version,
            "metadata_version_overflow",
        )?),
        text(&state.active_generation_id),
        text(&state.verified_generation_id),
        text(&state.builtin_safe_generation_id),
        int(checked_i64(state.generation_epoch, "epoch_overflow")?),
        text(state.mode.as_str()),
        int(bool_int(state.admission_open)),
        text(&state.profile_id),
    ];
    let updated = tx.execute(
        "UPDATE restore_meta SET
            index_metadata_version = ?1,
            active_generation_id = ?2,
            verified_generation_id = ?3,
            builtin_safe_generation_id = ?4,
            generation_epoch = ?5,
            mode = ?6,
            admission_open = ?7
         WHERE singleton_id = 1 AND profile_id = ?8;",
        &meta_params,
    )?;
    if updated != 1 {
        return Err(fail("state_write_conflict"));
    }
    let boot_params = [
        int(checked_i64(state.attempt_sequence, "attempt_overflow")?),
        text(&state.attempt_generation_id),
        int(checked_i64(state.attempt_epoch, "epoch_overflow")?),
        text(state.boot_phase.as_str()),
        int(i64::from(state.consecutive_failures)),
        optional_text(&state.last_reason),
        text(&state.profile_id),
    ];
    let updated = tx.execute(
        "UPDATE restore_boot SET
            attempt_sequence = ?1,
            attempt_generation_id = ?2,
            attempt_epoch = ?3,
            phase = ?4,
            consecutive_failures = ?5,
            last_reason = ?6
         WHERE singleton_id = 1 AND profile_id = ?7;",
        &boot_params,
    )?;
    if updated != 1 {
        return Err(fail("state_write_conflict"));
    }
    Ok(())
}

pub(super) fn update_index_version(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    index_metadata_version: u64,
) -> Result<(), StorageError> {
    let version = checked_i64(index_metadata_version, "metadata_version_overflow")?;
    let updated = tx.execute(
        "UPDATE restore_meta SET index_metadata_version = ?1
         WHERE singleton_id = 1 AND profile_id = ?2;",
        &[int(version), text(profile_id)],
    )?;
    if updated != 1 {
        return Err(fail("state_write_conflict"));
    }
    Ok(())
}

pub(super) fn journal_table_exists(tx: &StorageTx<'_>) -> Result<bool, StorageError> {
    table_exists(tx, JOURNAL_TABLE)
}

pub(super) fn ensure_journal_table(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    tx.execute(
        "CREATE TABLE IF NOT EXISTS restore_journal (
            journal_seq INTEGER PRIMARY KEY CHECK(journal_seq >= 1),
            profile_id TEXT NOT NULL,
            owner_user_id TEXT NOT NULL,
            operation_key TEXT NOT NULL UNIQUE,
            previous_generation_id TEXT NOT NULL,
            previous_epoch INTEGER NOT NULL CHECK(previous_epoch >= 1),
            target_generation_id TEXT NOT NULL,
            new_epoch INTEGER NOT NULL CHECK(new_epoch >= 1),
            target_digest_sha256 TEXT NOT NULL,
            target_envelope_sha256 TEXT NOT NULL,
            index_metadata_version INTEGER NOT NULL CHECK(index_metadata_version >= 1),
            authority_revision INTEGER NOT NULL CHECK(authority_revision >= 1),
            outbox_event_id TEXT NOT NULL UNIQUE,
            UNIQUE(new_epoch)
        ) STRICT;",
        &[],
    )?;
    Ok(())
}

pub(super) fn next_journal_seq(tx: &StorageTx<'_>) -> Result<u64, StorageError> {
    let row = tx.query_row(
        "SELECT COALESCE(MAX(journal_seq), 0) FROM restore_journal;",
        &[],
    )?;
    let current = u64::try_from(row.get_i64(0)?).map_err(|_| fail("state_corrupt"))?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| fail("journal_overflow"))?;
    checked_i64(next, "journal_overflow")?;
    Ok(next)
}

pub(super) fn insert_journal_row(
    tx: &mut StorageTx<'_>,
    row: &JournalRow<'_>,
) -> Result<(), StorageError> {
    let inserted = tx.execute(
        "INSERT INTO restore_journal (
            journal_seq, profile_id, owner_user_id, operation_key,
            previous_generation_id, previous_epoch, target_generation_id, new_epoch,
            target_digest_sha256, target_envelope_sha256, index_metadata_version,
            authority_revision, outbox_event_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13);",
        &[
            int(checked_i64(row.journal_seq, "journal_overflow")?),
            text(row.profile_id),
            text(row.owner_user_id),
            text(row.operation_key),
            text(row.previous_generation_id),
            int(checked_i64(row.previous_epoch, "epoch_overflow")?),
            text(row.target_generation_id),
            int(checked_i64(row.new_epoch, "epoch_overflow")?),
            text(row.target_digest_sha256),
            text(row.target_envelope_sha256),
            int(checked_i64(
                row.index_metadata_version,
                "metadata_version_overflow",
            )?),
            int(checked_i64(row.authority_revision, "authority_overflow")?),
            text(row.outbox_event_id),
        ],
    )?;
    if inserted != 1 {
        return Err(fail("journal_write_conflict"));
    }
    Ok(())
}
