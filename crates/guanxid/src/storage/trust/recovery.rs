//! Atomic single-use tracking for `TrustFreshness::NewConsent` identifiers (`#103`).
//!
//! # Rollback boundary
//! `domain_trust_consumed_consents` lives in the same SQLCipher profile file as
//! `domain_trust_bindings`. It prevents replay of spent `recovery_id` and `approval_id` values on
//! one live database file across restarts and within transactions. When an entire database file is
//! rolled back to an earlier snapshot, both `domain_trust_bindings` and
//! `domain_trust_consumed_consents` revert together: neither HMAC nor this local table proves
//! freshness of a restored copy. Restored-copy admission still requires either an independent
//! up-to-date source (`TrustFreshness::Independent`) or a new human L4 confirmation for that
//! specific import from a trusted environment.

use guanxi_contract::{is_clean_identifier, is_js_safe_u64};

use super::{to_i64, trust_err, SqlValue, StorageError, StorageTx};

const KIND_RECOVERY: &str = "recovery";
const KIND_APPROVAL: &str = "approval";

const RECOVERY_REUSED_DETAIL: &str = "domain trust recovery id already consumed";
const APPROVAL_REUSED_DETAIL: &str = "domain trust approval id already consumed";
const CONSUMED_INSERT_FAILED_DETAIL: &str = "domain trust consumed consent insert failed";

const CONSUMED_CONSENTS_MIGRATION_SQL: &str = concat!(
    "CREATE TABLE IF NOT EXISTS domain_trust_consumed_consents (",
    "owner_id TEXT NOT NULL, ",
    "profile_id TEXT NOT NULL, ",
    "kind TEXT NOT NULL CHECK (kind IN ('recovery', 'approval')), ",
    "identifier TEXT NOT NULL, ",
    "binding_id TEXT NOT NULL, ",
    "binding_version INTEGER NOT NULL CHECK (binding_version >= 1), ",
    "consumed_at_ms INTEGER NOT NULL CHECK (consumed_at_ms >= 1), ",
    "PRIMARY KEY (owner_id, profile_id, kind, identifier)",
    ") STRICT;"
);

const EXISTS_CONSUMED_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM domain_trust_consumed_consents ",
    "WHERE owner_id = ?1 AND profile_id = ?2 AND kind = ?3 AND identifier = ?4);"
);

const EXISTS_PRIOR_APPROVAL_SQL: &str = concat!(
    "SELECT EXISTS(",
    "SELECT 1 FROM domain_trust_bindings ",
    "WHERE owner_id = ?1 AND profile_id = ?2 AND approval_id = ?3 ",
    "UNION ALL ",
    "SELECT 1 FROM domain_trust_journal ",
    "WHERE owner_id = ?1 AND profile_id = ?2 AND approval_id = ?3",
    ");"
);

const INSERT_CONSUMED_PAIR_SQL: &str = concat!(
    "INSERT INTO domain_trust_consumed_consents ",
    "(owner_id, profile_id, kind, identifier, binding_id, binding_version, consumed_at_ms) ",
    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7), ",
    "(?1, ?2, ?8, ?9, ?5, ?6, ?7);"
);

/// Validated scope and identifiers to mark consumed after every admission check succeeds.
pub(super) struct RecoveryConsumption<'a> {
    pub(super) owner_id: &'a str,
    pub(super) profile_id: &'a str,
    pub(super) binding_id: &'a str,
    pub(super) binding_version: u64,
    pub(super) recovery_id: &'a str,
    pub(super) approval_id: &'a str,
    pub(super) consumed_at_ms: u64,
}

/// Creates `domain_trust_consumed_consents` with `CREATE TABLE IF NOT EXISTS ... STRICT`.
///
/// Purely additive: no indexes, `ALTER`, or `_guanxi_storage_meta` changes.
pub(super) fn migrate_consumed_consents(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    tx.execute(CONSUMED_CONSENTS_MIGRATION_SQL, &[])?;
    Ok(())
}

fn ensure_kind_not_consumed(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    kind: &'static str,
    identifier: &str,
    reused_detail: &'static str,
) -> Result<(), StorageError> {
    let row = tx.query_row(
        EXISTS_CONSUMED_SQL,
        &[
            SqlValue::Text(owner_id.to_owned()),
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(kind.to_owned()),
            SqlValue::Text(identifier.to_owned()),
        ],
    )?;
    if row.get_i64(0)? != 0 {
        return Err(trust_err(reused_detail));
    }
    Ok(())
}

/// Ensures an `approval_id` was not already spent by an earlier `TrustFreshness::NewConsent`.
pub(super) fn ensure_approval_not_consumed(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    approval_id: &str,
) -> Result<(), StorageError> {
    if !is_clean_identifier(owner_id, 256)
        || !is_clean_identifier(profile_id, 256)
        || !is_clean_identifier(approval_id, 256)
    {
        return Err(trust_err("invalid domain trust consent identifier"));
    }
    ensure_kind_not_consumed(
        tx,
        owner_id,
        profile_id,
        KIND_APPROVAL,
        approval_id,
        APPROVAL_REUSED_DETAIL,
    )
}

fn ensure_approval_not_in_history(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    approval_id: &str,
) -> Result<(), StorageError> {
    let row = tx.query_row(
        EXISTS_PRIOR_APPROVAL_SQL,
        &[
            SqlValue::Text(owner_id.to_owned()),
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(approval_id.to_owned()),
        ],
    )?;
    if row.get_i64(0)? != 0 {
        return Err(trust_err(APPROVAL_REUSED_DETAIL));
    }
    Ok(())
}

fn insert_consumed_pair(
    tx: &mut StorageTx<'_>,
    entry: &RecoveryConsumption<'_>,
) -> Result<(), StorageError> {
    let binding_version = to_i64(entry.binding_version)?;
    let consumed_at_ms = to_i64(entry.consumed_at_ms)?;
    let values = [
        SqlValue::Text(entry.owner_id.to_owned()),
        SqlValue::Text(entry.profile_id.to_owned()),
        SqlValue::Text(KIND_RECOVERY.to_owned()),
        SqlValue::Text(entry.recovery_id.to_owned()),
        SqlValue::Text(entry.binding_id.to_owned()),
        SqlValue::Integer(binding_version),
        SqlValue::Integer(consumed_at_ms),
        SqlValue::Text(KIND_APPROVAL.to_owned()),
        SqlValue::Text(entry.approval_id.to_owned()),
    ];
    match tx.execute(INSERT_CONSUMED_PAIR_SQL, &values) {
        Ok(2) => Ok(()),
        Ok(_) => Err(trust_err(CONSUMED_INSERT_FAILED_DETAIL)),
        Err(
            err @ StorageError::Database {
                message: "constraint violation",
                ..
            },
        ) => {
            ensure_kind_not_consumed(
                tx,
                entry.owner_id,
                entry.profile_id,
                KIND_RECOVERY,
                entry.recovery_id,
                RECOVERY_REUSED_DETAIL,
            )?;
            ensure_kind_not_consumed(
                tx,
                entry.owner_id,
                entry.profile_id,
                KIND_APPROVAL,
                entry.approval_id,
                APPROVAL_REUSED_DETAIL,
            )?;
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// Validates identifier bounds and checks uniqueness of both `recovery_id` and `approval_id`
/// (including historical grant `approval_id`s in `domain_trust_bindings` and
/// `domain_trust_journal`) without writing to `domain_trust_consumed_consents`.
///
/// Used by callers that need to defer durable consumption until a later commit decision inside
/// the same transaction (for example `#107` retry admission, which commits `manual_reconcile` on
/// refusal).
pub(super) fn ensure_recovery_consent_consumable(
    tx: &StorageTx<'_>,
    entry: &RecoveryConsumption<'_>,
) -> Result<(), StorageError> {
    if !is_clean_identifier(entry.owner_id, 256)
        || !is_clean_identifier(entry.profile_id, 256)
        || !is_clean_identifier(entry.binding_id, 256)
        || !is_clean_identifier(entry.recovery_id, 256)
        || !is_clean_identifier(entry.approval_id, 256)
        || entry.binding_version == 0
        || !is_js_safe_u64(entry.binding_version)
        || entry.consumed_at_ms == 0
        || !is_js_safe_u64(entry.consumed_at_ms)
    {
        return Err(trust_err("invalid domain trust consent identifier"));
    }
    ensure_kind_not_consumed(
        tx,
        entry.owner_id,
        entry.profile_id,
        KIND_RECOVERY,
        entry.recovery_id,
        RECOVERY_REUSED_DETAIL,
    )?;
    ensure_kind_not_consumed(
        tx,
        entry.owner_id,
        entry.profile_id,
        KIND_APPROVAL,
        entry.approval_id,
        APPROVAL_REUSED_DETAIL,
    )?;
    ensure_approval_not_in_history(tx, entry.owner_id, entry.profile_id, entry.approval_id)?;
    Ok(())
}

/// Atomically verifies uniqueness and records both `recovery_id` and `approval_id` on
/// `(owner_id, profile_id)` inside the caller-owned `StorageTx`.
///
/// Pre-checks both identifiers (and historical grant `approval_id`s in `domain_trust_bindings`
/// and `domain_trust_journal`) before inserting either row so a rejected call never writes a
/// partial pair even before transaction rollback. Must be called ONLY after all authorization,
/// integrity, freshness, policy, and dispatch checks have passed.
pub(super) fn consume_recovery_consent(
    tx: &mut StorageTx<'_>,
    entry: &RecoveryConsumption<'_>,
) -> Result<(), StorageError> {
    ensure_recovery_consent_consumable(tx, entry)?;
    insert_consumed_pair(tx, entry)?;
    Ok(())
}
