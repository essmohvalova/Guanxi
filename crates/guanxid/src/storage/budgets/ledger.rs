//! SQLCipher ledger storage helpers for budget accounts and reservations (`#105` stage 1).
//!
//! All helpers run strictly on the caller-supplied [`StorageTx`] and never open connections,
//! commit, roll back, or create separate indexes.

use crate::storage::{SqlRow, SqlValue, StorageError, StorageTx};

use super::model::{
    cumulative_fits, effective_deadline, invalid, validate_profile_id, AccountKind, BudgetUsage,
    DisputeReason, NormalizedAccount, ReservationState, ReservationStatus, TrustedBudgetContext,
    MAX_BUDGET_ACCOUNTS,
};

const SCHEMA_VERSION: i64 = 2;
const MAX_DB_COUNTER: u64 = i64::MAX as u64;
const RESERVATION_INSERT_COLUMN_COUNT: usize = 41;

const CREATE_PROFILE_TABLE: &str = "
CREATE TABLE IF NOT EXISTS _guanxi_budget_profile (
    profile_id TEXT PRIMARY KEY,
    last_time_ms INTEGER NOT NULL CHECK (last_time_ms >= 0),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1)
) STRICT;";

const CREATE_ACCOUNTS_TABLE: &str = "
CREATE TABLE IF NOT EXISTS _guanxi_budget_accounts (
    profile_id TEXT NOT NULL,
    account_kind TEXT NOT NULL CHECK (account_kind IN ('source', 'grant', 'binding')),
    account_id TEXT NOT NULL,
    limit_usd_micros INTEGER NOT NULL CHECK (limit_usd_micros >= 0),
    limit_tokens INTEGER NOT NULL CHECK (limit_tokens >= 0),
    limit_wall_time_ms INTEGER NOT NULL CHECK (limit_wall_time_ms >= 0),
    limit_steps INTEGER NOT NULL CHECK (limit_steps >= 0),
    spent_usd_micros INTEGER NOT NULL DEFAULT 0 CHECK (spent_usd_micros >= 0),
    spent_tokens INTEGER NOT NULL DEFAULT 0 CHECK (spent_tokens >= 0),
    spent_wall_time_ms INTEGER NOT NULL DEFAULT 0 CHECK (spent_wall_time_ms >= 0),
    spent_steps INTEGER NOT NULL DEFAULT 0 CHECK (spent_steps >= 0),
    started_at_ms INTEGER NOT NULL CHECK (started_at_ms >= 0),
    expires_at_ms INTEGER CHECK (expires_at_ms IS NULL OR expires_at_ms > started_at_ms),
    locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0, 1)),
    lock_reason TEXT,
    PRIMARY KEY (profile_id, account_kind, account_id)
) STRICT;";

const CREATE_RESERVATIONS_TABLE: &str = "
CREATE TABLE IF NOT EXISTS _guanxi_budget_reservations (
    profile_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    method TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    authority_revision INTEGER NOT NULL CHECK (authority_revision >= 0),
    params_schema_version INTEGER NOT NULL CHECK (params_schema_version >= 0),
    canonical_payload_sha256 TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    grant_version INTEGER NOT NULL CHECK (grant_version >= 0),
    action_id TEXT NOT NULL,
    action_sha256 TEXT NOT NULL,
    target_digest TEXT NOT NULL,
    policy TEXT NOT NULL,
    actor_owner_user_id TEXT NOT NULL,
    actor_profile_id TEXT NOT NULL,
    actor_task_id TEXT NOT NULL,
    actor_session_id TEXT NOT NULL,
    actor_executor_id TEXT NOT NULL,
    actor_executor_version TEXT NOT NULL,
    actor_artifact_sha256 TEXT NOT NULL,
    source_id TEXT NOT NULL,
    binding_id TEXT,
    binding_version INTEGER,
    tariff_id TEXT NOT NULL,
    tariff_version INTEGER NOT NULL CHECK (tariff_version >= 0),
    request_usd_micros INTEGER NOT NULL CHECK (request_usd_micros >= 0),
    request_tokens INTEGER NOT NULL CHECK (request_tokens >= 0),
    request_wall_time_ms INTEGER NOT NULL CHECK (request_wall_time_ms >= 0),
    request_steps INTEGER NOT NULL CHECK (request_steps >= 0),
    material_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'possible_send', 'settled', 'cancelled', 'disputed')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    send_marker_at_ms INTEGER,
    closed_at_ms INTEGER,
    confirmation_id TEXT,
    release_evidence TEXT,
    actual_usd_micros INTEGER,
    actual_tokens INTEGER,
    actual_wall_time_ms INTEGER,
    actual_steps INTEGER,
    dispute_reason TEXT,
    PRIMARY KEY (profile_id, owner_id, method, operation_key)
) STRICT;";

const CREATE_RESERVATION_ACCOUNTS_TABLE: &str = "
CREATE TABLE IF NOT EXISTS _guanxi_budget_reservation_accounts (
    profile_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    method TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    account_kind TEXT NOT NULL CHECK (account_kind IN ('source', 'grant', 'binding')),
    account_id TEXT NOT NULL,
    PRIMARY KEY (profile_id, owner_id, method, operation_key, account_kind, account_id)
) STRICT;";

const RESERVATION_INSERT_COLUMNS: &str = "
    profile_id, owner_id, method, operation_key, authority_revision, params_schema_version,
    canonical_payload_sha256, grant_id, grant_version, action_id, action_sha256, target_digest,
    policy, actor_owner_user_id, actor_profile_id, actor_task_id, actor_session_id,
    actor_executor_id, actor_executor_version, actor_artifact_sha256, source_id, binding_id,
    binding_version, tariff_id, tariff_version, request_usd_micros, request_tokens,
    request_wall_time_ms, request_steps, material_digest, state, created_at_ms,
    send_marker_at_ms, closed_at_ms, confirmation_id, release_evidence, actual_usd_micros,
    actual_tokens, actual_wall_time_ms, actual_steps, dispute_reason";

#[derive(Debug, Clone)]
pub(crate) struct StoredAccount {
    pub kind: AccountKind,
    pub account_id: String,
    pub limit: BudgetUsage,
    pub spent: BudgetUsage,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub locked: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredReservation {
    pub material_digest: String,
    pub state: ReservationState,
    pub request_max: BudgetUsage,
    pub confirmation_id: Option<String>,
    pub actual: Option<BudgetUsage>,
    pub dispute: Option<DisputeReason>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ScopeRef<'a> {
    pub profile_id: &'a str,
    pub owner_id: &'a str,
    pub method: &'a str,
    pub operation_key: &'a str,
}

impl StoredReservation {
    pub(crate) fn status(&self) -> ReservationStatus {
        ReservationStatus {
            state: self.state,
            actual: self.actual,
            dispute: self.dispute,
        }
    }
}

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.to_owned())
}

fn integer(value: i64) -> SqlValue {
    SqlValue::Integer(value)
}

fn to_i64(value: u64, field: &str) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| invalid(&format!("{field} exceeds SQLite integer")))
}

fn from_i64(value: i64, field: &str) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| invalid(&format!("negative {field} in budget ledger")))
}

fn optional_counter(row: &SqlRow, index: usize) -> Result<Option<u64>, StorageError> {
    match row.get(index) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Integer(value)) => Ok(Some(from_i64(*value, "counter")?)),
        _ => Err(invalid("budget ledger column type mismatch")),
    }
}

fn optional_text(row: &SqlRow, index: usize) -> Result<Option<String>, StorageError> {
    match row.get(index) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Text(value)) => Ok(Some(value.clone())),
        _ => Err(invalid("budget ledger column type mismatch")),
    }
}

fn usage_from_row(row: &SqlRow, start: usize) -> Result<BudgetUsage, StorageError> {
    Ok(BudgetUsage {
        usd_micros: from_i64(row.get_i64(start)?, "usd_micros")?,
        tokens: from_i64(row.get_i64(start + 1)?, "tokens")?,
        wall_time_ms: from_i64(row.get_i64(start + 2)?, "wall_time_ms")?,
        steps: from_i64(row.get_i64(start + 3)?, "steps")?,
    })
}

fn push_usage(params: &mut Vec<SqlValue>, usage: BudgetUsage) -> Result<(), StorageError> {
    params.push(integer(to_i64(usage.usd_micros, "usd_micros")?));
    params.push(integer(to_i64(usage.tokens, "tokens")?));
    params.push(integer(to_i64(usage.wall_time_ms, "wall_time_ms")?));
    params.push(integer(to_i64(usage.steps, "steps")?));
    Ok(())
}

fn scalar_i64(tx: &mut StorageTx<'_>, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    let row = tx.query_row(sql, params)?;
    row.get_i64(0)
}

/// Binds the requested profile id to the actual SQLCipher file metadata.
pub(crate) fn bind_profile(
    tx: &mut StorageTx<'_>,
    requested_profile_id: &str,
) -> Result<String, StorageError> {
    validate_profile_id(requested_profile_id)?;
    let row = tx.query_row(
        "SELECT profile_id FROM _guanxi_storage_meta WHERE singleton_id = 1;",
        &[],
    )?;
    let stored = row.get_text(0)?;
    if stored != requested_profile_id {
        return Err(StorageError::ProfileMismatch);
    }
    Ok(stored.to_owned())
}

/// Creates internal budget tables and profile clock row without resetting existing state.
pub(crate) fn ensure_schema(tx: &mut StorageTx<'_>, profile_id: &str) -> Result<(), StorageError> {
    tx.execute(CREATE_PROFILE_TABLE, &[])?;
    tx.execute(CREATE_ACCOUNTS_TABLE, &[])?;
    tx.execute(CREATE_RESERVATIONS_TABLE, &[])?;
    tx.execute(CREATE_RESERVATION_ACCOUNTS_TABLE, &[])?;

    let count = scalar_i64(tx, "SELECT COUNT(*) FROM _guanxi_budget_profile;", &[])?;
    if count == 0 {
        tx.execute(
            "INSERT INTO _guanxi_budget_profile (profile_id, last_time_ms, schema_version) VALUES (?, 0, ?);",
            &[text(profile_id), integer(SCHEMA_VERSION)],
        )?;
    } else if count == 1 {
        let row = tx.query_row(
            "SELECT profile_id, schema_version FROM _guanxi_budget_profile;",
            &[],
        )?;
        if row.get_text(0)? != profile_id {
            return Err(StorageError::ProfileMismatch);
        }
        let found = row.get_i64(1)?;
        if found != SCHEMA_VERSION {
            return Err(invalid("incompatible budget schema version"));
        }
    } else {
        return Err(invalid("budget profile singleton is corrupted"));
    }
    Ok(())
}

/// Verifies that the internal budget schema already exists without creating or modifying tables.
pub(crate) fn verify_schema(tx: &mut StorageTx<'_>, profile_id: &str) -> Result<(), StorageError> {
    scalar_i64(tx, "SELECT COUNT(*) FROM _guanxi_budget_accounts;", &[])?;
    scalar_i64(tx, "SELECT COUNT(*) FROM _guanxi_budget_reservations;", &[])?;
    scalar_i64(
        tx,
        "SELECT COUNT(*) FROM _guanxi_budget_reservation_accounts;",
        &[],
    )?;
    let count = scalar_i64(tx, "SELECT COUNT(*) FROM _guanxi_budget_profile;", &[])?;
    if count != 1 {
        return Err(invalid("budget schema is not initialized"));
    }
    let row = tx.query_row(
        "SELECT profile_id, schema_version FROM _guanxi_budget_profile;",
        &[],
    )?;
    if row.get_text(0)? != profile_id {
        return Err(StorageError::ProfileMismatch);
    }
    if row.get_i64(1)? != SCHEMA_VERSION {
        return Err(invalid("incompatible budget schema version"));
    }
    Ok(())
}

pub(crate) fn read_last_time(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
) -> Result<u64, StorageError> {
    let row = tx.query_row(
        "SELECT last_time_ms FROM _guanxi_budget_profile WHERE profile_id = ?;",
        &[text(profile_id)],
    )?;
    from_i64(row.get_i64(0)?, "last_time_ms")
}

pub(crate) fn ensure_monotonic(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let last = read_last_time(tx, profile_id)?;
    if now_ms < last {
        return Err(invalid("trusted time moved backwards"));
    }
    Ok(())
}

pub(crate) fn write_last_time(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let changed = tx.execute(
        "UPDATE _guanxi_budget_profile SET last_time_ms = ? WHERE profile_id = ?;",
        &[integer(to_i64(now_ms, "now_ms")?), text(profile_id)],
    )?;
    if changed != 1 {
        return Err(invalid("budget profile clock update failed"));
    }
    Ok(())
}

fn parse_account_row(row: &SqlRow) -> Result<StoredAccount, StorageError> {
    let kind = AccountKind::parse_db(row.get_text(0)?)?;
    let account_id = row.get_text(1)?.to_owned();
    let limit = usage_from_row(row, 2)?;
    let spent = usage_from_row(row, 6)?;
    let started_at_ms = from_i64(row.get_i64(10)?, "started_at_ms")?;
    let expires_at_ms = optional_counter(row, 11)?;
    let locked_raw = row.get_i64(12)?;
    if !matches!(locked_raw, 0 | 1) {
        return Err(invalid("locked flag is not boolean"));
    }
    Ok(StoredAccount {
        kind,
        account_id,
        limit,
        spent,
        started_at_ms,
        expires_at_ms,
        locked: locked_raw == 1,
    })
}

const ACCOUNT_SELECT: &str = "
SELECT account_kind, account_id,
       limit_usd_micros, limit_tokens, limit_wall_time_ms, limit_steps,
       spent_usd_micros, spent_tokens, spent_wall_time_ms, spent_steps,
       started_at_ms, expires_at_ms, locked
FROM _guanxi_budget_accounts
WHERE profile_id = ? AND account_kind = ? AND account_id = ?;";

pub(crate) fn load_account(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    kind: AccountKind,
    account_id: &str,
) -> Result<Option<StoredAccount>, StorageError> {
    let count = scalar_i64(
        tx,
        "SELECT COUNT(*) FROM _guanxi_budget_accounts WHERE profile_id = ? AND account_kind = ? AND account_id = ?;",
        &[text(profile_id), text(kind.as_db_str()), text(account_id)],
    )?;
    if count == 0 {
        return Ok(None);
    }
    if count != 1 {
        return Err(invalid("duplicate budget account row"));
    }
    let row = tx.query_row(
        ACCOUNT_SELECT,
        &[text(profile_id), text(kind.as_db_str()), text(account_id)],
    )?;
    Ok(Some(parse_account_row(&row)?))
}

fn resolve_narrowed_expiry(
    stored: Option<u64>,
    requested: Option<u64>,
) -> Result<Option<u64>, StorageError> {
    match (stored, requested) {
        (Some(existing), Some(requested)) if requested <= existing => Ok(Some(requested)),
        (Some(_), Some(_)) => Err(invalid("cannot extend fixed account expiry")),
        (Some(_), None) => Err(invalid("cannot remove fixed account expiry")),
        (None, Some(requested)) => Ok(Some(requested)),
        (None, None) => Ok(None),
    }
}

/// Ensures a stable account row exists, preserving spending and locks across versions/restarts.
pub(crate) fn ensure_account(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    account: &NormalizedAccount,
) -> Result<StoredAccount, StorageError> {
    if let Some(stored) = load_account(tx, profile_id, account.kind, &account.account_id)? {
        if stored.started_at_ms != account.started_at_ms {
            return Err(invalid("fixed account start mismatch"));
        }
        let new_expires = resolve_narrowed_expiry(stored.expires_at_ms, account.expires_at_ms)?;
        if !account.limit.fits_within(stored.limit) {
            return Err(invalid("account limit widening is not allowed"));
        }
        let limit_changed = account.limit != stored.limit;
        let expiry_changed = new_expires != stored.expires_at_ms;
        if limit_changed || expiry_changed {
            let mut params = Vec::with_capacity(8);
            push_usage(&mut params, account.limit)?;
            params.push(match new_expires {
                Some(value) => integer(to_i64(value, "expires_at_ms")?),
                None => SqlValue::Null,
            });
            params.push(text(profile_id));
            params.push(text(account.kind.as_db_str()));
            params.push(text(&account.account_id));
            let changed = tx.execute(
                "UPDATE _guanxi_budget_accounts SET limit_usd_micros = ?, limit_tokens = ?, limit_wall_time_ms = ?, limit_steps = ?, expires_at_ms = ? WHERE profile_id = ? AND account_kind = ? AND account_id = ?;",
                &params,
            )?;
            if changed != 1 {
                return Err(invalid("budget account update failed"));
            }
        }
        return load_account(tx, profile_id, account.kind, &account.account_id)?
            .ok_or_else(|| invalid("budget account missing after update"));
    }

    let mut params = Vec::with_capacity(10);
    params.push(text(profile_id));
    params.push(text(account.kind.as_db_str()));
    params.push(text(&account.account_id));
    push_usage(&mut params, account.limit)?;
    params.push(integer(to_i64(account.started_at_ms, "started_at_ms")?));
    params.push(match account.expires_at_ms {
        Some(value) => integer(to_i64(value, "expires_at_ms")?),
        None => SqlValue::Null,
    });
    tx.execute(
        "INSERT INTO _guanxi_budget_accounts (profile_id, account_kind, account_id, limit_usd_micros, limit_tokens, limit_wall_time_ms, limit_steps, started_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
        &params,
    )?;
    load_account(tx, profile_id, account.kind, &account.account_id)?
        .ok_or_else(|| invalid("budget account missing after insert"))
}

pub(crate) fn active_reserved(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    kind: AccountKind,
    account_id: &str,
) -> Result<BudgetUsage, StorageError> {
    let row = tx.query_row(
        "SELECT COALESCE(SUM(r.request_usd_micros), 0), COALESCE(SUM(r.request_tokens), 0), COALESCE(SUM(r.request_steps), 0)
         FROM _guanxi_budget_reservation_accounts ra
         JOIN _guanxi_budget_reservations r
           ON r.profile_id = ra.profile_id
          AND r.owner_id = ra.owner_id
          AND r.method = ra.method
          AND r.operation_key = ra.operation_key
         WHERE ra.profile_id = ? AND ra.account_kind = ? AND ra.account_id = ?
           AND r.state IN ('reserved', 'possible_send');",
        &[text(profile_id), text(kind.as_db_str()), text(account_id)],
    )?;
    Ok(BudgetUsage {
        usd_micros: from_i64(row.get_i64(0)?, "reserved usd_micros")?,
        tokens: from_i64(row.get_i64(1)?, "reserved tokens")?,
        wall_time_ms: 0,
        steps: from_i64(row.get_i64(2)?, "reserved steps")?,
    })
}

/// Returns `spent + active reserved/possible_send` for cumulative dimensions only.
///
/// Optional `exclude_self` removes exactly one active reservation's cumulative request maximum.
/// Wall time is a deadline, not a cumulative currency, so the returned value is always `0`.
pub(crate) fn usage_including_spent(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    account: &StoredAccount,
    exclude_self: Option<BudgetUsage>,
) -> Result<BudgetUsage, StorageError> {
    let active = active_reserved(tx, profile_id, account.kind, &account.account_id)?;
    let (active_usd, active_tokens, active_steps) = match exclude_self {
        Some(own) => (
            active
                .usd_micros
                .checked_sub(own.usd_micros)
                .ok_or_else(|| invalid("active reserve accounting underflow"))?,
            active
                .tokens
                .checked_sub(own.tokens)
                .ok_or_else(|| invalid("active reserve accounting underflow"))?,
            active
                .steps
                .checked_sub(own.steps)
                .ok_or_else(|| invalid("active reserve accounting underflow"))?,
        ),
        None => (active.usd_micros, active.tokens, active.steps),
    };
    Ok(BudgetUsage {
        usd_micros: account
            .spent
            .usd_micros
            .checked_add(active_usd)
            .ok_or_else(|| invalid("usage usd_micros overflow"))?,
        tokens: account
            .spent
            .tokens
            .checked_add(active_tokens)
            .ok_or_else(|| invalid("usage tokens overflow"))?,
        wall_time_ms: 0,
        steps: account
            .spent
            .steps
            .checked_add(active_steps)
            .ok_or_else(|| invalid("usage steps overflow"))?,
    })
}

pub(crate) fn create_balance(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    account: &StoredAccount,
) -> Result<super::model::BudgetAccountBalance, StorageError> {
    let reserved = active_reserved(tx, profile_id, account.kind, &account.account_id)?;
    let available_usd_micros = if account.locked {
        0
    } else {
        account
            .limit
            .usd_micros
            .saturating_sub(account.spent.usd_micros)
            .saturating_sub(reserved.usd_micros)
    };
    let available_tokens = if account.locked {
        0
    } else {
        account
            .limit
            .tokens
            .saturating_sub(account.spent.tokens)
            .saturating_sub(reserved.tokens)
    };
    let available_steps = if account.locked {
        0
    } else {
        account
            .limit
            .steps
            .saturating_sub(account.spent.steps)
            .saturating_sub(reserved.steps)
    };
    let wall_deadline_ms =
        effective_deadline(account.limit, account.started_at_ms, account.expires_at_ms)?;
    Ok(super::model::BudgetAccountBalance {
        limit: account.limit,
        spent: account.spent,
        reserved,
        available_usd_micros,
        available_tokens,
        available_steps,
        wall_deadline_ms,
        locked: account.locked,
    })
}

pub(crate) fn reservation_account_keys(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    owner_id: &str,
    method: &str,
    operation_key: &str,
) -> Result<Vec<(AccountKind, String)>, StorageError> {
    let scope_params = [
        text(profile_id),
        text(owner_id),
        text(method),
        text(operation_key),
    ];
    let count_i64 = scalar_i64(
        tx,
        "SELECT COUNT(*) FROM _guanxi_budget_reservation_accounts WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &scope_params,
    )?;
    if count_i64 < 0 {
        return Err(invalid("reservation account count is invalid"));
    }
    let count = match usize::try_from(count_i64) {
        Ok(value) if value <= MAX_BUDGET_ACCOUNTS => value,
        _ => return Err(invalid("reservation account count is invalid")),
    };
    let mut keys = Vec::with_capacity(count);
    for offset in 0..count_i64 {
        let mut params = scope_params.to_vec();
        params.push(integer(offset));
        let row = tx.query_row(
            "SELECT account_kind, account_id FROM _guanxi_budget_reservation_accounts WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ? ORDER BY account_kind, account_id LIMIT 1 OFFSET ?;",
            &params,
        )?;
        keys.push((
            AccountKind::parse_db(row.get_text(0)?)?,
            row.get_text(1)?.to_owned(),
        ));
    }
    Ok(keys)
}

pub(crate) fn load_reservation(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    owner_id: &str,
    method: &str,
    operation_key: &str,
) -> Result<Option<StoredReservation>, StorageError> {
    let params = [
        text(profile_id),
        text(owner_id),
        text(method),
        text(operation_key),
    ];
    let count = scalar_i64(
        tx,
        "SELECT COUNT(*) FROM _guanxi_budget_reservations WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    if count == 0 {
        return Ok(None);
    }
    if count != 1 {
        return Err(invalid("duplicate budget reservation row"));
    }
    let row = tx.query_row(
        "SELECT material_digest, state, request_usd_micros, request_tokens, request_wall_time_ms, request_steps, confirmation_id, actual_usd_micros, actual_tokens, actual_wall_time_ms, actual_steps, dispute_reason
         FROM _guanxi_budget_reservations
         WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    let material_digest = row.get_text(0)?.to_owned();
    let state = ReservationState::parse_db(row.get_text(1)?)?;
    let request_max = usage_from_row(&row, 2)?;
    let confirmation_id = optional_text(&row, 6)?;
    let actual_fields = [
        optional_counter(&row, 7)?,
        optional_counter(&row, 8)?,
        optional_counter(&row, 9)?,
        optional_counter(&row, 10)?,
    ];
    let actual = match actual_fields {
        [Some(usd_micros), Some(tokens), Some(wall_time_ms), Some(steps)] => Some(BudgetUsage {
            usd_micros,
            tokens,
            wall_time_ms,
            steps,
        }),
        [None, None, None, None] => None,
        _ => return Err(invalid("partial actual usage in reservation")),
    };
    let dispute = match optional_text(&row, 11)? {
        Some(raw) => Some(DisputeReason::parse_db(&raw)?),
        None => None,
    };
    Ok(Some(StoredReservation {
        material_digest,
        state,
        request_max,
        confirmation_id,
        actual,
        dispute,
    }))
}

pub(crate) fn insert_reservation(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    context: &TrustedBudgetContext,
    max_price: BudgetUsage,
    material_digest: &str,
    now_ms: u64,
    accounts: &[NormalizedAccount],
) -> Result<(), StorageError> {
    if accounts.len() > MAX_BUDGET_ACCOUNTS {
        return Err(invalid("too many accounts for one reservation"));
    }
    let mut params = Vec::with_capacity(RESERVATION_INSERT_COLUMN_COUNT);
    params.push(text(profile_id));
    params.push(text(&context.owner_id));
    params.push(text(&context.method));
    params.push(text(&context.operation_key));
    params.push(integer(to_i64(
        context.authority_revision,
        "authority_revision",
    )?));
    params.push(integer(i64::from(context.params_schema_version)));
    params.push(text(&context.canonical_payload_sha256));
    params.push(text(&context.action.grant_id));
    params.push(integer(to_i64(
        context.action.grant_version,
        "grant_version",
    )?));
    params.push(text(&context.action.action_id));
    params.push(text(&context.action.action_sha256));
    params.push(text(&context.action.target_digest));
    params.push(text(&context.action.policy));
    params.push(text(&context.action.actor.owner_user_id));
    params.push(text(&context.action.actor.profile_id));
    params.push(text(&context.action.actor.task_id));
    params.push(text(&context.action.actor.session_id));
    params.push(text(&context.action.actor.executor_id));
    params.push(text(&context.action.actor.executor_version));
    params.push(text(&context.action.actor.artifact_sha256));
    params.push(text(&context.source.source_id));
    match &context.binding {
        Some(binding) => {
            params.push(text(&binding.binding_id));
            params.push(integer(to_i64(binding.binding_version, "binding_version")?));
        }
        None => {
            params.push(SqlValue::Null);
            params.push(SqlValue::Null);
        }
    }
    params.push(text(&context.tariff.tariff_id));
    params.push(integer(to_i64(
        context.tariff.tariff_version,
        "tariff_version",
    )?));
    push_usage(&mut params, max_price)?;
    params.push(text(material_digest));
    params.push(text(ReservationState::Reserved.as_db_str()));
    params.push(integer(to_i64(now_ms, "now_ms")?));
    params.push(SqlValue::Null); // send_marker_at_ms
    params.push(SqlValue::Null); // closed_at_ms
    params.push(SqlValue::Null); // confirmation_id
    params.push(SqlValue::Null); // release_evidence
    params.push(SqlValue::Null); // actual_usd_micros
    params.push(SqlValue::Null); // actual_tokens
    params.push(SqlValue::Null); // actual_wall_time_ms
    params.push(SqlValue::Null); // actual_steps
    params.push(SqlValue::Null); // dispute_reason
    if params.len() != RESERVATION_INSERT_COLUMN_COUNT {
        return Err(invalid("reservation insert parameter count mismatch"));
    }
    let placeholders = vec!["?"; params.len()].join(", ");
    let sql = format!(
        "INSERT INTO _guanxi_budget_reservations ({RESERVATION_INSERT_COLUMNS}) VALUES ({placeholders});"
    );
    tx.execute(&sql, &params)?;

    for account in accounts {
        tx.execute(
            "INSERT INTO _guanxi_budget_reservation_accounts (profile_id, owner_id, method, operation_key, account_kind, account_id) VALUES (?, ?, ?, ?, ?, ?);",
            &[
                text(profile_id),
                text(&context.owner_id),
                text(&context.method),
                text(&context.operation_key),
                text(account.kind.as_db_str()),
                text(&account.account_id),
            ],
        )?;
    }
    Ok(())
}

impl ScopeRef<'_> {
    fn params(self) -> [SqlValue; 4] {
        [
            text(self.profile_id),
            text(self.owner_id),
            text(self.method),
            text(self.operation_key),
        ]
    }
}

pub(crate) fn mark_possible_send(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    owner_id: &str,
    method: &str,
    operation_key: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let params = [
        integer(to_i64(now_ms, "now_ms")?),
        text(profile_id),
        text(owner_id),
        text(method),
        text(operation_key),
    ];
    let changed = tx.execute(
        "UPDATE _guanxi_budget_reservations SET state = 'possible_send', send_marker_at_ms = ? WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ? AND state = 'reserved';",
        &params,
    )?;
    if changed != 1 {
        return Err(invalid("possible-send marker transition failed"));
    }
    Ok(())
}

pub(crate) fn mark_settled(
    tx: &mut StorageTx<'_>,
    scope: ScopeRef<'_>,
    actual: BudgetUsage,
    confirmation_id: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let mut params = Vec::with_capacity(11);
    push_usage(&mut params, actual)?;
    params.push(text(confirmation_id));
    params.push(integer(to_i64(now_ms, "now_ms")?));
    for value in scope.params() {
        params.push(value);
    }
    let changed = tx.execute(
        "UPDATE _guanxi_budget_reservations SET state = 'settled', actual_usd_micros = ?, actual_tokens = ?, actual_wall_time_ms = ?, actual_steps = ?, confirmation_id = ?, closed_at_ms = ?, dispute_reason = NULL, release_evidence = NULL WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    if changed != 1 {
        return Err(invalid("settlement transition failed"));
    }
    Ok(())
}

pub(crate) fn mark_disputed_with_actual(
    tx: &mut StorageTx<'_>,
    scope: ScopeRef<'_>,
    actual: BudgetUsage,
    confirmation_id: &str,
    reason: DisputeReason,
    now_ms: u64,
) -> Result<(), StorageError> {
    let mut params = Vec::with_capacity(11);
    push_usage(&mut params, actual)?;
    params.push(text(confirmation_id));
    params.push(integer(to_i64(now_ms, "now_ms")?));
    params.push(text(reason.as_db_str()));
    for value in scope.params() {
        params.push(value);
    }
    let changed = tx.execute(
        "UPDATE _guanxi_budget_reservations SET state = 'disputed', actual_usd_micros = ?, actual_tokens = ?, actual_wall_time_ms = ?, actual_steps = ?, confirmation_id = ?, closed_at_ms = ?, dispute_reason = ? WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    if changed != 1 {
        return Err(invalid("disputed transition failed"));
    }
    Ok(())
}

pub(crate) fn mark_disputed_conservative(
    tx: &mut StorageTx<'_>,
    scope: ScopeRef<'_>,
    actual: BudgetUsage,
    confirmation_id: &str,
    reason: DisputeReason,
    now_ms: u64,
) -> Result<(), StorageError> {
    let mut params = Vec::with_capacity(11);
    push_usage(&mut params, actual)?;
    params.push(text(confirmation_id));
    params.push(integer(to_i64(now_ms, "now_ms")?));
    params.push(text(reason.as_db_str()));
    for value in scope.params() {
        params.push(value);
    }
    let changed = tx.execute(
        "UPDATE _guanxi_budget_reservations SET state = 'disputed', actual_usd_micros = ?, actual_tokens = ?, actual_wall_time_ms = ?, actual_steps = ?, confirmation_id = COALESCE(confirmation_id, ?), closed_at_ms = ?, dispute_reason = ? WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    if changed != 1 {
        return Err(invalid("conservative dispute transition failed"));
    }
    Ok(())
}

pub(crate) fn mark_disputed_preserve(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    owner_id: &str,
    method: &str,
    operation_key: &str,
    reason: DisputeReason,
    now_ms: u64,
) -> Result<(), StorageError> {
    let params = [
        text(reason.as_db_str()),
        integer(to_i64(now_ms, "now_ms")?),
        text(profile_id),
        text(owner_id),
        text(method),
        text(operation_key),
    ];
    let changed = tx.execute(
        "UPDATE _guanxi_budget_reservations SET state = 'disputed', dispute_reason = ?, closed_at_ms = ? WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    if changed != 1 {
        return Err(invalid("dispute lock transition failed"));
    }
    Ok(())
}

pub(crate) fn mark_cancelled(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    owner_id: &str,
    method: &str,
    operation_key: &str,
    evidence: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let params = [
        text(evidence),
        integer(to_i64(now_ms, "now_ms")?),
        text(profile_id),
        text(owner_id),
        text(method),
        text(operation_key),
    ];
    let changed = tx.execute(
        "UPDATE _guanxi_budget_reservations SET state = 'cancelled', release_evidence = ?, closed_at_ms = ?, dispute_reason = NULL WHERE profile_id = ? AND owner_id = ? AND method = ? AND operation_key = ?;",
        &params,
    )?;
    if changed != 1 {
        return Err(invalid("cancellation transition failed"));
    }
    Ok(())
}

fn saturating_spent(current: u64, add: u64) -> (u64, bool) {
    match current.checked_add(add) {
        Some(sum) if sum <= MAX_DB_COUNTER => (sum, false),
        _ => (MAX_DB_COUNTER, true),
    }
}

/// Charges actual usage to every reservation account exactly once and reports counter overflow.
pub(crate) fn charge_accounts(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    keys: &[(AccountKind, String)],
    actual: BudgetUsage,
) -> Result<bool, StorageError> {
    let mut overflow = false;
    for (kind, account_id) in keys {
        let Some(stored) = load_account(tx, profile_id, *kind, account_id)? else {
            return Err(invalid("reservation account missing while charging"));
        };
        let (usd, usd_overflow) = saturating_spent(stored.spent.usd_micros, actual.usd_micros);
        let (tokens, token_overflow) = saturating_spent(stored.spent.tokens, actual.tokens);
        let (steps, step_overflow) = saturating_spent(stored.spent.steps, actual.steps);
        overflow |= usd_overflow || token_overflow || step_overflow;
        let params = [
            integer(to_i64(usd, "usd_micros")?),
            integer(to_i64(tokens, "tokens")?),
            integer(to_i64(steps, "steps")?),
            text(profile_id),
            text(kind.as_db_str()),
            text(account_id),
        ];
        let changed = tx.execute(
            "UPDATE _guanxi_budget_accounts SET spent_usd_micros = ?, spent_tokens = ?, spent_steps = ? WHERE profile_id = ? AND account_kind = ? AND account_id = ?;",
            &params,
        )?;
        if changed != 1 {
            return Err(invalid("budget account charge update failed"));
        }
    }
    Ok(overflow)
}

/// Persistently locks affected accounts until explicit resolution is implemented outside stage 1.
pub(crate) fn lock_accounts(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    keys: &[(AccountKind, String)],
    reason: DisputeReason,
) -> Result<(), StorageError> {
    for (kind, account_id) in keys {
        let changed = tx.execute(
            "UPDATE _guanxi_budget_accounts SET locked = 1, lock_reason = COALESCE(lock_reason, ?) WHERE profile_id = ? AND account_kind = ? AND account_id = ?;",
            &[
                text(reason.as_db_str()),
                text(profile_id),
                text(kind.as_db_str()),
                text(account_id),
            ],
        )?;
        if changed != 1 {
            return Err(invalid("budget account lock update failed"));
        }
    }
    Ok(())
}

/// Checked coverage of existing active reserves (including the calling reservation itself).
pub(crate) fn active_covers_limit(
    spent: BudgetUsage,
    reserved: BudgetUsage,
    limit: BudgetUsage,
) -> Result<bool, StorageError> {
    cumulative_fits(spent, reserved, BudgetUsage::default(), limit)
}
