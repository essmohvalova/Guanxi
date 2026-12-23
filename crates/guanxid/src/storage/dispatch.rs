//! First delivery-domain stage for outbox events (`#107`, paired with `#102`).
//!
//! All transitions are typed `StorageTx` operations on one already-open profile transaction.
//! They never open/commit transactions, never copy the outbox payload (the canonical payload
//! stays in `atomic_outbox`), never accept SQL/closures from clients, and never perform
//! recipient I/O inside a transaction. Trusted authority/coverage accounting is supplied by a
//! narrow in-crate trait that `#105`/`#106` can implement; without that implementation every
//! protected send is refused.
//!
//! A first attempt is marked durable in the same transaction as the assignment CAS before any
//! external byte. After `COMMIT` the immutable [`MarkedAttempt`] (no `Clone`, no serde) passes
//! the final first-byte barrier and is consumed once. A crash after the marker leaves an
//! unresolved attempt (`marked` -> `maybe_sent` on recovery); it can be retried only with a
//! confirmed active dedup/coverage window, otherwise the reservation stays held and the event
//! is visible for authorized reconciliation.
//!
//! Delivery state on `atomic_receipts` remains `not_sent`/`acked` (as constrained by `#102`);
//! [`project_receipt_delivery_state_tx`] truthfully projects `maybe_sent` for a marker without a
//! trusted settlement and leaves clean `#102` databases unchanged.

#![allow(dead_code, clippy::large_enum_variant, clippy::too_many_arguments)]

use guanxi_contract::rpc::DeliveryState;
use guanxi_contract::{is_clean_identifier, is_js_safe_u64};

use crate::authorization::sha256_bytes;
use crate::storage::atomic::TrustedContext;
use crate::storage::{ProfileStorage, SqlRow, SqlValue, StorageError, StorageTx};

/// Schema version stored in `_guanxi_dispatch_meta`.
pub const DISPATCH_SCHEMA_VERSION: u32 = 1;
/// Maximum number of events returned by bounded diagnostics/recovery calls.
pub const MAX_DISPATCH_BATCH: u32 = 100;

const REFUSAL_PREFIX: &str = "dispatch-refusal:";
const DISPATCH_TABLE_COUNT: i64 = 4;
const DISPATCH_TABLE_COUNT_SQL: &str = "SELECT COUNT(*) FROM sqlite_schema
 WHERE type = 'table' AND name IN (
   '_guanxi_dispatch_meta', 'dispatch_events', 'dispatch_attempts', 'dispatch_settlements'
 );";

const DISPATCH_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS _guanxi_dispatch_meta (
        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
        schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
        generation INTEGER NOT NULL CHECK (generation >= 1),
        updated_ms INTEGER NOT NULL CHECK (updated_ms >= 0)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS dispatch_events (
        owner_id TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        method TEXT NOT NULL,
        operation_key TEXT NOT NULL,
        event_id TEXT NOT NULL,
        chain_id TEXT NOT NULL,
        chain_seq INTEGER NOT NULL CHECK (chain_seq >= 1),
        recipient TEXT NOT NULL,
        action_sha256 BLOB NOT NULL CHECK (length(action_sha256) = 32),
        effect_key TEXT NOT NULL,
        billing_key TEXT NOT NULL,
        dedup_window_ms INTEGER NOT NULL CHECK (dedup_window_ms >= 0),
        deadline_ms INTEGER NOT NULL CHECK (deadline_ms >= 0),
        max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1),
        base_backoff_ms INTEGER NOT NULL CHECK (base_backoff_ms >= 0),
        max_backoff_ms INTEGER NOT NULL CHECK (max_backoff_ms >= base_backoff_ms),
        reserve_units INTEGER NOT NULL CHECK (reserve_units >= 0),
        fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch >= 1),
        authority_revision INTEGER NOT NULL CHECK (authority_revision >= 1),
        policy_revision INTEGER NOT NULL CHECK (policy_revision >= 1),
        generation INTEGER NOT NULL CHECK (generation >= 1),
        state TEXT NOT NULL CHECK (state IN (
            'pending', 'waiting_dependency', 'in_flight', 'retry_wait', 'unknown',
            'manual_reconcile', 'acknowledged', 'cancelled', 'blocked', 'reconciled_no_effect'
        )),
        current_attempt INTEGER NOT NULL CHECK (current_attempt >= 0),
        lease_owner TEXT,
        lease_epoch INTEGER CHECK (lease_epoch IS NULL OR lease_epoch >= 1),
        lease_expires_ms INTEGER CHECK (lease_expires_ms IS NULL OR lease_expires_ms >= 0),
        reservation_id TEXT,
        reservation_state TEXT NOT NULL CHECK (reservation_state IN ('none', 'held', 'released', 'settled')),
        last_error_code TEXT NOT NULL,
        retry_after_ms INTEGER NOT NULL CHECK (retry_after_ms >= 0),
        next_attempt_ms INTEGER NOT NULL CHECK (next_attempt_ms >= 0),
        created_ms INTEGER NOT NULL CHECK (created_ms >= 0),
        updated_ms INTEGER NOT NULL CHECK (updated_ms >= 0),
        PRIMARY KEY (owner_id, profile_id, method, operation_key),
        UNIQUE (event_id),
        UNIQUE (owner_id, profile_id, chain_id, chain_seq)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS dispatch_attempts (
        attempt_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        method TEXT NOT NULL,
        operation_key TEXT NOT NULL,
        event_id TEXT NOT NULL,
        attempt_no INTEGER NOT NULL CHECK (attempt_no >= 1),
        executor_id TEXT NOT NULL,
        fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch >= 1),
        authority_revision INTEGER NOT NULL CHECK (authority_revision >= 1),
        policy_revision INTEGER NOT NULL CHECK (policy_revision >= 1),
        generation INTEGER NOT NULL CHECK (generation >= 1),
        recipient TEXT NOT NULL,
        action_sha256 BLOB NOT NULL CHECK (length(action_sha256) = 32),
        effect_key TEXT NOT NULL,
        billing_key TEXT NOT NULL,
        reservation_id TEXT NOT NULL,
        reservation_units INTEGER NOT NULL CHECK (reservation_units >= 0),
        deadline_ms INTEGER NOT NULL CHECK (deadline_ms >= 0),
        state TEXT NOT NULL CHECK (state IN (
            'marked', 'maybe_sent', 'rejected_no_effect', 'unknown', 'acknowledged',
            'cancelled', 'reconciled_no_effect', 'late_ack_evidence', 'disputed'
        )),
        marked_ms INTEGER NOT NULL CHECK (marked_ms >= 0),
        finished_ms INTEGER CHECK (finished_ms IS NULL OR finished_ms >= 0),
        confirmation_id TEXT,
        result_sha256 BLOB CHECK (result_sha256 IS NULL OR length(result_sha256) = 32),
        last_error_code TEXT NOT NULL,
        UNIQUE (owner_id, profile_id, method, operation_key, attempt_no, attempt_id),
        UNIQUE (event_id, attempt_no)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS dispatch_settlements (
        owner_id TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        method TEXT NOT NULL,
        operation_key TEXT NOT NULL,
        event_id TEXT NOT NULL,
        attempt_id TEXT NOT NULL,
        confirmation_id TEXT NOT NULL,
        result_sha256 BLOB NOT NULL CHECK (length(result_sha256) = 32),
        actual_units INTEGER NOT NULL CHECK (actual_units >= 0),
        settled_ms INTEGER NOT NULL CHECK (settled_ms >= 0),
        PRIMARY KEY (owner_id, profile_id, method, operation_key),
        UNIQUE (event_id),
        UNIQUE (attempt_id),
        UNIQUE (owner_id, profile_id, confirmation_id)
    ) STRICT;",
];

const EV_PENDING: &str = "pending";
const EV_WAITING: &str = "waiting_dependency";
const EV_IN_FLIGHT: &str = "in_flight";
const EV_RETRY_WAIT: &str = "retry_wait";
const EV_UNKNOWN: &str = "unknown";
const EV_MANUAL: &str = "manual_reconcile";
const EV_ACKED: &str = "acknowledged";
const EV_CANCELLED: &str = "cancelled";
const EV_BLOCKED: &str = "blocked";
const EV_RECONCILED: &str = "reconciled_no_effect";

const ATT_MARKED: &str = "marked";
const ATT_MAYBE_SENT: &str = "maybe_sent";
const ATT_REJECTED: &str = "rejected_no_effect";
const ATT_UNKNOWN: &str = "unknown";
const ATT_ACKED: &str = "acknowledged";
const ATT_CANCELLED: &str = "cancelled";
const ATT_RECONCILED: &str = "reconciled_no_effect";
const ATT_LATE_EVIDENCE: &str = "late_ack_evidence";
const ATT_DISPUTED: &str = "disputed";

/// Sanitized domain refusal encoded in `StorageError::TransactionFailed`.
pub(crate) fn is_dispatch_refusal(error: &StorageError, code: &str) -> bool {
    matches!(error, StorageError::TransactionFailed(msg)
        if msg == &format!("{REFUSAL_PREFIX}{code}"))
}

fn refuse(code: &'static str) -> StorageError {
    StorageError::TransactionFailed(format!("{REFUSAL_PREFIX}{code}"))
}

fn integrity(detail: &'static str) -> StorageError {
    StorageError::IntegrityCheckFailed {
        detail: detail.to_owned(),
    }
}

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.to_owned())
}

fn safe_i64(value: u64, what: &'static str) -> Result<i64, StorageError> {
    if !is_js_safe_u64(value) {
        return Err(StorageError::InvalidConfig(what));
    }
    i64::try_from(value).map_err(|_| StorageError::InvalidConfig(what))
}

fn safe_u64_from_i64(value: i64, detail: &'static str) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| integrity(detail))
}

fn row_text(row: &SqlRow, idx: usize) -> Result<String, StorageError> {
    Ok(row.get_text(idx)?.to_owned())
}

fn row_opt_text(row: &SqlRow, idx: usize) -> Result<Option<String>, StorageError> {
    match row.get(idx) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Text(value)) => Ok(Some(value.clone())),
        Some(_) => Err(integrity("expected nullable text column")),
    }
}

fn row_opt_u64(row: &SqlRow, idx: usize) -> Result<Option<u64>, StorageError> {
    match row.get(idx) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Integer(value)) => {
            Ok(Some(safe_u64_from_i64(*value, "negative unsigned column")?))
        }
        Some(_) => Err(integrity("expected nullable integer column")),
    }
}

fn row_digest(row: &SqlRow, idx: usize) -> Result<[u8; 32], StorageError> {
    let Some(SqlValue::Blob(bytes)) = row.get(idx) else {
        return Err(integrity("expected digest blob"));
    };
    if bytes.len() != 32 {
        return Err(integrity("invalid digest length"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn row_opt_digest(row: &SqlRow, idx: usize) -> Result<Option<[u8; 32]>, StorageError> {
    match row.get(idx) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Blob(_)) => Ok(Some(row_digest(row, idx)?)),
        Some(_) => Err(integrity("expected nullable digest blob")),
    }
}

fn count(tx: &StorageTx<'_>, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    tx.query_row(sql, params)?.get_i64(0)
}

fn require_trusted_context(ctx: &TrustedContext) -> Result<(), StorageError> {
    if !is_clean_identifier(ctx.owner_id(), 256)
        || ctx.authority_revision() == 0
        || ctx.profile_id().as_str().is_empty()
    {
        return Err(StorageError::InvalidConfig("invalid trusted context"));
    }
    Ok(())
}

fn file_profile(tx: &StorageTx<'_>) -> Result<String, StorageError> {
    let row = tx.query_row(
        "SELECT profile_id FROM _guanxi_storage_meta WHERE singleton_id = 1;",
        &[],
    )?;
    row_text(&row, 0)
}

fn require_dispatch_schema(tx: &StorageTx<'_>) -> Result<u64, StorageError> {
    let tables = count(tx, DISPATCH_TABLE_COUNT_SQL, &[])?;
    if tables == 0 {
        return Err(StorageError::IncompatibleSchema {
            found: 0,
            expected: DISPATCH_SCHEMA_VERSION,
        });
    }
    if tables != DISPATCH_TABLE_COUNT {
        return Err(integrity("incomplete dispatch schema"));
    }
    let meta_rows = count(
        tx,
        "SELECT COUNT(*) FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
        &[],
    )?;
    if meta_rows != 1 {
        return Err(integrity("dispatch metadata row missing"));
    }
    let row = tx.query_row(
        "SELECT schema_version, generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
        &[],
    )?;
    let version = u32::try_from(row.get_i64(0)?).map_err(|_| StorageError::IncompatibleSchema {
        found: 0,
        expected: DISPATCH_SCHEMA_VERSION,
    })?;
    if version != DISPATCH_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchema {
            found: version,
            expected: DISPATCH_SCHEMA_VERSION,
        });
    }
    let generation = safe_u64_from_i64(row.get_i64(1)?, "invalid dispatch generation")?;
    if generation == 0 {
        return Err(integrity("invalid dispatch generation"));
    }
    Ok(generation)
}

fn verify_profile_schema(tx: &StorageTx<'_>, ctx: &TrustedContext) -> Result<u64, StorageError> {
    require_trusted_context(ctx)?;
    if file_profile(tx)? != ctx.profile_id().as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    require_dispatch_schema(tx)
}

/// Creates the dispatch companion schema in the caller's transaction.
pub fn migrate_dispatch_tx(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    let tables = count(tx, DISPATCH_TABLE_COUNT_SQL, &[])?;
    if tables == DISPATCH_TABLE_COUNT {
        require_dispatch_schema(tx)?;
        return Ok(());
    }
    if tables != 0 {
        return Err(integrity("incomplete dispatch schema"));
    }
    let atomic_meta = count(
        tx,
        "SELECT COUNT(*) FROM sqlite_schema
         WHERE type = 'table' AND name IN ('_guanxi_atomic_meta', 'atomic_receipts', 'atomic_outbox');",
        &[],
    )?;
    if atomic_meta != 3 {
        return Err(StorageError::IncompatibleSchema {
            found: 0,
            expected: DISPATCH_SCHEMA_VERSION,
        });
    }
    for &ddl in DISPATCH_DDL {
        tx.execute(ddl, &[])?;
    }
    tx.execute(
        "INSERT INTO _guanxi_dispatch_meta (singleton_id, schema_version, generation, updated_ms)
         VALUES (1, ?1, 1, 0);",
        &[SqlValue::Integer(i64::from(DISPATCH_SCHEMA_VERSION))],
    )?;
    Ok(())
}

/// Convenience migration wrapper for callers owning `ProfileStorage` before writer start.
pub fn migrate(storage: &mut ProfileStorage) -> Result<(), StorageError> {
    let profile_id = storage.profile_id().clone();
    storage.with_transaction(|tx| {
        if file_profile(tx)? != profile_id.as_str() {
            return Err(StorageError::ProfileMismatch);
        }
        migrate_dispatch_tx(tx)
    })
}

/// Computes the stable action fingerprint bound to recipient and action bytes.
pub fn action_fingerprint(recipient: &str, action: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(24 + recipient.len() + action.len());
    buf.extend_from_slice(b"guanxi.dispatch.action.v1\0");
    buf.extend_from_slice(&(recipient.len() as u64).to_be_bytes());
    buf.extend_from_slice(recipient.as_bytes());
    buf.extend_from_slice(&(action.len() as u64).to_be_bytes());
    buf.extend_from_slice(action);
    sha256_bytes(&buf)
}

/// Trusted action facts passed to the `#106`-boundary inside the marker transaction.
pub struct AttemptFacts<'a> {
    pub owner_id: &'a str,
    pub profile_id: &'a str,
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub attempt_no: u64,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub fencing_epoch: u64,
    pub authority_revision: u64,
    pub policy_revision: u64,
    pub generation: u64,
    pub reserve_units: i64,
    pub deadline_ms: u64,
    pub now_ms: u64,
    pub is_retry: bool,
    pub prior_outcome_ambiguous: bool,
    pub reservation_id: Option<&'a str>,
}

/// `#105` first-launch partial marker request (only `Marked` permits a first launch).
pub struct MarkPossibleSend<'a> {
    pub owner_id: &'a str,
    pub profile_id: &'a str,
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub attempt_no: u64,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub reserve_units: i64,
    pub now_ms: u64,
    pub deadline_ms: u64,
}

/// `#105` retry coverage check request (no new reserve is created).
pub struct RetryCoverageRequest<'a> {
    pub owner_id: &'a str,
    pub profile_id: &'a str,
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub attempt_no: u64,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub reservation_id: &'a str,
    pub now_ms: u64,
    pub deadline_ms: u64,
}

/// `#105` usage confirmation request keyed by the original operation scope.
pub struct UsageConfirmation<'a> {
    pub owner_id: &'a str,
    pub profile_id: &'a str,
    pub method: &'a str,
    pub operation_key: &'a str,
    pub confirmation_id: &'a str,
    pub actual_units: i64,
    pub now_ms: u64,
}

/// `#105` reservation cancellation request for proven no-effect outcomes.
pub struct CancelReservation<'a> {
    pub owner_id: &'a str,
    pub profile_id: &'a str,
    pub method: &'a str,
    pub operation_key: &'a str,
    pub reservation_id: &'a str,
    pub now_ms: u64,
}

/// Result of `#106` verification/reauthorization of actual parameters and authority.
pub enum Verification {
    Verified,
    Denied(&'static str),
}

/// Result of `#105` first-launch reservation marker.
pub enum MarkPossibleSendOutcome {
    Marked {
        reservation_id: String,
        reservation_units: i64,
    },
    Denied(&'static str),
}

/// Result of `#105` dedup/billing coverage check for a retry with the held reservation.
pub enum CoverageOutcome {
    Covered {
        reservation_id: String,
        effect_key: String,
        billing_key: String,
        dedup_until_ms: u64,
    },
    NotCovered(&'static str),
}

/// Narrow typed transaction boundary for future `#105`/`#106` integration.
///
/// Implementations only receive the caller's open `StorageTx`; they must not open another
/// connection to the same profile or perform network I/O inside these methods.
pub trait DispatchGuard {
    fn verify_attempt(
        &mut self,
        tx: &mut StorageTx<'_>,
        facts: &AttemptFacts<'_>,
    ) -> Result<Verification, StorageError>;

    fn mark_possible_send(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &MarkPossibleSend<'_>,
    ) -> Result<MarkPossibleSendOutcome, StorageError>;

    fn check_coverage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &RetryCoverageRequest<'_>,
    ) -> Result<CoverageOutcome, StorageError>;

    fn confirm_usage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &UsageConfirmation<'_>,
    ) -> Result<(), StorageError>;

    fn cancel_reservation(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &CancelReservation<'_>,
    ) -> Result<(), StorageError>;
}

/// Final first-byte barrier serialized by the core with cancel/revoke decisions.
pub trait FirstByteBarrier {
    fn allow_first_byte(&mut self, view: &AttemptView<'_>) -> Result<(), &'static str>;
}

/// Registration metadata for one existing `#102` receipt/outbox event.
pub struct EventSpec<'a> {
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub chain_id: &'a str,
    pub chain_seq: u64,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub dedup_window_ms: u64,
    pub deadline_ms: u64,
    pub max_attempts: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub reserve_units: i64,
    pub fencing_epoch: u64,
    pub authority_revision: u64,
    pub policy_revision: u64,
    pub expected_generation: u64,
    pub now_ms: u64,
}

/// Outcome of registering an event against existing `#102` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationOutcome {
    Registered,
    AlreadyRegistered,
    DuplicateSequence,
    Refused(&'static str),
}

/// CAS request to durably mark one attempt before any external byte.
pub struct MarkRequest<'a> {
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub executor_id: &'a str,
    pub fencing_epoch: u64,
    pub authority_revision: u64,
    pub policy_revision: u64,
    pub expected_generation: u64,
    pub expected_attempt: u64,
    pub expected_deadline_ms: u64,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub lease_ms: u64,
    pub now_ms: u64,
}

/// Read-only view of an immutable marked attempt passed to the one-shot transport callback.
pub struct AttemptView<'a> {
    pub event_id: &'a str,
    pub attempt_id: &'a str,
    pub attempt_no: u64,
    pub executor_id: &'a str,
    pub fencing_epoch: u64,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub reservation_id: &'a str,
    pub deadline_ms: u64,
    pub dedup_until_ms: Option<u64>,
}

/// Immutable, one-shot marked attempt (no `Clone`, no serde, private construction).
pub struct MarkedAttempt {
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reservation_id: String,
    deadline_ms: u64,
    dedup_until_ms: Option<u64>,
}

impl MarkedAttempt {
    fn view(&self) -> AttemptView<'_> {
        AttemptView {
            event_id: &self.event_id,
            attempt_id: &self.attempt_id,
            attempt_no: self.attempt_no,
            executor_id: &self.executor_id,
            fencing_epoch: self.fencing_epoch,
            recipient: &self.recipient,
            action_sha256: self.action_sha256,
            effect_key: &self.effect_key,
            billing_key: &self.billing_key,
            reservation_id: &self.reservation_id,
            deadline_ms: self.deadline_ms,
            dedup_until_ms: self.dedup_until_ms,
        }
    }
}

/// Result of the durable marker transaction.
#[allow(clippy::large_enum_variant)]
pub enum AttemptDecision {
    Marked(MarkedAttempt),
    Refused(&'static str),
}

/// Capability proving the final barrier denied before the transport callback ran.
pub struct NotSentProof {
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    reservation_id: String,
    reason: &'static str,
}

/// Result of passing the marker through the final first-byte barrier and transport callback.
#[allow(clippy::large_enum_variant)]
pub enum FirstByteDelivery {
    Denied(NotSentProof),
    Observed(SendObservation),
}

/// Transport observation relative to a possible effect. ACK settlement is separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendObservation {
    ConfirmedNotSent {
        code: &'static str,
        retry_after_ms: u64,
    },
    RejectedNoEffect {
        code: &'static str,
        retryable: bool,
        retry_after_ms: u64,
    },
    Ambiguous {
        code: &'static str,
    },
}

/// Consumes the marked attempt through the final barrier and one transport callback.
///
/// No external byte exists before the barrier returns `Ok`; the callback runs strictly after
/// `COMMIT` because `MarkedAttempt` is only returned by the committed marker transaction.
pub fn deliver_marked_attempt<B, F>(
    attempt: MarkedAttempt,
    barrier: &mut B,
    transmit: F,
) -> FirstByteDelivery
where
    B: FirstByteBarrier,
    F: FnOnce(&AttemptView<'_>) -> SendObservation,
{
    let proof_base = NotSentProof {
        event_id: attempt.event_id.clone(),
        attempt_id: attempt.attempt_id.clone(),
        attempt_no: attempt.attempt_no,
        executor_id: attempt.executor_id.clone(),
        fencing_epoch: attempt.fencing_epoch,
        reservation_id: attempt.reservation_id.clone(),
        reason: "denied",
    };
    let view = attempt.view();
    match barrier.allow_first_byte(&view) {
        Err(reason) => {
            let proof = NotSentProof {
                reason,
                ..proof_base
            };
            FirstByteDelivery::Denied(proof)
        }
        Ok(()) => FirstByteDelivery::Observed(transmit(&view)),
    }
}

/// Outcome of aborting a confirmed-not-sent attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortDecision {
    Cancelled,
    Refused(&'static str),
}

/// Transport outcome report bound to the full attempt assignment.
pub struct OutcomeReport<'a> {
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub attempt_id: &'a str,
    pub attempt_no: u64,
    pub executor_id: &'a str,
    pub fencing_epoch: u64,
    pub observation: SendObservation,
}

/// Outcome of recording a transport observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeDecision {
    Recorded,
    AlreadyRecorded,
    EvidenceOnly,
    Disputed(&'static str),
    Denied(&'static str),
}

/// Trusted full-scope acknowledgement/reconciliation evidence (no result payload).
pub struct ConfirmedAck<'a> {
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub attempt_id: &'a str,
    pub attempt_no: u64,
    pub executor_id: &'a str,
    pub fencing_epoch: u64,
    pub reservation_id: &'a str,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub confirmation_id: &'a str,
    pub result_sha256: [u8; 32],
    pub actual_units: i64,
}

/// Outcome of trusted ACK settlement. Never carries the operation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckDecision {
    Settled,
    DuplicateSettled,
    EvidenceRecorded,
    Disputed(&'static str),
    Denied(&'static str),
}

/// Trusted reconciliation evidence that an attempt had no external effect.
pub struct NoEffectReconciliation<'a> {
    pub method: &'a str,
    pub operation_key: &'a str,
    pub event_id: &'a str,
    pub attempt_id: &'a str,
    pub attempt_no: u64,
    pub executor_id: &'a str,
    pub fencing_epoch: u64,
    pub reservation_id: &'a str,
    pub recipient: &'a str,
    pub action_sha256: [u8; 32],
    pub effect_key: &'a str,
    pub billing_key: &'a str,
    pub reconciliation_id: &'a str,
}

/// Outcome of trusted no-effect reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileDecision {
    Reconciled,
    AlreadyReconciled,
    Disputed(&'static str),
    Denied(&'static str),
}

/// Outcome of epoch handoff CAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochDecision {
    Advanced,
    Refused(&'static str),
}

/// Sanitized operator projection of one dispatch event (no payload, no result).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventStatus {
    pub event_id: String,
    pub chain_id: String,
    pub chain_seq: u64,
    pub state: String,
    pub current_attempt: u64,
    pub attempts_recorded: u64,
    pub reservation_state: String,
    pub last_error_code: String,
    pub retry_after_ms: u64,
    pub next_attempt_ms: u64,
    pub current_attempt_state: Option<String>,
    pub settled: bool,
}

/// Keyset cursor for bounded diagnostics pagination over `(chain_id, chain_seq, event_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventCursor {
    pub chain_id: String,
    pub chain_seq: u64,
    pub event_id: String,
}

/// State filter for bounded operator/recovery diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFilter {
    All,
    /// Excludes terminal states (`acknowledged`, `cancelled`, `reconciled_no_effect`),
    /// keeping pending, waiting, in-flight, retry, unknown, manual_reconcile, and blocked.
    NonTerminal,
}

#[derive(Clone)]
struct EventRow {
    method: String,
    operation_key: String,
    event_id: String,
    chain_id: String,
    chain_seq: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    dedup_window_ms: u64,
    deadline_ms: u64,
    max_attempts: u64,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    reserve_units: i64,
    fencing_epoch: u64,
    authority_revision: u64,
    policy_revision: u64,
    generation: u64,
    state: String,
    current_attempt: u64,
    lease_owner: Option<String>,
    lease_epoch: Option<u64>,
    lease_expires_ms: Option<u64>,
    reservation_id: Option<String>,
    reservation_state: String,
    last_error_code: String,
    retry_after_ms: u64,
    next_attempt_ms: u64,
    created_ms: u64,
    updated_ms: u64,
}

#[derive(Clone)]
struct AttemptRow {
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    authority_revision: u64,
    policy_revision: u64,
    generation: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reservation_id: String,
    reservation_units: i64,
    deadline_ms: u64,
    state: String,
    marked_ms: u64,
    finished_ms: Option<u64>,
    confirmation_id: Option<String>,
    result_sha256: Option<[u8; 32]>,
    last_error_code: String,
}

#[derive(Clone)]
struct SettlementRow {
    event_id: String,
    attempt_id: String,
    confirmation_id: String,
    result_sha256: [u8; 32],
    actual_units: i64,
    settled_ms: u64,
}

const EVENT_SELECT: &str = "SELECT event_id, chain_id, chain_seq, recipient, action_sha256,
    effect_key, billing_key, dedup_window_ms, deadline_ms, max_attempts, base_backoff_ms,
    max_backoff_ms, reserve_units, fencing_epoch, authority_revision, policy_revision,
    generation, state, current_attempt, lease_owner, lease_epoch, lease_expires_ms,
    reservation_id, reservation_state, last_error_code, retry_after_ms, next_attempt_ms,
    created_ms, updated_ms
 FROM dispatch_events
 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;";

fn load_event(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<Option<EventRow>, StorageError> {
    let scope = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(method),
        text(operation_key),
    ];
    let existing = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_events
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if existing == 0 {
        return Ok(None);
    }
    let row = tx.query_row(EVENT_SELECT, &scope)?;
    let state = row_text(&row, 17)?;
    let reservation_state = row_text(&row, 23)?;
    if !valid_event_state(&state) || !valid_reservation_state(&reservation_state) {
        return Err(integrity("invalid dispatch event state"));
    }
    Ok(Some(EventRow {
        method: method.to_owned(),
        operation_key: operation_key.to_owned(),
        event_id: row_text(&row, 0)?,
        chain_id: row_text(&row, 1)?,
        chain_seq: safe_u64_from_i64(row.get_i64(2)?, "invalid chain_seq")?,
        recipient: row_text(&row, 3)?,
        action_sha256: row_digest(&row, 4)?,
        effect_key: row_text(&row, 5)?,
        billing_key: row_text(&row, 6)?,
        dedup_window_ms: safe_u64_from_i64(row.get_i64(7)?, "invalid dedup_window_ms")?,
        deadline_ms: safe_u64_from_i64(row.get_i64(8)?, "invalid deadline_ms")?,
        max_attempts: safe_u64_from_i64(row.get_i64(9)?, "invalid max_attempts")?,
        base_backoff_ms: safe_u64_from_i64(row.get_i64(10)?, "invalid base_backoff_ms")?,
        max_backoff_ms: safe_u64_from_i64(row.get_i64(11)?, "invalid max_backoff_ms")?,
        reserve_units: row.get_i64(12)?,
        fencing_epoch: safe_u64_from_i64(row.get_i64(13)?, "invalid fencing_epoch")?,
        authority_revision: safe_u64_from_i64(row.get_i64(14)?, "invalid authority_revision")?,
        policy_revision: safe_u64_from_i64(row.get_i64(15)?, "invalid policy_revision")?,
        generation: safe_u64_from_i64(row.get_i64(16)?, "invalid generation")?,
        state,
        current_attempt: safe_u64_from_i64(row.get_i64(18)?, "invalid current_attempt")?,
        lease_owner: row_opt_text(&row, 19)?,
        lease_epoch: row_opt_u64(&row, 20)?,
        lease_expires_ms: row_opt_u64(&row, 21)?,
        reservation_id: row_opt_text(&row, 22)?,
        reservation_state,
        last_error_code: row_text(&row, 24)?,
        retry_after_ms: safe_u64_from_i64(row.get_i64(25)?, "invalid retry_after_ms")?,
        next_attempt_ms: safe_u64_from_i64(row.get_i64(26)?, "invalid next_attempt_ms")?,
        created_ms: safe_u64_from_i64(row.get_i64(27)?, "invalid created_ms")?,
        updated_ms: safe_u64_from_i64(row.get_i64(28)?, "invalid updated_ms")?,
    }))
}

fn valid_event_state(state: &str) -> bool {
    matches!(
        state,
        EV_PENDING
            | EV_WAITING
            | EV_IN_FLIGHT
            | EV_RETRY_WAIT
            | EV_UNKNOWN
            | EV_MANUAL
            | EV_ACKED
            | EV_CANCELLED
            | EV_BLOCKED
            | EV_RECONCILED
    )
}

fn valid_reservation_state(state: &str) -> bool {
    matches!(state, "none" | "held" | "released" | "settled")
}

fn load_attempt(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    event_id: &str,
    attempt_no: u64,
) -> Result<Option<AttemptRow>, StorageError> {
    let attempt_no = safe_i64(attempt_no, "attempt_no")?;
    let scope = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(event_id),
        SqlValue::Integer(attempt_no),
    ];
    let existing = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_attempts
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3 AND attempt_no = ?4;",
        &scope,
    )?;
    if existing == 0 {
        return Ok(None);
    }
    let row = tx.query_row(
        "SELECT attempt_id, attempt_no, executor_id, fencing_epoch, authority_revision,
                policy_revision, generation, recipient, action_sha256, effect_key, billing_key,
                reservation_id, reservation_units, deadline_ms, state, marked_ms, finished_ms,
                confirmation_id, result_sha256, last_error_code
         FROM dispatch_attempts
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3 AND attempt_no = ?4;",
        &scope,
    )?;
    let state = row_text(&row, 14)?;
    if !matches!(
        state.as_str(),
        ATT_MARKED
            | ATT_MAYBE_SENT
            | ATT_REJECTED
            | ATT_UNKNOWN
            | ATT_ACKED
            | ATT_CANCELLED
            | ATT_RECONCILED
            | ATT_LATE_EVIDENCE
            | ATT_DISPUTED
    ) {
        return Err(integrity("invalid dispatch attempt state"));
    }
    Ok(Some(AttemptRow {
        attempt_id: row_text(&row, 0)?,
        attempt_no: safe_u64_from_i64(row.get_i64(1)?, "invalid attempt_no")?,
        executor_id: row_text(&row, 2)?,
        fencing_epoch: safe_u64_from_i64(row.get_i64(3)?, "invalid fencing_epoch")?,
        authority_revision: safe_u64_from_i64(row.get_i64(4)?, "invalid authority_revision")?,
        policy_revision: safe_u64_from_i64(row.get_i64(5)?, "invalid policy_revision")?,
        generation: safe_u64_from_i64(row.get_i64(6)?, "invalid generation")?,
        recipient: row_text(&row, 7)?,
        action_sha256: row_digest(&row, 8)?,
        effect_key: row_text(&row, 9)?,
        billing_key: row_text(&row, 10)?,
        reservation_id: row_text(&row, 11)?,
        reservation_units: row.get_i64(12)?,
        deadline_ms: safe_u64_from_i64(row.get_i64(13)?, "invalid deadline_ms")?,
        state,
        marked_ms: safe_u64_from_i64(row.get_i64(15)?, "invalid marked_ms")?,
        finished_ms: row_opt_u64(&row, 16)?,
        confirmation_id: row_opt_text(&row, 17)?,
        result_sha256: row_opt_digest(&row, 18)?,
        last_error_code: row_text(&row, 19)?,
    }))
}

fn load_settlement(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<Option<SettlementRow>, StorageError> {
    let scope = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(method),
        text(operation_key),
    ];
    let existing = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_settlements
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if existing == 0 {
        return Ok(None);
    }
    let row = tx.query_row(
        "SELECT event_id, attempt_id, confirmation_id, result_sha256, actual_units, settled_ms
         FROM dispatch_settlements
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    Ok(Some(SettlementRow {
        event_id: row_text(&row, 0)?,
        attempt_id: row_text(&row, 1)?,
        confirmation_id: row_text(&row, 2)?,
        result_sha256: row_digest(&row, 3)?,
        actual_units: row.get_i64(4)?,
        settled_ms: safe_u64_from_i64(row.get_i64(5)?, "invalid settled_ms")?,
    }))
}

fn atomic_binding_state(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
    event_id: &str,
) -> Result<(String, String), StorageError> {
    let scope = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(method),
        text(operation_key),
    ];
    let receipts = count(
        tx,
        "SELECT COUNT(*) FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if receipts != 1 {
        return Err(refuse("atomic_binding_missing"));
    }
    let row = tx.query_row(
        "SELECT receipt_state, delivery_state, outbox_event_id
         FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if row_text(&row, 0)? != "committed" {
        return Err(integrity("receipt is not committed"));
    }
    let outbox_event_id = row_opt_text(&row, 2)?.ok_or_else(|| refuse("atomic_binding_missing"))?;
    if outbox_event_id != event_id {
        return Err(refuse("atomic_event_mismatch"));
    }
    let receipt_delivery = match row.get(1) {
        None | Some(SqlValue::Null) => "none".to_owned(),
        Some(SqlValue::Text(value)) => value.clone(),
        Some(_) => return Err(integrity("invalid receipt delivery state")),
    };
    let event_scope = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(event_id),
    ];
    let outbox_rows = count(
        tx,
        "SELECT COUNT(*) FROM atomic_outbox
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3;",
        &event_scope,
    )?;
    if outbox_rows != 1 {
        return Err(refuse("atomic_binding_missing"));
    }
    let outbox = tx.query_row(
        "SELECT delivery_state FROM atomic_outbox
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3;",
        &event_scope,
    )?;
    let outbox_state = row_text(&outbox, 0)?;
    if outbox_state != "not_sent" && outbox_state != "acked" {
        return Err(integrity("invalid outbox delivery state"));
    }
    Ok((receipt_delivery, outbox_state))
}

/// Registers one existing `#102` event for delivery without copying its payload.
pub fn register_event_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    spec: &EventSpec<'_>,
) -> Result<RegistrationOutcome, StorageError> {
    let generation = verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(spec.method, 128)
        || !is_clean_identifier(spec.operation_key, 128)
        || !is_clean_identifier(spec.event_id, 256)
        || !is_clean_identifier(spec.chain_id, 256)
        || !is_clean_identifier(spec.recipient, 256)
        || !is_clean_identifier(spec.effect_key, 256)
        || !is_clean_identifier(spec.billing_key, 256)
    {
        return Ok(RegistrationOutcome::Refused("invalid_identifier"));
    }
    if spec.chain_seq == 0
        || spec.fencing_epoch == 0
        || spec.authority_revision == 0
        || spec.policy_revision == 0
        || spec.max_attempts == 0
        || spec.max_attempts > 64
        || spec.reserve_units < 0
        || spec.max_backoff_ms < spec.base_backoff_ms
        || spec.expected_generation == 0
    {
        return Ok(RegistrationOutcome::Refused("invalid_limits"));
    }
    if !is_js_safe_u64(spec.chain_seq)
        || !is_js_safe_u64(spec.dedup_window_ms)
        || !is_js_safe_u64(spec.deadline_ms)
        || !is_js_safe_u64(spec.base_backoff_ms)
        || !is_js_safe_u64(spec.max_backoff_ms)
        || !is_js_safe_u64(spec.now_ms)
        || spec.deadline_ms <= spec.now_ms
        || spec.reserve_units > 9_007_199_254_740_991
    {
        return Ok(RegistrationOutcome::Refused("invalid_time_or_units"));
    }
    if spec.expected_generation != generation {
        return Ok(RegistrationOutcome::Refused("stale_generation"));
    }
    let chain_seq = safe_i64(spec.chain_seq, "chain_seq")?;
    let deadline_ms = safe_i64(spec.deadline_ms, "deadline_ms")?;
    let now_ms = safe_i64(spec.now_ms, "now_ms")?;
    let (receipt_delivery, outbox_state) =
        atomic_binding_state(tx, ctx, spec.method, spec.operation_key, spec.event_id)?;
    if receipt_delivery == "acked" || outbox_state == "acked" {
        return Ok(RegistrationOutcome::Refused("already_acked"));
    }
    if let Some(existing) = load_event(tx, ctx, spec.method, spec.operation_key)? {
        if existing.event_id == spec.event_id
            && existing.chain_id == spec.chain_id
            && existing.chain_seq == spec.chain_seq
            && existing.recipient == spec.recipient
            && existing.action_sha256 == spec.action_sha256
            && existing.effect_key == spec.effect_key
            && existing.billing_key == spec.billing_key
            && existing.deadline_ms == spec.deadline_ms
            && existing.dedup_window_ms == spec.dedup_window_ms
            && existing.max_attempts == u64::from(spec.max_attempts)
            && existing.base_backoff_ms == spec.base_backoff_ms
            && existing.max_backoff_ms == spec.max_backoff_ms
            && existing.fencing_epoch == spec.fencing_epoch
            && existing.authority_revision == spec.authority_revision
            && existing.policy_revision == spec.policy_revision
            && existing.generation == spec.expected_generation
            && existing.reserve_units == spec.reserve_units
        {
            return Ok(RegistrationOutcome::AlreadyRegistered);
        }
        return Ok(RegistrationOutcome::Refused("idempotency_conflict"));
    }
    let same_seq = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_events
         WHERE owner_id = ?1 AND profile_id = ?2 AND chain_id = ?3 AND chain_seq = ?4;",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(spec.chain_id),
            SqlValue::Integer(chain_seq),
        ],
    )?;
    if same_seq != 0 {
        return Ok(RegistrationOutcome::DuplicateSequence);
    }
    let initial_state = if spec.chain_seq == 1 {
        EV_PENDING
    } else {
        EV_WAITING
    };
    let inserted = tx.execute(
        "INSERT INTO dispatch_events (
            owner_id, profile_id, method, operation_key, event_id, chain_id, chain_seq,
            recipient, action_sha256, effect_key, billing_key, dedup_window_ms, deadline_ms,
            max_attempts, base_backoff_ms, max_backoff_ms, reserve_units, fencing_epoch,
            authority_revision, policy_revision, generation, state, current_attempt,
            lease_owner, lease_epoch, lease_expires_ms, reservation_id, reservation_state,
            last_error_code, retry_after_ms, next_attempt_ms, created_ms, updated_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, 0, NULL, NULL, NULL, NULL, 'none', '', 0, 0, ?23, ?23
         );",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(spec.method),
            text(spec.operation_key),
            text(spec.event_id),
            text(spec.chain_id),
            SqlValue::Integer(chain_seq),
            text(spec.recipient),
            SqlValue::Blob(spec.action_sha256.to_vec()),
            text(spec.effect_key),
            text(spec.billing_key),
            SqlValue::Integer(safe_i64(spec.dedup_window_ms, "dedup_window_ms")?),
            SqlValue::Integer(deadline_ms),
            SqlValue::Integer(i64::from(spec.max_attempts)),
            SqlValue::Integer(safe_i64(spec.base_backoff_ms, "base_backoff_ms")?),
            SqlValue::Integer(safe_i64(spec.max_backoff_ms, "max_backoff_ms")?),
            SqlValue::Integer(spec.reserve_units),
            SqlValue::Integer(safe_i64(spec.fencing_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(spec.authority_revision, "authority_revision")?),
            SqlValue::Integer(safe_i64(spec.policy_revision, "policy_revision")?),
            SqlValue::Integer(safe_i64(spec.expected_generation, "generation")?),
            text(initial_state),
            SqlValue::Integer(now_ms),
        ],
    )?;
    if inserted != 1 {
        return Err(refuse("event_insert_failed"));
    }
    Ok(RegistrationOutcome::Registered)
}

fn update_event_diag(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    event: &EventRow,
    new_state: &str,
    code: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let updated = tx.execute(
        "UPDATE dispatch_events
         SET state = ?1, last_error_code = ?2, updated_ms = ?3,
             lease_owner = NULL, lease_epoch = NULL, lease_expires_ms = NULL
         WHERE owner_id = ?4 AND profile_id = ?5 AND method = ?6 AND operation_key = ?7
           AND event_id = ?8 AND state = ?9 AND state != 'in_flight'
           AND current_attempt = ?10 AND lease_owner IS ?11
           AND lease_epoch IS ?12 AND lease_expires_ms IS ?13;",
        &[
            text(new_state),
            text(code),
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event.method),
            text(&event.operation_key),
            text(&event.event_id),
            text(&event.state),
            SqlValue::Integer(safe_i64(event.current_attempt, "current_attempt")?),
            match &event.lease_owner {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            match event.lease_epoch {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_epoch")?),
                None => SqlValue::Null,
            },
            match event.lease_expires_ms {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_expires_ms")?),
                None => SqlValue::Null,
            },
        ],
    )?;
    if updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(())
}

fn count_prior_ambiguous_attempts(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    event_id: &str,
    attempt_no: u64,
) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT COUNT(*) FROM dispatch_attempts
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3
           AND attempt_no != ?4
           AND state NOT IN ('cancelled', 'rejected_no_effect', 'reconciled_no_effect');",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(event_id),
            SqlValue::Integer(safe_i64(attempt_no, "attempt_no")?),
        ],
    )
}

fn count_chain_lower(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    chain_id: &str,
    chain_seq: u64,
) -> Result<(u64, u64), StorageError> {
    let params = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(chain_id),
        SqlValue::Integer(safe_i64(chain_seq, "chain_seq")?),
    ];
    let acked = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_events
         WHERE owner_id = ?1 AND profile_id = ?2 AND chain_id = ?3 AND chain_seq < ?4
           AND state = 'acknowledged';",
        &params,
    )?;
    let blocked = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_events
         WHERE owner_id = ?1 AND profile_id = ?2 AND chain_id = ?3 AND chain_seq < ?4
           AND state IN ('blocked', 'manual_reconcile', 'cancelled', 'reconciled_no_effect');",
        &params,
    )?;
    Ok((
        safe_u64_from_i64(acked, "invalid chain count")?,
        safe_u64_from_i64(blocked, "invalid chain count")?,
    ))
}

fn recover_expired_lease_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    event: &EventRow,
    now_ms: u64,
) -> Result<(), StorageError> {
    if let Some(attempt) = load_attempt(tx, ctx, &event.event_id, event.current_attempt)? {
        if attempt.state == ATT_MARKED {
            let updated = tx.execute(
                "UPDATE dispatch_attempts
                 SET state = 'maybe_sent', last_error_code = 'lease_expired_after_marker'
                 WHERE attempt_id = ?1 AND state = 'marked';",
                &[text(&attempt.attempt_id)],
            )?;
            if updated != 1 {
                return Err(refuse("cas_conflict"));
            }
        }
    }
    let updated = tx.execute(
        "UPDATE dispatch_events
         SET state = 'unknown', last_error_code = 'lease_expired',
             lease_owner = NULL, lease_epoch = NULL, lease_expires_ms = NULL,
             updated_ms = ?1
         WHERE owner_id = ?2 AND profile_id = ?3 AND method = ?4 AND operation_key = ?5
           AND event_id = ?6 AND state = 'in_flight' AND current_attempt = ?7
           AND lease_owner IS ?8 AND lease_epoch IS ?9 AND lease_expires_ms IS ?10
           AND lease_expires_ms IS NOT NULL AND lease_expires_ms <= ?1;",
        &[
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event.method),
            text(&event.operation_key),
            text(&event.event_id),
            SqlValue::Integer(safe_i64(event.current_attempt, "current_attempt")?),
            match &event.lease_owner {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            match event.lease_epoch {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_epoch")?),
                None => SqlValue::Null,
            },
            match event.lease_expires_ms {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_expires_ms")?),
                None => SqlValue::Null,
            },
        ],
    )?;
    if updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(())
}

/// Bounded deterministic recovery: expired in-flight leases become unresolved `unknown` events.
pub fn recover_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    now_ms: u64,
    limit: u32,
) -> Result<u32, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if limit == 0 || limit > MAX_DISPATCH_BATCH {
        return Err(StorageError::InvalidConfig("invalid recovery limit"));
    }
    if !is_js_safe_u64(now_ms) {
        return Err(StorageError::InvalidConfig("invalid time"));
    }
    let now_i64 = safe_i64(now_ms, "now_ms")?;
    let mut recovered = 0u32;
    let mut last_event_id: Option<String> = None;
    while recovered < limit {
        let candidates = match &last_event_id {
            None => count(
                tx,
                "SELECT COUNT(*) FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2 AND state = 'in_flight'
                   AND lease_expires_ms IS NOT NULL AND lease_expires_ms <= ?3;",
                &[
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    SqlValue::Integer(now_i64),
                ],
            )?,
            Some(last) => count(
                tx,
                "SELECT COUNT(*) FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2 AND state = 'in_flight'
                   AND lease_expires_ms IS NOT NULL AND lease_expires_ms <= ?3
                   AND event_id > ?4;",
                &[
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    SqlValue::Integer(now_i64),
                    text(last),
                ],
            )?,
        };
        if candidates == 0 {
            break;
        }
        let row = match &last_event_id {
            None => tx.query_row(
                "SELECT method, operation_key, event_id FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2 AND state = 'in_flight'
                   AND lease_expires_ms IS NOT NULL AND lease_expires_ms <= ?3
                 ORDER BY event_id ASC LIMIT 1;",
                &[
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    SqlValue::Integer(now_i64),
                ],
            )?,
            Some(last) => tx.query_row(
                "SELECT method, operation_key, event_id FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2 AND state = 'in_flight'
                   AND lease_expires_ms IS NOT NULL AND lease_expires_ms <= ?3
                   AND event_id > ?4
                 ORDER BY event_id ASC LIMIT 1;",
                &[
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    SqlValue::Integer(now_i64),
                    text(last),
                ],
            )?,
        };
        let method = row_text(&row, 0)?;
        let operation_key = row_text(&row, 1)?;
        let event_id = row_text(&row, 2)?;
        let Some(event) = load_event(tx, ctx, &method, &operation_key)? else {
            return Err(integrity("recovery event disappeared"));
        };
        if event.event_id != event_id {
            return Err(integrity("recovery event mismatch"));
        }
        recover_expired_lease_tx(tx, ctx, &event, now_ms)?;
        recovered += 1;
        last_event_id = Some(event_id);
    }
    Ok(recovered)
}

/// Durably marks one attempt via assignment/attempt/deadline CAS before any external byte.
pub fn mark_attempt_tx<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    guard: &mut G,
    req: &MarkRequest<'_>,
) -> Result<AttemptDecision, StorageError> {
    let generation = verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(req.method, 128)
        || !is_clean_identifier(req.operation_key, 128)
        || !is_clean_identifier(req.event_id, 256)
        || !is_clean_identifier(req.executor_id, 256)
        || !is_clean_identifier(req.recipient, 256)
        || !is_clean_identifier(req.effect_key, 256)
        || !is_clean_identifier(req.billing_key, 256)
    {
        return Ok(AttemptDecision::Refused("invalid_identifier"));
    }
    if req.fencing_epoch == 0
        || req.authority_revision == 0
        || req.policy_revision == 0
        || req.expected_generation == 0
        || req.lease_ms == 0
    {
        return Ok(AttemptDecision::Refused("invalid_limits"));
    }
    if !is_js_safe_u64(req.now_ms)
        || !is_js_safe_u64(req.lease_ms)
        || !is_js_safe_u64(req.expected_deadline_ms)
    {
        return Ok(AttemptDecision::Refused("invalid_time"));
    }
    let requested_lease_expires_ms = match req.now_ms.checked_add(req.lease_ms) {
        Some(value) if is_js_safe_u64(value) => value,
        _ => return Ok(AttemptDecision::Refused("time_overflow")),
    };
    if req.expected_generation != generation {
        return Ok(AttemptDecision::Refused("stale_generation"));
    }
    let Some(mut event) = load_event(tx, ctx, req.method, req.operation_key)? else {
        return Ok(AttemptDecision::Refused("not_found"));
    };
    if event.event_id != req.event_id {
        return Ok(AttemptDecision::Refused("event_mismatch"));
    }
    if event.state == EV_ACKED {
        return Ok(AttemptDecision::Refused("already_acknowledged"));
    }
    if event.state == EV_CANCELLED || event.state == EV_RECONCILED {
        return Ok(AttemptDecision::Refused("terminal"));
    }
    if event.generation > generation {
        return Err(integrity("event generation exceeds dispatch generation"));
    }
    if req.fencing_epoch < event.fencing_epoch {
        return Ok(AttemptDecision::Refused("stale_epoch"));
    }
    if req.fencing_epoch != event.fencing_epoch {
        return Ok(AttemptDecision::Refused("epoch_mismatch"));
    }
    if req.authority_revision != event.authority_revision
        || req.policy_revision != event.policy_revision
    {
        return Ok(AttemptDecision::Refused("stale_revision"));
    }
    if req.expected_deadline_ms != event.deadline_ms {
        return Ok(AttemptDecision::Refused("deadline_mismatch"));
    }
    if req.recipient != event.recipient
        || req.action_sha256 != event.action_sha256
        || req.effect_key != event.effect_key
        || req.billing_key != event.billing_key
    {
        return Ok(AttemptDecision::Refused("params_mismatch"));
    }
    if req.expected_attempt != event.current_attempt {
        return Ok(AttemptDecision::Refused("attempt_cas_conflict"));
    }
    if event.state == EV_MANUAL {
        return Ok(AttemptDecision::Refused("manual_reconcile"));
    }
    if event.state == EV_BLOCKED {
        return Ok(AttemptDecision::Refused("blocked"));
    }
    if event.state == EV_IN_FLIGHT {
        let Some(lease_expires_at) = event.lease_expires_ms else {
            return Err(integrity("in_flight event missing lease expiry"));
        };
        if lease_expires_at > req.now_ms {
            return Ok(AttemptDecision::Refused("lease_held"));
        }
        recover_expired_lease_tx(tx, ctx, &event, req.now_ms)?;
        event = load_event(tx, ctx, req.method, req.operation_key)?
            .ok_or_else(|| integrity("event disappeared after recovery"))?;
    }
    if event.max_attempts == 0 || event.current_attempt >= event.max_attempts {
        let new_state = if event.state == EV_UNKNOWN || event.reservation_state == "held" {
            EV_MANUAL
        } else {
            EV_BLOCKED
        };
        if new_state != event.state || event.last_error_code != "attempts_exhausted" {
            update_event_diag(tx, ctx, &event, new_state, "attempts_exhausted", req.now_ms)?;
        }
        return Ok(AttemptDecision::Refused("attempts_exhausted"));
    }
    if req.now_ms >= event.deadline_ms {
        let new_state = if event.reservation_state == "held" || event.state == EV_UNKNOWN {
            EV_MANUAL
        } else {
            EV_BLOCKED
        };
        if new_state != event.state || event.last_error_code != "deadline_expired" {
            update_event_diag(tx, ctx, &event, new_state, "deadline_expired", req.now_ms)?;
        }
        return Ok(AttemptDecision::Refused("deadline_expired"));
    }
    if event.state == EV_UNKNOWN && event.reservation_state != "held" {
        return Err(integrity("unknown event without held reservation"));
    }
    let (lower_acked, lower_blocked) =
        count_chain_lower(tx, ctx, &event.chain_id, event.chain_seq)?;
    if lower_acked + 1 < event.chain_seq {
        let code = if lower_blocked > 0 {
            "chain_blocked"
        } else {
            "waiting_dependency"
        };
        if event.state != EV_WAITING || event.last_error_code != code {
            update_event_diag(tx, ctx, &event, EV_WAITING, code, req.now_ms)?;
        }
        return Ok(AttemptDecision::Refused(code));
    }
    if event.state == EV_RETRY_WAIT && req.now_ms < event.next_attempt_ms {
        return Ok(AttemptDecision::Refused("backoff"));
    }
    let reservation_held = event.reservation_state == "held";
    let planned_attempt = event.current_attempt + 1;
    let prior_outcome_ambiguous = event.state == EV_UNKNOWN
        || event.state == EV_MANUAL
        || count_prior_ambiguous_attempts(tx, ctx, &event.event_id, planned_attempt)? > 0;
    let facts = AttemptFacts {
        owner_id: ctx.owner_id(),
        profile_id: ctx.profile_id().as_str(),
        method: req.method,
        operation_key: req.operation_key,
        event_id: &event.event_id,
        attempt_no: planned_attempt,
        recipient: &event.recipient,
        action_sha256: event.action_sha256,
        effect_key: &event.effect_key,
        billing_key: &event.billing_key,
        fencing_epoch: req.fencing_epoch,
        authority_revision: req.authority_revision,
        policy_revision: req.policy_revision,
        generation: req.expected_generation,
        reserve_units: event.reserve_units,
        deadline_ms: event.deadline_ms,
        now_ms: req.now_ms,
        is_retry: event.current_attempt > 0,
        prior_outcome_ambiguous,
        reservation_id: event.reservation_id.as_deref(),
    };
    match guard.verify_attempt(tx, &facts)? {
        Verification::Verified => {}
        Verification::Denied(code) => {
            let new_state = if event.state == EV_UNKNOWN || reservation_held {
                EV_MANUAL
            } else {
                event.state.as_str()
            };
            if new_state != event.state || event.last_error_code != code {
                update_event_diag(tx, ctx, &event, new_state, code, req.now_ms)?;
            }
            return Ok(AttemptDecision::Refused(code));
        }
    }
    let (reservation_id, reservation_units, dedup_until_ms) = if reservation_held {
        let old_reservation = event
            .reservation_id
            .clone()
            .ok_or_else(|| integrity("held reservation missing id"))?;
        if !prior_outcome_ambiguous {
            let Some(prev) = load_attempt(tx, ctx, &event.event_id, event.current_attempt)? else {
                return Err(integrity("held reservation missing prior attempt"));
            };
            if (prev.state != ATT_REJECTED && prev.state != ATT_CANCELLED)
                || prev.reservation_id != old_reservation
                || prev.reservation_units != event.reserve_units
                || prev.recipient != event.recipient
                || prev.action_sha256 != event.action_sha256
                || prev.effect_key != event.effect_key
                || prev.billing_key != event.billing_key
            {
                return Err(integrity(
                    "held reservation without retryable no-effect attempt",
                ));
            }
            (old_reservation, event.reserve_units, None)
        } else {
            let coverage_request = RetryCoverageRequest {
                owner_id: ctx.owner_id(),
                profile_id: ctx.profile_id().as_str(),
                method: req.method,
                operation_key: req.operation_key,
                event_id: &event.event_id,
                attempt_no: planned_attempt,
                recipient: &event.recipient,
                action_sha256: event.action_sha256,
                effect_key: &event.effect_key,
                billing_key: &event.billing_key,
                reservation_id: &old_reservation,
                now_ms: req.now_ms,
                deadline_ms: event.deadline_ms,
            };
            match guard.check_coverage(tx, &coverage_request)? {
                CoverageOutcome::Covered {
                    reservation_id,
                    effect_key,
                    billing_key,
                    dedup_until_ms,
                } => {
                    let window_end = event
                        .created_ms
                        .checked_add(event.dedup_window_ms)
                        .filter(|value| is_js_safe_u64(*value))
                        .ok_or(StorageError::InvalidConfig("dedup window overflow"))?;
                    if reservation_id != old_reservation
                        || effect_key != event.effect_key
                        || billing_key != event.billing_key
                    {
                        update_event_diag(
                            tx,
                            ctx,
                            &event,
                            EV_MANUAL,
                            "coverage_mismatch",
                            req.now_ms,
                        )?;
                        return Ok(AttemptDecision::Refused("coverage_mismatch"));
                    }
                    if dedup_until_ms <= req.now_ms || dedup_until_ms > window_end {
                        update_event_diag(
                            tx,
                            ctx,
                            &event,
                            EV_MANUAL,
                            "coverage_expired",
                            req.now_ms,
                        )?;
                        return Ok(AttemptDecision::Refused("coverage_expired"));
                    }
                    (old_reservation, event.reserve_units, Some(dedup_until_ms))
                }
                CoverageOutcome::NotCovered(code) => {
                    let current_state = if event.state == EV_UNKNOWN || reservation_held {
                        EV_MANUAL
                    } else {
                        event.state.as_str()
                    };
                    let error_code = if code.is_empty() {
                        "coverage_missing"
                    } else {
                        code
                    };
                    if current_state != event.state || event.last_error_code != error_code {
                        update_event_diag(tx, ctx, &event, current_state, error_code, req.now_ms)?;
                    }
                    return Ok(AttemptDecision::Refused(error_code));
                }
            }
        }
    } else {
        let mark_request = MarkPossibleSend {
            owner_id: ctx.owner_id(),
            profile_id: ctx.profile_id().as_str(),
            method: req.method,
            operation_key: req.operation_key,
            event_id: &event.event_id,
            attempt_no: planned_attempt,
            recipient: &event.recipient,
            action_sha256: event.action_sha256,
            effect_key: &event.effect_key,
            billing_key: &event.billing_key,
            reserve_units: event.reserve_units,
            now_ms: req.now_ms,
            deadline_ms: event.deadline_ms,
        };
        match guard.mark_possible_send(tx, &mark_request)? {
            MarkPossibleSendOutcome::Marked {
                reservation_id,
                reservation_units,
            } => {
                if !is_clean_identifier(&reservation_id, 256)
                    || reservation_units != event.reserve_units
                {
                    return Err(refuse("invalid_reservation"));
                }
                (reservation_id, reservation_units, None)
            }
            MarkPossibleSendOutcome::Denied(code) => {
                if event.last_error_code != code {
                    update_event_diag(tx, ctx, &event, &event.state, code, req.now_ms)?;
                }
                return Ok(AttemptDecision::Refused(code));
            }
        }
    };
    let lease_expires_ms = match dedup_until_ms {
        Some(until) => requested_lease_expires_ms.min(until),
        None => requested_lease_expires_ms,
    };
    let attempt_id = format!("att:{}:{}", event.event_id, planned_attempt);
    if !is_clean_identifier(&attempt_id, 256) {
        return Err(refuse("invalid_attempt_id"));
    }
    let updated = tx.execute(
        "UPDATE dispatch_events
         SET state = 'in_flight', current_attempt = ?1, lease_owner = ?2, lease_epoch = ?3,
             lease_expires_ms = ?4, reservation_id = ?5, reservation_state = 'held',
             generation = ?6, last_error_code = '', retry_after_ms = 0, next_attempt_ms = 0,
             updated_ms = ?7
         WHERE owner_id = ?8 AND profile_id = ?9 AND method = ?10 AND operation_key = ?11
           AND event_id = ?12 AND state = ?13 AND current_attempt = ?14
           AND fencing_epoch = ?15 AND authority_revision = ?16 AND policy_revision = ?17
           AND generation = ?18 AND reservation_id IS ?19
           AND deadline_ms = ?20 AND reservation_state = ?21
           AND lease_owner IS ?22 AND lease_epoch IS ?23 AND lease_expires_ms IS ?24;",
        &[
            SqlValue::Integer(safe_i64(planned_attempt, "attempt_no")?),
            text(req.executor_id),
            SqlValue::Integer(safe_i64(req.fencing_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(lease_expires_ms, "lease_expires_ms")?),
            text(&reservation_id),
            SqlValue::Integer(safe_i64(req.expected_generation, "generation")?),
            SqlValue::Integer(safe_i64(req.now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(req.method),
            text(req.operation_key),
            text(&event.event_id),
            text(&event.state),
            SqlValue::Integer(safe_i64(event.current_attempt, "current_attempt")?),
            SqlValue::Integer(safe_i64(req.fencing_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(req.authority_revision, "authority_revision")?),
            SqlValue::Integer(safe_i64(req.policy_revision, "policy_revision")?),
            SqlValue::Integer(safe_i64(event.generation, "generation")?),
            match &event.reservation_id {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            SqlValue::Integer(safe_i64(event.deadline_ms, "deadline_ms")?),
            text(&event.reservation_state),
            match &event.lease_owner {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            match event.lease_epoch {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_epoch")?),
                None => SqlValue::Null,
            },
            match event.lease_expires_ms {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_expires_ms")?),
                None => SqlValue::Null,
            },
        ],
    )?;
    if updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    let inserted = tx.execute(
        "INSERT INTO dispatch_attempts (
            attempt_id, owner_id, profile_id, method, operation_key, event_id, attempt_no,
            executor_id, fencing_epoch, authority_revision, policy_revision, generation,
            recipient, action_sha256, effect_key, billing_key, reservation_id, reservation_units,
            deadline_ms, state, marked_ms, finished_ms, confirmation_id, result_sha256,
            last_error_code
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
            ?19, 'marked', ?20, NULL, NULL, NULL, ''
         );",
        &[
            text(&attempt_id),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(req.method),
            text(req.operation_key),
            text(&event.event_id),
            SqlValue::Integer(safe_i64(planned_attempt, "attempt_no")?),
            text(req.executor_id),
            SqlValue::Integer(safe_i64(req.fencing_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(req.authority_revision, "authority_revision")?),
            SqlValue::Integer(safe_i64(req.policy_revision, "policy_revision")?),
            SqlValue::Integer(safe_i64(req.expected_generation, "generation")?),
            text(&event.recipient),
            SqlValue::Blob(event.action_sha256.to_vec()),
            text(&event.effect_key),
            text(&event.billing_key),
            text(&reservation_id),
            SqlValue::Integer(reservation_units),
            SqlValue::Integer(safe_i64(event.deadline_ms, "deadline_ms")?),
            SqlValue::Integer(safe_i64(req.now_ms, "now_ms")?),
        ],
    )?;
    if inserted != 1 {
        return Err(refuse("attempt_insert_failed"));
    }
    Ok(AttemptDecision::Marked(MarkedAttempt {
        event_id: event.event_id,
        attempt_id,
        attempt_no: planned_attempt,
        executor_id: req.executor_id.to_owned(),
        fencing_epoch: req.fencing_epoch,
        recipient: event.recipient,
        action_sha256: event.action_sha256,
        effect_key: event.effect_key,
        billing_key: event.billing_key,
        reservation_id,
        deadline_ms: event.deadline_ms,
        dedup_until_ms,
    }))
}

/// Cancels a marked attempt only with the capability proving the barrier denied before first byte.
pub fn abort_confirmed_not_sent_tx<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
    proof: NotSentProof,
    guard: &mut G,
    now_ms: u64,
) -> Result<AbortDecision, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(method, 128) || !is_clean_identifier(operation_key, 128) {
        return Ok(AbortDecision::Refused("invalid_identifier"));
    }
    if !is_js_safe_u64(now_ms) {
        return Ok(AbortDecision::Refused("invalid_time"));
    }
    let Some(event) = load_event(tx, ctx, method, operation_key)? else {
        return Ok(AbortDecision::Refused("not_found"));
    };
    if event.event_id != proof.event_id {
        return Ok(AbortDecision::Refused("event_mismatch"));
    }
    let Some(attempt) = load_attempt(tx, ctx, &proof.event_id, proof.attempt_no)? else {
        return Ok(AbortDecision::Refused("attempt_not_found"));
    };
    if attempt.attempt_id != proof.attempt_id
        || attempt.executor_id != proof.executor_id
        || attempt.fencing_epoch != proof.fencing_epoch
        || attempt.reservation_id != proof.reservation_id
    {
        return Ok(AbortDecision::Refused("scope_mismatch"));
    }
    if attempt.state == ATT_CANCELLED && event.state == EV_CANCELLED {
        return Ok(AbortDecision::Cancelled);
    }
    if attempt.state != ATT_MARKED
        || event.state != EV_IN_FLIGHT
        || event.current_attempt != proof.attempt_no
        || event.lease_owner.as_deref() != Some(proof.executor_id.as_str())
        || event.lease_epoch != Some(proof.fencing_epoch)
    {
        return Ok(AbortDecision::Refused("not_cancellable"));
    }
    let Some(lease_expires_at) = event.lease_expires_ms else {
        return Err(integrity("in_flight event missing lease expiry"));
    };
    if lease_expires_at <= now_ms {
        return Ok(AbortDecision::Refused("lease_expired"));
    }
    if count_prior_ambiguous_attempts(tx, ctx, &event.event_id, proof.attempt_no)? > 0 {
        return Ok(AbortDecision::Refused("prior_attempt_ambiguous"));
    }
    guard.cancel_reservation(
        tx,
        &CancelReservation {
            owner_id: ctx.owner_id(),
            profile_id: ctx.profile_id().as_str(),
            method,
            operation_key,
            reservation_id: &proof.reservation_id,
            now_ms,
        },
    )?;
    let attempt_updated = tx.execute(
        "UPDATE dispatch_attempts
         SET state = 'cancelled', finished_ms = ?1, last_error_code = ?2
         WHERE attempt_id = ?3 AND event_id = ?4 AND attempt_no = ?5 AND state = 'marked';",
        &[
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(proof.reason),
            text(&proof.attempt_id),
            text(&proof.event_id),
            SqlValue::Integer(safe_i64(proof.attempt_no, "attempt_no")?),
        ],
    )?;
    if attempt_updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    let event_updated = tx.execute(
        "UPDATE dispatch_events
         SET state = 'cancelled', reservation_state = 'released', last_error_code = ?1,
             retry_after_ms = 0, next_attempt_ms = 0, lease_owner = NULL, lease_epoch = NULL,
             lease_expires_ms = NULL, updated_ms = ?2
         WHERE owner_id = ?3 AND profile_id = ?4 AND method = ?5 AND operation_key = ?6
           AND event_id = ?7 AND state = 'in_flight' AND current_attempt = ?8
           AND lease_owner = ?9 AND lease_epoch = ?10
           AND lease_expires_ms = ?11 AND lease_expires_ms > ?2;",
        &[
            text(proof.reason),
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(method),
            text(operation_key),
            text(&proof.event_id),
            SqlValue::Integer(safe_i64(proof.attempt_no, "attempt_no")?),
            text(&proof.executor_id),
            SqlValue::Integer(safe_i64(proof.fencing_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(lease_expires_at, "lease_expires_ms")?),
        ],
    )?;
    if event_updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(AbortDecision::Cancelled)
}

fn backoff_next_ms(event: &EventRow, attempt_no: u64, retry_after_ms: u64, now_ms: u64) -> u64 {
    let shift = u32::try_from(attempt_no.saturating_sub(1).min(62)).unwrap_or(62);
    let exp = 1u64
        .checked_shl(shift)
        .and_then(|factor| event.base_backoff_ms.checked_mul(factor))
        .map_or(event.max_backoff_ms, |value| {
            value.min(event.max_backoff_ms)
        });
    let digest =
        sha256_bytes(format!("dispatch-jitter:{}:{}", event.event_id, attempt_no).as_bytes());
    let mut raw = 0u64;
    for byte in &digest[..8] {
        raw = (raw << 8) | u64::from(*byte);
    }
    let span = exp / 4;
    let jitter = if span == 0 { 0 } else { raw % (span + 1) };
    let delay = exp.saturating_add(retry_after_ms).saturating_add(jitter);
    now_ms.saturating_add(delay).min(event.deadline_ms)
}

fn finish_attempt_state(
    tx: &mut StorageTx<'_>,
    attempt: &AttemptRow,
    event_id: &str,
    new_state: &str,
    code: &str,
    now_ms: u64,
    confirmation_id: Option<&str>,
    result_sha256: Option<[u8; 32]>,
) -> Result<(), StorageError> {
    let updated = tx.execute(
        "UPDATE dispatch_attempts
         SET state = ?1, finished_ms = ?2, confirmation_id = ?3, result_sha256 = ?4,
             last_error_code = ?5
         WHERE attempt_id = ?6 AND event_id = ?7 AND attempt_no = ?8 AND state = ?9;",
        &[
            text(new_state),
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            match confirmation_id {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            match result_sha256 {
                Some(value) => SqlValue::Blob(value.to_vec()),
                None => SqlValue::Null,
            },
            text(code),
            text(&attempt.attempt_id),
            text(event_id),
            SqlValue::Integer(safe_i64(attempt.attempt_no, "attempt_no")?),
            text(&attempt.state),
        ],
    )?;
    if updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(())
}

/// Records a transport outcome for one attempt; old-executor outcomes only return evidence.
pub fn record_outcome_tx<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    guard: &mut G,
    report: &OutcomeReport<'_>,
    now_ms: u64,
) -> Result<OutcomeDecision, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(report.method, 128)
        || !is_clean_identifier(report.operation_key, 128)
        || !is_clean_identifier(report.event_id, 256)
        || !is_clean_identifier(report.attempt_id, 256)
        || !is_clean_identifier(report.executor_id, 256)
        || report.attempt_no == 0
        || report.fencing_epoch == 0
    {
        return Ok(OutcomeDecision::Denied("invalid_identifier"));
    }
    if !is_js_safe_u64(now_ms) {
        return Ok(OutcomeDecision::Denied("invalid_time"));
    }
    let Some(event) = load_event(tx, ctx, report.method, report.operation_key)? else {
        return Ok(OutcomeDecision::Denied("not_found"));
    };
    if event.event_id != report.event_id {
        return Ok(OutcomeDecision::Denied("event_mismatch"));
    }
    let Some(attempt) = load_attempt(tx, ctx, &event.event_id, report.attempt_no)? else {
        return Ok(OutcomeDecision::Denied("attempt_not_found"));
    };
    if attempt.attempt_id != report.attempt_id
        || attempt.executor_id != report.executor_id
        || attempt.fencing_epoch != report.fencing_epoch
    {
        return Ok(OutcomeDecision::EvidenceOnly);
    }
    if report.attempt_no != event.current_attempt {
        return Ok(OutcomeDecision::EvidenceOnly);
    }
    if event.state != EV_IN_FLIGHT
        || event.lease_owner.as_deref() != Some(report.executor_id)
        || event.lease_epoch != Some(report.fencing_epoch)
    {
        return Ok(OutcomeDecision::Disputed("stale_assignment"));
    }
    let Some(lease_expires_at) = event.lease_expires_ms else {
        return Err(integrity("in_flight event missing lease expiry"));
    };
    if lease_expires_at <= now_ms {
        return Ok(OutcomeDecision::Disputed("lease_expired"));
    }
    if attempt.state != ATT_MARKED {
        return Ok(OutcomeDecision::AlreadyRecorded);
    }
    let now_i64 = safe_i64(now_ms, "now_ms")?;
    let lease_expires_i64 = safe_i64(lease_expires_at, "lease_expires_ms")?;
    match report.observation {
        SendObservation::ConfirmedNotSent {
            code,
            retry_after_ms,
        } => {
            if code.is_empty() || !is_js_safe_u64(retry_after_ms) {
                return Ok(OutcomeDecision::Denied("invalid_observation"));
            }
            let attempts_left = attempt.attempt_no < event.max_attempts;
            let before_deadline = now_ms < event.deadline_ms;
            let planned_next = if attempts_left && before_deadline {
                let next = backoff_next_ms(&event, attempt.attempt_no, retry_after_ms, now_ms);
                (next < event.deadline_ms).then_some(next)
            } else {
                None
            };
            let error_code = if !attempts_left {
                "attempts_exhausted"
            } else if !before_deadline || planned_next.is_none() {
                "deadline_expired"
            } else {
                code
            };
            let (event_state, next_attempt_ms, stored_retry_after, new_reservation_state) =
                if let Some(next) = planned_next {
                    (
                        EV_RETRY_WAIT,
                        next,
                        retry_after_ms,
                        event.reservation_state.as_str(),
                    )
                } else {
                    let prior_ambiguous = count_prior_ambiguous_attempts(
                        tx,
                        ctx,
                        &event.event_id,
                        attempt.attempt_no,
                    )?;
                    if prior_ambiguous == 0 {
                        if event.reservation_state != "held"
                            || event.reservation_id.as_deref()
                                != Some(attempt.reservation_id.as_str())
                        {
                            return Err(integrity("event reservation mismatch"));
                        }
                        guard.cancel_reservation(
                            tx,
                            &CancelReservation {
                                owner_id: ctx.owner_id(),
                                profile_id: ctx.profile_id().as_str(),
                                method: report.method,
                                operation_key: report.operation_key,
                                reservation_id: &attempt.reservation_id,
                                now_ms,
                            },
                        )?;
                        (EV_BLOCKED, 0, 0, "released")
                    } else {
                        (EV_MANUAL, 0, 0, event.reservation_state.as_str())
                    }
                };
            finish_attempt_state(
                tx,
                &attempt,
                &event.event_id,
                ATT_CANCELLED,
                code,
                now_ms,
                None,
                None,
            )?;
            let updated = tx.execute(
                "UPDATE dispatch_events
                 SET state = ?1, reservation_state = ?2, last_error_code = ?3,
                     retry_after_ms = ?4, next_attempt_ms = ?5, lease_owner = NULL,
                     lease_epoch = NULL, lease_expires_ms = NULL, updated_ms = ?6
                 WHERE owner_id = ?7 AND profile_id = ?8 AND method = ?9 AND operation_key = ?10
                   AND event_id = ?11 AND state = 'in_flight' AND current_attempt = ?12
                   AND lease_owner = ?13 AND lease_epoch = ?14
                   AND lease_expires_ms = ?15 AND lease_expires_ms > ?6;",
                &[
                    text(event_state),
                    text(new_reservation_state),
                    text(error_code),
                    SqlValue::Integer(safe_i64(stored_retry_after, "retry_after_ms")?),
                    SqlValue::Integer(safe_i64(next_attempt_ms, "next_attempt_ms")?),
                    SqlValue::Integer(now_i64),
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    text(report.method),
                    text(report.operation_key),
                    text(&event.event_id),
                    SqlValue::Integer(safe_i64(attempt.attempt_no, "attempt_no")?),
                    text(report.executor_id),
                    SqlValue::Integer(safe_i64(report.fencing_epoch, "fencing_epoch")?),
                    SqlValue::Integer(lease_expires_i64),
                ],
            )?;
            if updated != 1 {
                return Err(refuse("cas_conflict"));
            }
            Ok(OutcomeDecision::Recorded)
        }
        SendObservation::RejectedNoEffect {
            code,
            retryable,
            retry_after_ms,
        } => {
            if code.is_empty() || !is_js_safe_u64(retry_after_ms) {
                return Ok(OutcomeDecision::Denied("invalid_observation"));
            }
            let attempts_left = attempt.attempt_no < event.max_attempts;
            let before_deadline = now_ms < event.deadline_ms;
            let planned_next = if retryable && attempts_left && before_deadline {
                let next = backoff_next_ms(&event, attempt.attempt_no, retry_after_ms, now_ms);
                (next < event.deadline_ms).then_some(next)
            } else {
                None
            };
            let error_code = if !retryable {
                "permanent_error"
            } else if !attempts_left {
                "attempts_exhausted"
            } else if !before_deadline || planned_next.is_none() {
                "deadline_expired"
            } else {
                code
            };
            let (event_state, next_attempt_ms, stored_retry_after, new_reservation_state) =
                if let Some(next) = planned_next {
                    (
                        EV_RETRY_WAIT,
                        next,
                        retry_after_ms,
                        event.reservation_state.as_str(),
                    )
                } else {
                    let prior_ambiguous = count_prior_ambiguous_attempts(
                        tx,
                        ctx,
                        &event.event_id,
                        attempt.attempt_no,
                    )?;
                    if prior_ambiguous == 0 {
                        if event.reservation_state != "held"
                            || event.reservation_id.as_deref()
                                != Some(attempt.reservation_id.as_str())
                        {
                            return Err(integrity("event reservation mismatch"));
                        }
                        guard.cancel_reservation(
                            tx,
                            &CancelReservation {
                                owner_id: ctx.owner_id(),
                                profile_id: ctx.profile_id().as_str(),
                                method: report.method,
                                operation_key: report.operation_key,
                                reservation_id: &attempt.reservation_id,
                                now_ms,
                            },
                        )?;
                        (EV_BLOCKED, 0, 0, "released")
                    } else {
                        (EV_MANUAL, 0, 0, event.reservation_state.as_str())
                    }
                };
            finish_attempt_state(
                tx,
                &attempt,
                &event.event_id,
                ATT_REJECTED,
                code,
                now_ms,
                None,
                None,
            )?;
            let updated = tx.execute(
                "UPDATE dispatch_events
                 SET state = ?1, reservation_state = ?2, last_error_code = ?3, retry_after_ms = ?4,
                     next_attempt_ms = ?5, lease_owner = NULL, lease_epoch = NULL,
                     lease_expires_ms = NULL, updated_ms = ?6
                 WHERE owner_id = ?7 AND profile_id = ?8 AND method = ?9 AND operation_key = ?10
                   AND event_id = ?11 AND state = 'in_flight' AND current_attempt = ?12
                   AND lease_owner = ?13 AND lease_epoch = ?14
                   AND lease_expires_ms = ?15 AND lease_expires_ms > ?6;",
                &[
                    text(event_state),
                    text(new_reservation_state),
                    text(error_code),
                    SqlValue::Integer(safe_i64(stored_retry_after, "retry_after_ms")?),
                    SqlValue::Integer(safe_i64(next_attempt_ms, "next_attempt_ms")?),
                    SqlValue::Integer(now_i64),
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    text(report.method),
                    text(report.operation_key),
                    text(&event.event_id),
                    SqlValue::Integer(safe_i64(attempt.attempt_no, "attempt_no")?),
                    text(report.executor_id),
                    SqlValue::Integer(safe_i64(report.fencing_epoch, "fencing_epoch")?),
                    SqlValue::Integer(lease_expires_i64),
                ],
            )?;
            if updated != 1 {
                return Err(refuse("cas_conflict"));
            }
            Ok(OutcomeDecision::Recorded)
        }
        SendObservation::Ambiguous { code } => {
            if code.is_empty() {
                return Ok(OutcomeDecision::Denied("invalid_observation"));
            }
            finish_attempt_state(
                tx,
                &attempt,
                &event.event_id,
                ATT_UNKNOWN,
                code,
                now_ms,
                None,
                None,
            )?;
            let updated = tx.execute(
                "UPDATE dispatch_events
                 SET state = 'unknown', last_error_code = ?1, retry_after_ms = 0,
                     next_attempt_ms = 0, lease_owner = NULL, lease_epoch = NULL,
                     lease_expires_ms = NULL, updated_ms = ?2
                 WHERE owner_id = ?3 AND profile_id = ?4 AND method = ?5 AND operation_key = ?6
                   AND event_id = ?7 AND state = 'in_flight' AND current_attempt = ?8
                   AND lease_owner = ?9 AND lease_epoch = ?10
                   AND lease_expires_ms = ?11 AND lease_expires_ms > ?2;",
                &[
                    text(code),
                    SqlValue::Integer(now_i64),
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    text(report.method),
                    text(report.operation_key),
                    text(&event.event_id),
                    SqlValue::Integer(safe_i64(attempt.attempt_no, "attempt_no")?),
                    text(report.executor_id),
                    SqlValue::Integer(safe_i64(report.fencing_epoch, "fencing_epoch")?),
                    SqlValue::Integer(lease_expires_i64),
                ],
            )?;
            if updated != 1 {
                return Err(refuse("cas_conflict"));
            }
            Ok(OutcomeDecision::Recorded)
        }
    }
}

fn ack_matches_attempt(ack: &ConfirmedAck<'_>, attempt: &AttemptRow) -> bool {
    ack.attempt_id == attempt.attempt_id
        && ack.attempt_no == attempt.attempt_no
        && ack.executor_id == attempt.executor_id
        && ack.fencing_epoch == attempt.fencing_epoch
        && ack.reservation_id == attempt.reservation_id
        && ack.recipient == attempt.recipient
        && ack.action_sha256 == attempt.action_sha256
        && ack.effect_key == attempt.effect_key
        && ack.billing_key == attempt.billing_key
}

fn note_ack_dispute(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    event: &EventRow,
    now_ms: u64,
) -> Result<(), StorageError> {
    let updated = tx.execute(
        "UPDATE dispatch_events SET last_error_code = 'ack_disputed', updated_ms = ?1
         WHERE owner_id = ?2 AND profile_id = ?3 AND method = ?4 AND operation_key = ?5
           AND event_id = ?6
           AND state IN ('pending', 'waiting_dependency', 'in_flight', 'retry_wait',
                         'unknown', 'manual_reconcile', 'blocked');",
        &[
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event.method),
            text(&event.operation_key),
            text(&event.event_id),
        ],
    )?;
    let _ = updated;
    Ok(())
}

fn note_settlement_dispute(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    event: &EventRow,
    code: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    let updated = tx.execute(
        "UPDATE dispatch_events SET last_error_code = ?1, updated_ms = ?2
         WHERE owner_id = ?3 AND profile_id = ?4 AND method = ?5 AND operation_key = ?6
           AND event_id = ?7 AND state = ?8;",
        &[
            text(code),
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event.method),
            text(&event.operation_key),
            text(&event.event_id),
            text(&event.state),
        ],
    )?;
    if updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(())
}

/// Trusted full-scope ACK settlement, idempotent and callable from `WorkClass::Settlement`
/// even after authority revocation. It does not disclose results or restore access.
pub fn settle_ack_tx<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    guard: &mut G,
    ack: &ConfirmedAck<'_>,
    now_ms: u64,
) -> Result<AckDecision, StorageError> {
    settle_ack_inner(tx, ctx, guard, ack, now_ms, |_| None)
}

/// Same as [`settle_ack_tx`], except that when `guard.confirm_usage` commits a persistent budget
/// dispute/account lock and returns `Ok(())`, `dispute_tag` returns `Some(tag)` so this function
/// atomically marks `dispatch_attempts.state = 'disputed'` and `dispatch_events.state =
/// 'manual_reconcile'` (clearing lease, keeping reservation held, and leaving settlements/outbox/
/// receipts unsettled) inside the same SQLCipher transaction.
pub(crate) fn settle_ack_checked_tx<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    guard: &mut G,
    ack: &ConfirmedAck<'_>,
    now_ms: u64,
    dispute_tag: impl FnOnce(&mut G) -> Option<&'static str>,
) -> Result<AckDecision, StorageError> {
    settle_ack_inner(tx, ctx, guard, ack, now_ms, dispute_tag)
}

fn settle_ack_inner<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    guard: &mut G,
    ack: &ConfirmedAck<'_>,
    now_ms: u64,
    dispute_tag: impl FnOnce(&mut G) -> Option<&'static str>,
) -> Result<AckDecision, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(ack.method, 128)
        || !is_clean_identifier(ack.operation_key, 128)
        || !is_clean_identifier(ack.event_id, 256)
        || !is_clean_identifier(ack.attempt_id, 256)
        || !is_clean_identifier(ack.executor_id, 256)
        || !is_clean_identifier(ack.reservation_id, 256)
        || !is_clean_identifier(ack.recipient, 256)
        || !is_clean_identifier(ack.effect_key, 256)
        || !is_clean_identifier(ack.billing_key, 256)
        || !is_clean_identifier(ack.confirmation_id, 256)
        || ack.attempt_no == 0
        || ack.fencing_epoch == 0
        || ack.actual_units < 0
        || ack.actual_units > 9_007_199_254_740_991
        || !is_js_safe_u64(now_ms)
    {
        return Ok(AckDecision::Disputed("invalid_ack"));
    }
    let Some(event) = load_event(tx, ctx, ack.method, ack.operation_key)? else {
        return Ok(AckDecision::Denied("not_found"));
    };
    if event.event_id != ack.event_id {
        return Ok(AckDecision::Denied("event_mismatch"));
    }
    if let Some(settlement) = load_settlement(tx, ctx, ack.method, ack.operation_key)? {
        let Some(attempt) = load_attempt(tx, ctx, &event.event_id, ack.attempt_no)? else {
            return Ok(AckDecision::Disputed("conflicting_settlement"));
        };
        if settlement.event_id != ack.event_id || !ack_matches_attempt(ack, &attempt) {
            return Ok(AckDecision::Disputed("conflicting_settlement"));
        }
        guard.confirm_usage(
            tx,
            &UsageConfirmation {
                owner_id: ctx.owner_id(),
                profile_id: ctx.profile_id().as_str(),
                method: ack.method,
                operation_key: ack.operation_key,
                confirmation_id: ack.confirmation_id,
                actual_units: ack.actual_units,
                now_ms,
            },
        )?;
        let dispute = dispute_tag(guard);
        let settlement_matches = settlement.attempt_id == attempt.attempt_id
            && settlement.confirmation_id == ack.confirmation_id
            && settlement.result_sha256 == ack.result_sha256
            && settlement.actual_units == ack.actual_units;
        if settlement_matches && dispute.is_none() {
            return Ok(AckDecision::DuplicateSettled);
        }
        let code = dispute.unwrap_or("conflicting_settlement");
        note_settlement_dispute(tx, ctx, &event, code, now_ms)?;
        return Ok(AckDecision::Disputed(code));
    }
    let Some(attempt) = load_attempt(tx, ctx, &event.event_id, ack.attempt_no)? else {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(AckDecision::Disputed("attempt_not_found"));
    };
    if !ack_matches_attempt(ack, &attempt) {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(AckDecision::Disputed("ack_scope_mismatch"));
    }
    if attempt.state == ATT_CANCELLED
        || attempt.state == ATT_RECONCILED
        || attempt.state == ATT_REJECTED
    {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(AckDecision::Disputed("ack_after_no_effect"));
    }
    if attempt.state == ATT_DISPUTED {
        guard.confirm_usage(
            tx,
            &UsageConfirmation {
                owner_id: ctx.owner_id(),
                profile_id: ctx.profile_id().as_str(),
                method: ack.method,
                operation_key: ack.operation_key,
                confirmation_id: ack.confirmation_id,
                actual_units: ack.actual_units,
                now_ms,
            },
        )?;
        let _ = dispute_tag(guard);
        return Ok(AckDecision::Disputed("attempt_disputed"));
    }
    if ack.attempt_no != event.current_attempt {
        if attempt.state == ATT_ACKED {
            return Err(integrity("old acknowledged attempt without settlement"));
        }
        if attempt.state == ATT_LATE_EVIDENCE {
            if attempt.confirmation_id.as_deref() == Some(ack.confirmation_id)
                && attempt.result_sha256 == Some(ack.result_sha256)
            {
                return Ok(AckDecision::EvidenceRecorded);
            }
            note_ack_dispute(tx, ctx, &event, now_ms)?;
            return Ok(AckDecision::Disputed("conflicting_old_evidence"));
        }
        let attempt_updated = tx.execute(
            "UPDATE dispatch_attempts
             SET state = 'late_ack_evidence', confirmation_id = ?1, result_sha256 = ?2,
                 finished_ms = ?3, last_error_code = 'ack_evidence_old_attempt'
             WHERE attempt_id = ?4 AND event_id = ?5 AND attempt_no = ?6 AND state = ?7;",
            &[
                text(ack.confirmation_id),
                SqlValue::Blob(ack.result_sha256.to_vec()),
                SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
                text(&attempt.attempt_id),
                text(&event.event_id),
                SqlValue::Integer(safe_i64(ack.attempt_no, "attempt_no")?),
                text(&attempt.state),
            ],
        )?;
        if attempt_updated != 1 {
            return Err(refuse("cas_conflict"));
        }
        let event_updated = tx.execute(
            "UPDATE dispatch_events SET last_error_code = 'ack_evidence_old_attempt',
                 updated_ms = ?1
             WHERE owner_id = ?2 AND profile_id = ?3 AND method = ?4 AND operation_key = ?5
               AND event_id = ?6 AND current_attempt = ?7;",
            &[
                SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
                text(ctx.owner_id()),
                text(ctx.profile_id().as_str()),
                text(ack.method),
                text(ack.operation_key),
                text(&event.event_id),
                SqlValue::Integer(safe_i64(event.current_attempt, "current_attempt")?),
            ],
        )?;
        if event_updated != 1 {
            return Err(refuse("cas_conflict"));
        }
        return Ok(AckDecision::EvidenceRecorded);
    }
    if attempt.state == ATT_ACKED {
        return Err(integrity("acknowledged attempt without settlement"));
    }
    if event.state == EV_ACKED {
        return Err(integrity("acknowledged event without settlement"));
    }
    if event.state == EV_CANCELLED || event.state == EV_RECONCILED {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(AckDecision::Disputed("ack_after_cancel"));
    }
    if attempt.state != ATT_MARKED
        && attempt.state != ATT_MAYBE_SENT
        && attempt.state != ATT_UNKNOWN
    {
        return Ok(AckDecision::Disputed("attempt_state_conflict"));
    }
    if event.state == EV_IN_FLIGHT
        && (event.lease_owner.as_deref() != Some(ack.executor_id)
            || event.lease_epoch != Some(ack.fencing_epoch))
    {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(AckDecision::Disputed("ack_scope_mismatch"));
    }
    if event.reservation_state != "held"
        || event.reservation_id.as_deref() != Some(ack.reservation_id)
    {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(AckDecision::Disputed("reservation_mismatch"));
    }
    let (receipt_delivery, outbox_state) =
        atomic_binding_state(tx, ctx, ack.method, ack.operation_key, ack.event_id)?;
    if outbox_state != "not_sent" || receipt_delivery != "not_sent" {
        return Ok(AckDecision::Disputed("atomic_already_acked"));
    }
    let now_i64 = safe_i64(now_ms, "now_ms")?;
    guard.confirm_usage(
        tx,
        &UsageConfirmation {
            owner_id: ctx.owner_id(),
            profile_id: ctx.profile_id().as_str(),
            method: ack.method,
            operation_key: ack.operation_key,
            confirmation_id: ack.confirmation_id,
            actual_units: ack.actual_units,
            now_ms,
        },
    )?;
    if let Some(tag) = dispute_tag(guard) {
        let attempt_updated = tx.execute(
            "UPDATE dispatch_attempts
             SET state = 'disputed', confirmation_id = ?1, result_sha256 = ?2,
                 finished_ms = ?3, last_error_code = ?4
             WHERE attempt_id = ?5 AND event_id = ?6 AND attempt_no = ?7 AND state = ?8;",
            &[
                text(ack.confirmation_id),
                SqlValue::Blob(ack.result_sha256.to_vec()),
                SqlValue::Integer(now_i64),
                text(tag),
                text(&attempt.attempt_id),
                text(&event.event_id),
                SqlValue::Integer(safe_i64(ack.attempt_no, "attempt_no")?),
                text(&attempt.state),
            ],
        )?;
        if attempt_updated != 1 {
            return Err(refuse("cas_conflict"));
        }
        let event_updated = tx.execute(
            "UPDATE dispatch_events
             SET state = 'manual_reconcile', last_error_code = ?1,
                 retry_after_ms = 0, next_attempt_ms = 0,
                 lease_owner = NULL, lease_epoch = NULL, lease_expires_ms = NULL,
                 updated_ms = ?2
             WHERE owner_id = ?3 AND profile_id = ?4 AND method = ?5 AND operation_key = ?6
               AND event_id = ?7 AND state = ?8 AND current_attempt = ?9
               AND fencing_epoch = ?10 AND deadline_ms = ?11 AND reservation_id = ?12
               AND reservation_state = 'held' AND lease_owner IS ?13
               AND lease_epoch IS ?14 AND lease_expires_ms IS ?15;",
            &[
                text(tag),
                SqlValue::Integer(now_i64),
                text(ctx.owner_id()),
                text(ctx.profile_id().as_str()),
                text(ack.method),
                text(ack.operation_key),
                text(&event.event_id),
                text(&event.state),
                SqlValue::Integer(safe_i64(ack.attempt_no, "attempt_no")?),
                SqlValue::Integer(safe_i64(ack.fencing_epoch, "fencing_epoch")?),
                SqlValue::Integer(safe_i64(event.deadline_ms, "deadline_ms")?),
                text(ack.reservation_id),
                match &event.lease_owner {
                    Some(value) => text(value),
                    None => SqlValue::Null,
                },
                match event.lease_epoch {
                    Some(value) => SqlValue::Integer(safe_i64(value, "lease_epoch")?),
                    None => SqlValue::Null,
                },
                match event.lease_expires_ms {
                    Some(value) => SqlValue::Integer(safe_i64(value, "lease_expires_ms")?),
                    None => SqlValue::Null,
                },
            ],
        )?;
        if event_updated != 1 {
            return Err(refuse("cas_conflict"));
        }
        return Ok(AckDecision::Disputed(tag));
    }
    let attempt_updated = tx.execute(
        "UPDATE dispatch_attempts
         SET state = 'acknowledged', confirmation_id = ?1, result_sha256 = ?2,
             finished_ms = ?3, last_error_code = ''
         WHERE attempt_id = ?4 AND event_id = ?5 AND attempt_no = ?6 AND state = ?7;",
        &[
            text(ack.confirmation_id),
            SqlValue::Blob(ack.result_sha256.to_vec()),
            SqlValue::Integer(now_i64),
            text(&attempt.attempt_id),
            text(&event.event_id),
            SqlValue::Integer(safe_i64(ack.attempt_no, "attempt_no")?),
            text(&attempt.state),
        ],
    )?;
    if attempt_updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    let event_updated = tx.execute(
        "UPDATE dispatch_events
         SET state = 'acknowledged', reservation_state = 'settled', last_error_code = '',
             retry_after_ms = 0, next_attempt_ms = 0, lease_owner = NULL, lease_epoch = NULL,
             lease_expires_ms = NULL, updated_ms = ?1
         WHERE owner_id = ?2 AND profile_id = ?3 AND method = ?4 AND operation_key = ?5
           AND event_id = ?6 AND state = ?7 AND current_attempt = ?8
           AND fencing_epoch = ?9 AND deadline_ms = ?10 AND reservation_id = ?11
           AND reservation_state = 'held' AND lease_owner IS ?12
           AND lease_epoch IS ?13 AND lease_expires_ms IS ?14;",
        &[
            SqlValue::Integer(now_i64),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(ack.method),
            text(ack.operation_key),
            text(&event.event_id),
            text(&event.state),
            SqlValue::Integer(safe_i64(ack.attempt_no, "attempt_no")?),
            SqlValue::Integer(safe_i64(ack.fencing_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(event.deadline_ms, "deadline_ms")?),
            text(ack.reservation_id),
            match &event.lease_owner {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            match event.lease_epoch {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_epoch")?),
                None => SqlValue::Null,
            },
            match event.lease_expires_ms {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_expires_ms")?),
                None => SqlValue::Null,
            },
        ],
    )?;
    if event_updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    let inserted = tx.execute(
        "INSERT INTO dispatch_settlements (
            owner_id, profile_id, method, operation_key, event_id, attempt_id,
            confirmation_id, result_sha256, actual_units, settled_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(ack.method),
            text(ack.operation_key),
            text(&event.event_id),
            text(&attempt.attempt_id),
            text(ack.confirmation_id),
            SqlValue::Blob(ack.result_sha256.to_vec()),
            SqlValue::Integer(ack.actual_units),
            SqlValue::Integer(now_i64),
        ],
    )?;
    if inserted != 1 {
        return Err(refuse("settlement_insert_failed"));
    }
    let outbox_updated = tx.execute(
        "UPDATE atomic_outbox SET delivery_state = 'acked'
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3
           AND delivery_state = 'not_sent';",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event.event_id),
        ],
    )?;
    if outbox_updated != 1 {
        return Err(refuse("atomic_outbox_ack_conflict"));
    }
    let receipt_updated = tx.execute(
        "UPDATE atomic_receipts SET delivery_state = 'acked'
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4
           AND outbox_event_id = ?5 AND delivery_state = 'not_sent';",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(ack.method),
            text(ack.operation_key),
            text(&event.event_id),
        ],
    )?;
    if receipt_updated != 1 {
        return Err(refuse("atomic_receipt_ack_conflict"));
    }
    Ok(AckDecision::Settled)
}

fn no_effect_matches_attempt(rec: &NoEffectReconciliation<'_>, attempt: &AttemptRow) -> bool {
    rec.attempt_id == attempt.attempt_id
        && rec.attempt_no == attempt.attempt_no
        && rec.executor_id == attempt.executor_id
        && rec.fencing_epoch == attempt.fencing_epoch
        && rec.reservation_id == attempt.reservation_id
        && rec.recipient == attempt.recipient
        && rec.action_sha256 == attempt.action_sha256
        && rec.effect_key == attempt.effect_key
        && rec.billing_key == attempt.billing_key
}

/// Trusted reconciliation of a proven no-effect outcome: releases the held reservation once.
pub fn reconcile_no_effect_tx<G: DispatchGuard>(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    guard: &mut G,
    rec: &NoEffectReconciliation<'_>,
    now_ms: u64,
) -> Result<ReconcileDecision, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(rec.method, 128)
        || !is_clean_identifier(rec.operation_key, 128)
        || !is_clean_identifier(rec.event_id, 256)
        || !is_clean_identifier(rec.attempt_id, 256)
        || !is_clean_identifier(rec.executor_id, 256)
        || !is_clean_identifier(rec.reservation_id, 256)
        || !is_clean_identifier(rec.recipient, 256)
        || !is_clean_identifier(rec.effect_key, 256)
        || !is_clean_identifier(rec.billing_key, 256)
        || !is_clean_identifier(rec.reconciliation_id, 256)
        || rec.attempt_no == 0
        || rec.fencing_epoch == 0
        || !is_js_safe_u64(now_ms)
    {
        return Ok(ReconcileDecision::Disputed("invalid_reconciliation"));
    }
    let Some(event) = load_event(tx, ctx, rec.method, rec.operation_key)? else {
        return Ok(ReconcileDecision::Denied("not_found"));
    };
    if event.event_id != rec.event_id {
        return Ok(ReconcileDecision::Denied("event_mismatch"));
    }
    if load_settlement(tx, ctx, rec.method, rec.operation_key)?.is_some() || event.state == EV_ACKED
    {
        return Ok(ReconcileDecision::Disputed("already_settled"));
    }
    let Some(attempt) = load_attempt(tx, ctx, &event.event_id, rec.attempt_no)? else {
        return Ok(ReconcileDecision::Disputed("attempt_not_found"));
    };
    if !no_effect_matches_attempt(rec, &attempt) {
        note_ack_dispute(tx, ctx, &event, now_ms)?;
        return Ok(ReconcileDecision::Disputed("scope_mismatch"));
    }
    if attempt.state == ATT_RECONCILED {
        if attempt.confirmation_id.as_deref() == Some(rec.reconciliation_id) {
            return Ok(ReconcileDecision::AlreadyReconciled);
        }
        return Ok(ReconcileDecision::Disputed("conflicting_reconciliation"));
    }
    if attempt.state == ATT_LATE_EVIDENCE || attempt.state == ATT_ACKED {
        return Ok(ReconcileDecision::Disputed("ack_evidence_conflict"));
    }
    if attempt.state == ATT_DISPUTED {
        return Ok(ReconcileDecision::Disputed("attempt_state_conflict"));
    }
    if attempt.state == ATT_CANCELLED && event.reservation_state != "held" {
        return Ok(ReconcileDecision::Disputed("attempt_state_conflict"));
    }
    if rec.attempt_no != event.current_attempt {
        return Ok(ReconcileDecision::Disputed("old_attempt"));
    }
    if event.state == EV_CANCELLED || event.state == EV_RECONCILED {
        return Ok(ReconcileDecision::Disputed("terminal_state_conflict"));
    }
    if !matches!(
        attempt.state.as_str(),
        ATT_MARKED | ATT_MAYBE_SENT | ATT_UNKNOWN | ATT_REJECTED | ATT_CANCELLED
    ) {
        return Ok(ReconcileDecision::Disputed("attempt_state_conflict"));
    }
    if event.state == EV_IN_FLIGHT {
        if event.lease_owner.as_deref() != Some(rec.executor_id)
            || event.lease_epoch != Some(rec.fencing_epoch)
        {
            return Ok(ReconcileDecision::Disputed("lease_mismatch"));
        }
        let Some(lease_expires_at) = event.lease_expires_ms else {
            return Ok(ReconcileDecision::Disputed("active_lease"));
        };
        if lease_expires_at > now_ms {
            return Ok(ReconcileDecision::Disputed("active_lease"));
        }
    } else if attempt.state == ATT_MARKED
        || !matches!(
            event.state.as_str(),
            EV_RETRY_WAIT | EV_UNKNOWN | EV_MANUAL | EV_BLOCKED
        )
    {
        return Ok(ReconcileDecision::Disputed("attempt_state_conflict"));
    }
    if count_prior_ambiguous_attempts(tx, ctx, &event.event_id, rec.attempt_no)? > 0 {
        return Ok(ReconcileDecision::Disputed("prior_attempt_ambiguous"));
    }
    if event.reservation_state != "held"
        || event.reservation_id.as_deref() != Some(rec.reservation_id)
    {
        return Ok(ReconcileDecision::Disputed("reservation_mismatch"));
    }
    guard.cancel_reservation(
        tx,
        &CancelReservation {
            owner_id: ctx.owner_id(),
            profile_id: ctx.profile_id().as_str(),
            method: rec.method,
            operation_key: rec.operation_key,
            reservation_id: &attempt.reservation_id,
            now_ms,
        },
    )?;
    let now_i64 = safe_i64(now_ms, "now_ms")?;
    finish_attempt_state(
        tx,
        &attempt,
        &event.event_id,
        ATT_RECONCILED,
        "reconciled_no_effect",
        now_ms,
        Some(rec.reconciliation_id),
        None,
    )?;
    let event_updated = tx.execute(
        "UPDATE dispatch_events
         SET state = 'reconciled_no_effect', reservation_state = 'released',
             last_error_code = 'reconciled_no_effect', retry_after_ms = 0, next_attempt_ms = 0,
             lease_owner = NULL, lease_epoch = NULL, lease_expires_ms = NULL, updated_ms = ?1
         WHERE owner_id = ?2 AND profile_id = ?3 AND method = ?4 AND operation_key = ?5
           AND event_id = ?6 AND state = ?7 AND current_attempt = ?8
           AND lease_owner IS ?9 AND lease_epoch IS ?10 AND lease_expires_ms IS ?11
           AND reservation_id = ?12 AND reservation_state = 'held'
           AND (state != 'in_flight' OR (lease_expires_ms IS NOT NULL AND lease_expires_ms <= ?1));",
        &[
            SqlValue::Integer(now_i64),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(rec.method),
            text(rec.operation_key),
            text(&event.event_id),
            text(&event.state),
            SqlValue::Integer(safe_i64(rec.attempt_no, "attempt_no")?),
            match &event.lease_owner {
                Some(value) => text(value),
                None => SqlValue::Null,
            },
            match event.lease_epoch {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_epoch")?),
                None => SqlValue::Null,
            },
            match event.lease_expires_ms {
                Some(value) => SqlValue::Integer(safe_i64(value, "lease_expires_ms")?),
                None => SqlValue::Null,
            },
            text(rec.reservation_id),
        ],
    )?;
    if event_updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(ReconcileDecision::Reconciled)
}

/// Advances the profile dispatch generation monotonically (stale generation requests refuse).
pub fn advance_generation_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    expected_generation: u64,
    new_generation: u64,
    now_ms: u64,
) -> Result<EpochDecision, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if expected_generation == 0
        || new_generation <= expected_generation
        || !is_js_safe_u64(new_generation)
        || !is_js_safe_u64(now_ms)
    {
        return Ok(EpochDecision::Refused("invalid_generation"));
    }
    let updated = tx.execute(
        "UPDATE _guanxi_dispatch_meta SET generation = ?1, updated_ms = ?2
         WHERE singleton_id = 1 AND generation = ?3;",
        &[
            SqlValue::Integer(safe_i64(new_generation, "generation")?),
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            SqlValue::Integer(safe_i64(expected_generation, "generation")?),
        ],
    )?;
    if updated != 1 {
        return Ok(EpochDecision::Refused("stale_generation"));
    }
    Ok(EpochDecision::Advanced)
}

/// Transfers the event's fencing epoch while keeping operation/event identity stable.
pub fn advance_epoch_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
    event_id: &str,
    expected_epoch: u64,
    new_epoch: u64,
    now_ms: u64,
) -> Result<EpochDecision, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if !is_clean_identifier(method, 128)
        || !is_clean_identifier(operation_key, 128)
        || !is_clean_identifier(event_id, 256)
        || expected_epoch == 0
        || new_epoch <= expected_epoch
        || !is_js_safe_u64(new_epoch)
        || !is_js_safe_u64(now_ms)
    {
        return Ok(EpochDecision::Refused("invalid_epoch"));
    }
    let Some(event) = load_event(tx, ctx, method, operation_key)? else {
        return Ok(EpochDecision::Refused("not_found"));
    };
    if event.event_id != event_id {
        return Ok(EpochDecision::Refused("event_mismatch"));
    }
    if event.state == EV_ACKED || event.state == EV_CANCELLED || event.state == EV_RECONCILED {
        return Ok(EpochDecision::Refused("terminal"));
    }
    if event.reservation_state == "held"
        || matches!(event.state.as_str(), EV_IN_FLIGHT | EV_UNKNOWN | EV_MANUAL)
    {
        return Ok(EpochDecision::Refused("unresolved_attempt"));
    }
    if event.fencing_epoch < expected_epoch {
        return Ok(EpochDecision::Refused("stale_epoch"));
    }
    if event.fencing_epoch != expected_epoch {
        return Ok(EpochDecision::Refused("epoch_mismatch"));
    }
    let updated = tx.execute(
        "UPDATE dispatch_events
         SET fencing_epoch = ?1, lease_owner = NULL, lease_epoch = NULL, lease_expires_ms = NULL,
             updated_ms = ?2
         WHERE owner_id = ?3 AND profile_id = ?4 AND method = ?5 AND operation_key = ?6
           AND event_id = ?7 AND fencing_epoch = ?8 AND state = ?9;",
        &[
            SqlValue::Integer(safe_i64(new_epoch, "fencing_epoch")?),
            SqlValue::Integer(safe_i64(now_ms, "now_ms")?),
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(method),
            text(operation_key),
            text(&event.event_id),
            SqlValue::Integer(safe_i64(expected_epoch, "fencing_epoch")?),
            text(&event.state),
        ],
    )?;
    if updated != 1 {
        return Err(refuse("cas_conflict"));
    }
    Ok(EpochDecision::Advanced)
}

fn build_event_status(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    row: &SqlRow,
) -> Result<EventStatus, StorageError> {
    let event_id = row_text(row, 0)?;
    let current_attempt = safe_u64_from_i64(row.get_i64(4)?, "invalid current_attempt")?;
    let attempts_recorded = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_attempts
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3;",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event_id),
        ],
    )?;
    let current_attempt_state = if current_attempt == 0 {
        None
    } else {
        load_attempt(tx, ctx, &event_id, current_attempt)?.map(|attempt| attempt.state)
    };
    let settled = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_settlements
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3;",
        &[
            text(ctx.owner_id()),
            text(ctx.profile_id().as_str()),
            text(&event_id),
        ],
    )? > 0;
    Ok(EventStatus {
        event_id,
        chain_id: row_text(row, 1)?,
        chain_seq: safe_u64_from_i64(row.get_i64(2)?, "invalid chain_seq")?,
        state: row_text(row, 3)?,
        current_attempt,
        attempts_recorded: safe_u64_from_i64(attempts_recorded, "invalid attempts count")?,
        reservation_state: row_text(row, 5)?,
        last_error_code: row_text(row, 6)?,
        retry_after_ms: safe_u64_from_i64(row.get_i64(7)?, "invalid retry_after_ms")?,
        next_attempt_ms: safe_u64_from_i64(row.get_i64(8)?, "invalid next_attempt_ms")?,
        current_attempt_state,
        settled,
    })
}

/// Bounded sanitized diagnostics without payload or result data.
///
/// Orders non-terminal events (including `blocked`, `unknown`, and `manual_reconcile`) ahead of
/// terminal events (`acknowledged`, `cancelled`, `reconciled_no_effect`) so unfinished items are
/// not hidden behind completed rows. Use [`inspect_events_page_tx`] for keyset pagination.
pub fn inspect_events_tx(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    limit: u32,
) -> Result<Vec<EventStatus>, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if limit == 0 || limit > MAX_DISPATCH_BATCH {
        return Err(StorageError::InvalidConfig("invalid diagnostics limit"));
    }
    let scope = [text(ctx.owner_id()), text(ctx.profile_id().as_str())];
    let total = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_events WHERE owner_id = ?1 AND profile_id = ?2;",
        &scope,
    )?;
    let take = total.min(i64::from(limit));
    let mut out = Vec::new();
    for offset in 0..take {
        let row = tx.query_row(
            "SELECT event_id, chain_id, chain_seq, state, current_attempt, reservation_state,
                    last_error_code, retry_after_ms, next_attempt_ms
             FROM dispatch_events
             WHERE owner_id = ?1 AND profile_id = ?2
             ORDER BY CASE
                 WHEN state IN ('acknowledged', 'cancelled', 'reconciled_no_effect') THEN 1
                 ELSE 0
             END ASC,
             chain_id ASC, chain_seq ASC, event_id ASC
             LIMIT 1 OFFSET ?3;",
            &[
                text(ctx.owner_id()),
                text(ctx.profile_id().as_str()),
                SqlValue::Integer(offset),
            ],
        )?;
        out.push(build_event_status(tx, ctx, &row)?);
    }
    Ok(out)
}

/// Bounded keyset-paginated diagnostics ordered by `(chain_id, chain_seq, event_id)`.
///
/// Pass the last returned row's `(chain_id, chain_seq, event_id)` as `after` to read the next
/// page without skipping or hiding events beyond `MAX_DISPATCH_BATCH`.
pub fn inspect_events_page_tx(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    filter: EventFilter,
    after: Option<&EventCursor>,
    limit: u32,
) -> Result<Vec<EventStatus>, StorageError> {
    verify_profile_schema(tx, ctx)?;
    if limit == 0 || limit > MAX_DISPATCH_BATCH {
        return Err(StorageError::InvalidConfig("invalid diagnostics limit"));
    }
    let mut cursor = match after {
        Some(c) => {
            if !is_clean_identifier(&c.chain_id, 256)
                || c.chain_seq == 0
                || !is_js_safe_u64(c.chain_seq)
                || !is_clean_identifier(&c.event_id, 256)
            {
                return Err(StorageError::InvalidConfig("invalid diagnostics cursor"));
            }
            Some(c.clone())
        }
        None => None,
    };
    let mut out = Vec::new();
    let mut remaining = limit;
    while remaining > 0 {
        let (count_sql, row_sql, params) = match (filter, &cursor) {
            (EventFilter::All, None) => (
                "SELECT COUNT(*) FROM dispatch_events WHERE owner_id = ?1 AND profile_id = ?2;",
                "SELECT event_id, chain_id, chain_seq, state, current_attempt, reservation_state,
                        last_error_code, retry_after_ms, next_attempt_ms
                 FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                 ORDER BY chain_id ASC, chain_seq ASC, event_id ASC
                 LIMIT 1;",
                vec![text(ctx.owner_id()), text(ctx.profile_id().as_str())],
            ),
            (EventFilter::NonTerminal, None) => (
                "SELECT COUNT(*) FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                   AND state NOT IN ('acknowledged', 'cancelled', 'reconciled_no_effect');",
                "SELECT event_id, chain_id, chain_seq, state, current_attempt, reservation_state,
                        last_error_code, retry_after_ms, next_attempt_ms
                 FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                   AND state NOT IN ('acknowledged', 'cancelled', 'reconciled_no_effect')
                 ORDER BY chain_id ASC, chain_seq ASC, event_id ASC
                 LIMIT 1;",
                vec![text(ctx.owner_id()), text(ctx.profile_id().as_str())],
            ),
            (EventFilter::All, Some(c)) => (
                "SELECT COUNT(*) FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                   AND (chain_id > ?3 OR (chain_id = ?3 AND (chain_seq > ?4
                        OR (chain_seq = ?4 AND event_id > ?5))));",
                "SELECT event_id, chain_id, chain_seq, state, current_attempt, reservation_state,
                        last_error_code, retry_after_ms, next_attempt_ms
                 FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                   AND (chain_id > ?3 OR (chain_id = ?3 AND (chain_seq > ?4
                        OR (chain_seq = ?4 AND event_id > ?5))))
                 ORDER BY chain_id ASC, chain_seq ASC, event_id ASC
                 LIMIT 1;",
                vec![
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    text(&c.chain_id),
                    SqlValue::Integer(safe_i64(c.chain_seq, "chain_seq")?),
                    text(&c.event_id),
                ],
            ),
            (EventFilter::NonTerminal, Some(c)) => (
                "SELECT COUNT(*) FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                   AND state NOT IN ('acknowledged', 'cancelled', 'reconciled_no_effect')
                   AND (chain_id > ?3 OR (chain_id = ?3 AND (chain_seq > ?4
                        OR (chain_seq = ?4 AND event_id > ?5))));",
                "SELECT event_id, chain_id, chain_seq, state, current_attempt, reservation_state,
                        last_error_code, retry_after_ms, next_attempt_ms
                 FROM dispatch_events
                 WHERE owner_id = ?1 AND profile_id = ?2
                   AND state NOT IN ('acknowledged', 'cancelled', 'reconciled_no_effect')
                   AND (chain_id > ?3 OR (chain_id = ?3 AND (chain_seq > ?4
                        OR (chain_seq = ?4 AND event_id > ?5))))
                 ORDER BY chain_id ASC, chain_seq ASC, event_id ASC
                 LIMIT 1;",
                vec![
                    text(ctx.owner_id()),
                    text(ctx.profile_id().as_str()),
                    text(&c.chain_id),
                    SqlValue::Integer(safe_i64(c.chain_seq, "chain_seq")?),
                    text(&c.event_id),
                ],
            ),
        };
        if count(tx, count_sql, &params)? == 0 {
            break;
        }
        let row = tx.query_row(row_sql, &params)?;
        let status = build_event_status(tx, ctx, &row)?;
        cursor = Some(EventCursor {
            chain_id: status.chain_id.clone(),
            chain_seq: status.chain_seq,
            event_id: status.event_id.clone(),
        });
        out.push(status);
        remaining -= 1;
    }
    Ok(out)
}

/// Reads only the state string of one attempt for diagnostics/tests.
pub fn inspect_attempt_state_tx(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    event_id: &str,
    attempt_no: u64,
) -> Result<Option<String>, StorageError> {
    verify_profile_schema(tx, ctx)?;
    Ok(load_attempt(tx, ctx, event_id, attempt_no)?.map(|attempt| attempt.state))
}

/// Truthful `operation.get_receipt` projection: marker without trusted ACK shows `maybe_sent`,
/// excluding proven no-effect outcomes (`cancelled`, `rejected_no_effect`, `reconciled_no_effect`).
///
/// Clean `#102` databases without dispatch tables keep their previous delivery state unchanged.
pub(crate) fn project_receipt_delivery_state_tx(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
    event_id: Option<&str>,
    base: Option<DeliveryState>,
) -> Result<Option<DeliveryState>, StorageError> {
    let present = count(
        tx,
        "SELECT COUNT(*) FROM sqlite_schema
         WHERE type = 'table' AND name = '_guanxi_dispatch_meta';",
        &[],
    )?;
    if present == 0 {
        return Ok(base);
    }
    require_dispatch_schema(tx)?;
    let Some(event_id) = event_id else {
        return Ok(base);
    };
    let scope = [
        text(ctx.owner_id()),
        text(ctx.profile_id().as_str()),
        text(method),
        text(operation_key),
        text(event_id),
    ];
    let settled = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_settlements
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4
           AND event_id = ?5;",
        &scope,
    )?;
    if settled > 0 {
        return Ok(Some(DeliveryState::Acked));
    }
    if base == Some(DeliveryState::Acked) {
        return Ok(base);
    }
    let markers = count(
        tx,
        "SELECT COUNT(*) FROM dispatch_attempts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4
           AND event_id = ?5
           AND state NOT IN ('cancelled', 'rejected_no_effect', 'reconciled_no_effect');",
        &scope,
    )?;
    if markers > 0 {
        return Ok(Some(DeliveryState::MaybeSent));
    }
    Ok(base)
}

pub(crate) mod integration;

#[cfg(test)]
mod integration_tests;

#[cfg(test)]
mod tests;
