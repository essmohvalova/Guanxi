//! Startup reconciliation between the controlled local `receiver.jsonl` and sender SQLCipher
//! state for `--local-test-profile` (`bootstrap v3`).
//!
//! Runs strictly in two phases with **zero** external file I/O inside any SQLCipher transaction:
//! 1. Caller loads [`ReceiverSnapshot`] via `LocalFileReceiver::load_snapshot()` outside any tx.
//! 2. [`verify_receiver_snapshot_tx`] compares every independent receiver entry (both current
//!    30-field records and legacy 16-field `e23d462` records) against sender `dispatch_events`,
//!    `dispatch_attempts`, `atomic_receipts`, `atomic_outbox`, `_guanxi_atomic_meta.next_event_seq`,
//!    `_guanxi_budget_reservations`, and (when settled) `dispatch_settlements`.
//!
//! Any missing or mismatched operation returns `Ok(Some(reason))` so the caller blocks **new**
//! admissions without guessing/restoring spend and without holding new reserves, while preserving
//! late-ACK reconciliation and revocation paths. This check does **not** detect simultaneous
//! rollback of both sender DB and `receiver.jsonl`; that requires an independent external anchor.

use guanxi_contract::is_clean_identifier;
use serde_json::Value;

use super::receiver::{
    CurrentReceiverSnapshot, ReceiptEvidence, ReceiverSnapshot, ReceiverSnapshotEntry,
};
use crate::authorization::to_lower_hex;
use crate::storage::dispatch::integration::budget_reservation_id;
use crate::storage::trust::TRUST_METHOD_USE;
use crate::storage::{ProfileId, SqlRow, SqlValue, StorageError, StorageTx};

const CONFIRMATION_ID_PREFIX: &str = "local-rx-";

const REASON_SCOPE_MISMATCH: &str = "receiver_snapshot_scope_mismatch";
const REASON_MISSING_OPERATION: &str = "receiver_snapshot_missing_operation";
const REASON_MISSING_ATTEMPT: &str = "receiver_snapshot_missing_attempt";
const REASON_MISSING_RECEIPT: &str = "receiver_snapshot_missing_receipt";
const REASON_MISSING_OUTBOX: &str = "receiver_snapshot_missing_outbox";
const REASON_MISSING_RESERVATION: &str = "receiver_snapshot_missing_reservation";
const REASON_EVENT_SEQ_MISMATCH: &str = "receiver_snapshot_event_seq_mismatch";
const REASON_OPERATION_MISMATCH: &str = "receiver_snapshot_operation_mismatch";
const REASON_ATTEMPT_MISMATCH: &str = "receiver_snapshot_attempt_mismatch";
const REASON_RECEIPT_MISMATCH: &str = "receiver_snapshot_receipt_mismatch";
const REASON_RESERVATION_MISMATCH: &str = "receiver_snapshot_reservation_mismatch";
const REASON_SETTLEMENT_MISMATCH: &str = "receiver_snapshot_settlement_mismatch";
const REASON_STATE_MISMATCH: &str = "receiver_snapshot_state_mismatch";

struct EventRow {
    event_id: String,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reserve_units: u64,
    fencing_epoch: u64,
    policy_revision: u64,
    state: String,
    current_attempt: u64,
    reservation_id: Option<String>,
    reservation_state: String,
}

struct AttemptRow {
    attempt_id: String,
    executor_id: String,
    method: String,
    operation_key: String,
    fencing_epoch: u64,
    policy_revision: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reservation_id: String,
    reservation_units: u64,
    state: String,
    confirmation_id: Option<String>,
}

struct ReservationRow {
    grant_id: String,
    grant_version: u64,
    binding_id: Option<String>,
    binding_version: Option<u64>,
    request_usd_micros: u64,
    request_tokens: u64,
    request_steps: u64,
    request_wall_time_ms: u64,
    state: String,
    confirmation_id: Option<String>,
    actual_usd_micros: Option<u64>,
    actual_tokens: Option<u64>,
    actual_steps: Option<u64>,
}

struct ReceiptMeta {
    binding_id: String,
    binding_version: u64,
    grant_id: String,
    grant_version: u64,
    policy_generation: u64,
}

fn opt_text(row: &SqlRow, idx: usize) -> Option<String> {
    match row.get(idx) {
        None | Some(SqlValue::Null) => None,
        Some(SqlValue::Text(s)) => Some(s.clone()),
        Some(_) => None,
    }
}

fn opt_u64(row: &SqlRow, idx: usize) -> Result<Option<u64>, ()> {
    match row.get(idx) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Integer(v)) => u64::try_from(*v).map(Some).map_err(|_| ()),
        Some(_) => Err(()),
    }
}

fn row_digest(row: &SqlRow, idx: usize) -> Option<[u8; 32]> {
    let Some(SqlValue::Blob(bytes)) = row.get(idx) else {
        return None;
    };
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Some(out)
}

fn parse_receipt_meta(json_str: &str) -> Option<ReceiptMeta> {
    let value: Value = serde_json::from_str(json_str).ok()?;
    let binding_id = value
        .get("binding_id")
        .and_then(Value::as_str)
        .filter(|s| is_clean_identifier(s, 256))?
        .to_owned();
    let binding_version = value
        .get("binding_version")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)?;
    let grant_id = value
        .get("grant_id")
        .and_then(Value::as_str)
        .filter(|s| is_clean_identifier(s, 256))?
        .to_owned();
    let grant_version = value
        .get("grant_version")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)?;
    let policy_generation = value
        .get("policy_generation")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)?;
    Some(ReceiptMeta {
        binding_id,
        binding_version,
        grant_id,
        grant_version,
        policy_generation,
    })
}

fn is_valid_event_and_reservation_state(state: &str, reservation_state: &str) -> bool {
    match state {
        "acknowledged" => reservation_state == "settled",
        "in_flight" | "unknown" | "manual_reconcile" => reservation_state == "held",
        _ => false,
    }
}

fn is_valid_attempt_state(state: &str) -> bool {
    matches!(
        state,
        "marked" | "maybe_sent" | "unknown" | "acknowledged" | "late_ack_evidence" | "disputed"
    )
}

fn load_event(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    operation_key: &str,
) -> Result<Result<EventRow, &'static str>, StorageError> {
    let scope = [
        SqlValue::Text(owner_id.to_owned()),
        SqlValue::Text(profile_id.to_owned()),
        SqlValue::Text(TRUST_METHOD_USE.to_owned()),
        SqlValue::Text(operation_key.to_owned()),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM dispatch_events
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
            &scope,
        )?
        .get_i64(0)?;
    if present != 1 {
        return Ok(Err(REASON_MISSING_OPERATION));
    }
    let row = tx.query_row(
        "SELECT event_id, recipient, action_sha256, effect_key, billing_key, reserve_units,
                fencing_epoch, policy_revision, state, current_attempt, reservation_id,
                reservation_state
         FROM dispatch_events
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    let Some(action_sha256) = row_digest(&row, 2) else {
        return Ok(Err(REASON_OPERATION_MISMATCH));
    };
    let (Ok(reserve_units), Ok(fencing_epoch), Ok(policy_revision), Ok(current_attempt)) = (
        u64::try_from(row.get_i64(5)?),
        u64::try_from(row.get_i64(6)?),
        u64::try_from(row.get_i64(7)?),
        u64::try_from(row.get_i64(9)?),
    ) else {
        return Ok(Err(REASON_OPERATION_MISMATCH));
    };
    Ok(Ok(EventRow {
        event_id: row.get_text(0)?.to_owned(),
        recipient: row.get_text(1)?.to_owned(),
        action_sha256,
        effect_key: row.get_text(3)?.to_owned(),
        billing_key: row.get_text(4)?.to_owned(),
        reserve_units,
        fencing_epoch,
        policy_revision,
        state: row.get_text(8)?.to_owned(),
        current_attempt,
        reservation_id: opt_text(&row, 10),
        reservation_state: row.get_text(11)?.to_owned(),
    }))
}

fn load_attempt(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    event_id: &str,
    attempt_no: u64,
) -> Result<Result<AttemptRow, &'static str>, StorageError> {
    let Ok(attempt_i64) = i64::try_from(attempt_no) else {
        return Ok(Err(REASON_ATTEMPT_MISMATCH));
    };
    let scope = [
        SqlValue::Text(owner_id.to_owned()),
        SqlValue::Text(profile_id.to_owned()),
        SqlValue::Text(event_id.to_owned()),
        SqlValue::Integer(attempt_i64),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM dispatch_attempts
             WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3 AND attempt_no = ?4;",
            &scope,
        )?
        .get_i64(0)?;
    if present != 1 {
        return Ok(Err(REASON_MISSING_ATTEMPT));
    }
    let row = tx.query_row(
        "SELECT attempt_id, executor_id, method, operation_key, fencing_epoch, policy_revision,
                recipient, action_sha256, effect_key, billing_key, reservation_id,
                reservation_units, state, confirmation_id
         FROM dispatch_attempts
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3 AND attempt_no = ?4;",
        &scope,
    )?;
    let Some(action_sha256) = row_digest(&row, 7) else {
        return Ok(Err(REASON_ATTEMPT_MISMATCH));
    };
    let (Ok(fencing_epoch), Ok(policy_revision), Ok(reservation_units)) = (
        u64::try_from(row.get_i64(4)?),
        u64::try_from(row.get_i64(5)?),
        u64::try_from(row.get_i64(11)?),
    ) else {
        return Ok(Err(REASON_ATTEMPT_MISMATCH));
    };
    Ok(Ok(AttemptRow {
        attempt_id: row.get_text(0)?.to_owned(),
        executor_id: row.get_text(1)?.to_owned(),
        method: row.get_text(2)?.to_owned(),
        operation_key: row.get_text(3)?.to_owned(),
        fencing_epoch,
        policy_revision,
        recipient: row.get_text(6)?.to_owned(),
        action_sha256,
        effect_key: row.get_text(8)?.to_owned(),
        billing_key: row.get_text(9)?.to_owned(),
        reservation_id: row.get_text(10)?.to_owned(),
        reservation_units,
        state: row.get_text(12)?.to_owned(),
        confirmation_id: opt_text(&row, 13),
    }))
}

fn verify_outbox_and_seq(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    event_id: &str,
    next_event_seq: i64,
) -> Result<Option<&'static str>, StorageError> {
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM atomic_outbox
             WHERE event_id = ?1 AND owner_id = ?2 AND profile_id = ?3;",
            &[
                SqlValue::Text(event_id.to_owned()),
                SqlValue::Text(owner_id.to_owned()),
                SqlValue::Text(profile_id.to_owned()),
            ],
        )?
        .get_i64(0)?;
    if present != 1 {
        return Ok(Some(REASON_MISSING_OUTBOX));
    }
    if let Some(seq_str) = event_id.strip_prefix("evt:") {
        if let Ok(seq) = seq_str.parse::<i64>() {
            if seq < 1 || next_event_seq <= seq {
                return Ok(Some(REASON_EVENT_SEQ_MISMATCH));
            }
        }
    }
    Ok(None)
}

fn verify_receipt_linkage(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    event_id: &str,
    evidence: &ReceiptEvidence,
) -> Result<Option<&'static str>, StorageError> {
    let scope = [
        SqlValue::Text(owner_id.to_owned()),
        SqlValue::Text(profile_id.to_owned()),
        SqlValue::Text(TRUST_METHOD_USE.to_owned()),
        SqlValue::Text(evidence.operation_key.to_owned()),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM atomic_receipts
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
            &scope,
        )?
        .get_i64(0)?;
    if present != 1 {
        return Ok(Some(REASON_MISSING_RECEIPT));
    }
    let row = tx.query_row(
        "SELECT result_json, receipt_state, outbox_event_id
         FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if row.get_text(1)? != "committed" || opt_text(&row, 2).as_deref() != Some(event_id) {
        return Ok(Some(REASON_RECEIPT_MISMATCH));
    }
    let Some(meta) = parse_receipt_meta(row.get_text(0)?) else {
        return Ok(Some(REASON_RECEIPT_MISMATCH));
    };
    if meta.binding_id != evidence.binding_id
        || meta.binding_version != evidence.binding_version
        || meta.grant_id != evidence.grant_id
        || meta.grant_version != evidence.grant_version
        || meta.policy_generation != evidence.policy_generation
    {
        return Ok(Some(REASON_RECEIPT_MISMATCH));
    }
    Ok(None)
}

fn load_reservation(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    operation_key: &str,
) -> Result<Result<ReservationRow, &'static str>, StorageError> {
    let scope = [
        SqlValue::Text(profile_id.to_owned()),
        SqlValue::Text(owner_id.to_owned()),
        SqlValue::Text(TRUST_METHOD_USE.to_owned()),
        SqlValue::Text(operation_key.to_owned()),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM _guanxi_budget_reservations
             WHERE profile_id = ?1 AND owner_id = ?2 AND method = ?3 AND operation_key = ?4;",
            &scope,
        )?
        .get_i64(0)?;
    if present != 1 {
        return Ok(Err(REASON_MISSING_RESERVATION));
    }
    let row = tx.query_row(
        "SELECT grant_id, grant_version, binding_id, binding_version,
                request_usd_micros, request_tokens, request_steps,
                state, confirmation_id, actual_usd_micros, actual_tokens, actual_steps,
                request_wall_time_ms
         FROM _guanxi_budget_reservations
         WHERE profile_id = ?1 AND owner_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    let (Ok(grant_version), Ok(request_usd_micros), Ok(request_tokens), Ok(request_steps)) = (
        u64::try_from(row.get_i64(1)?),
        u64::try_from(row.get_i64(4)?),
        u64::try_from(row.get_i64(5)?),
        u64::try_from(row.get_i64(6)?),
    ) else {
        return Ok(Err(REASON_RESERVATION_MISMATCH));
    };
    let (Ok(binding_version), Ok(actual_usd_micros), Ok(actual_tokens), Ok(actual_steps)) = (
        opt_u64(&row, 3),
        opt_u64(&row, 9),
        opt_u64(&row, 10),
        opt_u64(&row, 11),
    ) else {
        return Ok(Err(REASON_RESERVATION_MISMATCH));
    };
    Ok(Ok(ReservationRow {
        grant_id: row.get_text(0)?.to_owned(),
        grant_version,
        binding_id: opt_text(&row, 2),
        binding_version,
        request_usd_micros,
        request_tokens,
        request_steps,
        request_wall_time_ms: u64::try_from(row.get_i64(12)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid request_wall_time_ms".to_owned(),
            }
        })?,
        state: row.get_text(7)?.to_owned(),
        confirmation_id: opt_text(&row, 8),
        actual_usd_micros,
        actual_tokens,
        actual_steps,
    }))
}

#[derive(Clone, Copy)]
enum Check {
    Startup(i64),
    CurrentAck(u64),
}

fn verify_accounting(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &str,
    check: Check,
    event: &EventRow,
    attempt: &AttemptRow,
    evidence: &ReceiptEvidence,
) -> Result<Option<&'static str>, StorageError> {
    let next_event_seq = match check {
        Check::Startup(seq) => seq,
        Check::CurrentAck(_) => next_event_seq(tx)?,
    };
    if let Some(reason) =
        verify_outbox_and_seq(tx, owner_id, profile_id, &event.event_id, next_event_seq)?
    {
        return Ok(Some(reason));
    }
    if let Some(reason) =
        verify_receipt_linkage(tx, owner_id, profile_id, &event.event_id, evidence)?
    {
        return Ok(Some(reason));
    }
    let operation_key = evidence.operation_key.as_str();
    let confirmation_id = evidence.confirmation_id.as_str();
    let binding_id = evidence.binding_id.as_str();
    let rsv = match load_reservation(tx, owner_id, profile_id, operation_key)? {
        Ok(row) => row,
        Err(reason) => return Ok(Some(reason)),
    };
    if rsv.grant_id != evidence.grant_id
        || rsv.grant_version != evidence.grant_version
        || rsv.binding_id.as_deref() != Some(binding_id)
        || rsv.binding_version != Some(evidence.binding_version)
        || event.reserve_units != rsv.request_usd_micros
        || attempt.reservation_units != rsv.request_usd_micros
    {
        return Ok(Some(REASON_RESERVATION_MISMATCH));
    }
    if let Check::CurrentAck(wall_time_ms) = check {
        if wall_time_ms > rsv.request_wall_time_ms || rsv.state != "possible_send" {
            return Ok(Some(REASON_RESERVATION_MISMATCH));
        }
    }
    match rsv.state.as_str() {
        "possible_send" => {
            if event.state == "acknowledged"
                || evidence.usd_micros > rsv.request_usd_micros
                || evidence.tokens > rsv.request_tokens
                || evidence.steps > rsv.request_steps
            {
                return Ok(Some(REASON_RESERVATION_MISMATCH));
            }
            Ok(None)
        }
        "disputed" => {
            if event.state != "manual_reconcile" || event.reservation_state != "held" {
                return Ok(Some(REASON_STATE_MISMATCH));
            }
            if rsv
                .confirmation_id
                .as_deref()
                .is_some_and(|stored| stored != confirmation_id)
            {
                return Ok(Some(REASON_RESERVATION_MISMATCH));
            }
            Ok(None)
        }
        "settled" => {
            if event.state != "acknowledged" || event.reservation_state != "settled" {
                return Ok(Some(REASON_STATE_MISMATCH));
            }
            if rsv.confirmation_id.as_deref() != Some(confirmation_id)
                || rsv.actual_usd_micros != Some(evidence.usd_micros)
                || rsv.actual_tokens != Some(evidence.tokens)
                || rsv.actual_steps != Some(evidence.steps)
            {
                return Ok(Some(REASON_RESERVATION_MISMATCH));
            }
            let scope = [
                SqlValue::Text(owner_id.to_owned()),
                SqlValue::Text(profile_id.to_owned()),
                SqlValue::Text(TRUST_METHOD_USE.to_owned()),
                SqlValue::Text(operation_key.to_owned()),
            ];
            let present = tx
                .query_row(
                    "SELECT COUNT(*) FROM dispatch_settlements
                     WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
                    &scope,
                )?
                .get_i64(0)?;
            if present != 1 {
                return Ok(Some(REASON_SETTLEMENT_MISMATCH));
            }
            let row = tx.query_row(
                "SELECT event_id, attempt_id, confirmation_id, actual_units
                 FROM dispatch_settlements
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
                &scope,
            )?;
            let actual_units = u64::try_from(row.get_i64(3)?).ok();
            if row.get_text(0)? != event.event_id
                || row.get_text(1)? != attempt.attempt_id
                || row.get_text(2)? != confirmation_id
                || actual_units != Some(evidence.usd_micros)
            {
                return Ok(Some(REASON_SETTLEMENT_MISMATCH));
            }
            Ok(None)
        }
        _ => Ok(Some(REASON_STATE_MISMATCH)),
    }
}

fn verify_current_entry(
    tx: &StorageTx<'_>,
    expected_owner_id: &str,
    expected_profile_id: &ProfileId,
    check: Check,
    rec: &CurrentReceiverSnapshot,
) -> Result<Option<&'static str>, StorageError> {
    let for_ack = matches!(check, Check::CurrentAck(_));
    let profile_str = expected_profile_id.as_str();
    if rec.owner_id != expected_owner_id
        || rec.profile_id != profile_str
        || rec.rpc_method != TRUST_METHOD_USE
    {
        return Ok(Some(REASON_SCOPE_MISMATCH));
    }
    let event = match load_event(
        tx,
        expected_owner_id,
        profile_str,
        &rec.evidence.operation_key,
    )? {
        Ok(row) => row,
        Err(reason) => return Ok(Some(reason)),
    };
    let expected_rsv_id = budget_reservation_id(
        expected_owner_id,
        profile_str,
        TRUST_METHOD_USE,
        &rec.evidence.operation_key,
    );
    if event.event_id != rec.event_id
        || event.recipient != rec.evidence.recipient
        || event.action_sha256 != rec.action_sha256
        || event.effect_key != rec.effect_key
        || event.billing_key != rec.billing_key
        || event.fencing_epoch != rec.fencing_epoch
        || event.policy_revision != rec.evidence.policy_generation
        || event.current_attempt < rec.attempt_no
        || (for_ack && event.current_attempt != rec.attempt_no)
        || rec.attempt_no == 0
        || event.reservation_id.as_deref() != Some(rec.reservation_id.as_str())
        || rec.reservation_id != expected_rsv_id
    {
        return Ok(Some(REASON_OPERATION_MISMATCH));
    }
    if !is_valid_event_and_reservation_state(&event.state, &event.reservation_state) {
        return Ok(Some(REASON_STATE_MISMATCH));
    }
    let attempt = match load_attempt(
        tx,
        expected_owner_id,
        profile_str,
        &event.event_id,
        rec.attempt_no,
    )? {
        Ok(row) => row,
        Err(reason) => return Ok(Some(reason)),
    };
    if attempt.attempt_id != rec.attempt_id
        || attempt.executor_id != rec.executor_id
        || attempt.method != rec.rpc_method
        || attempt.operation_key != rec.evidence.operation_key
        || attempt.fencing_epoch != rec.fencing_epoch
        || attempt.policy_revision != rec.evidence.policy_generation
        || attempt.recipient != rec.evidence.recipient
        || attempt.action_sha256 != rec.action_sha256
        || attempt.effect_key != rec.effect_key
        || attempt.billing_key != rec.billing_key
        || attempt.reservation_id != rec.reservation_id
        || !is_valid_attempt_state(&attempt.state)
        || (for_ack && !matches!(attempt.state.as_str(), "marked" | "maybe_sent" | "unknown"))
        || attempt
            .confirmation_id
            .as_deref()
            .is_some_and(|stored| stored != rec.evidence.confirmation_id)
    {
        return Ok(Some(REASON_ATTEMPT_MISMATCH));
    }
    verify_accounting(
        tx,
        expected_owner_id,
        profile_str,
        check,
        &event,
        &attempt,
        &rec.evidence,
    )
}

fn legacy_confirmation_matches_digest(action_sha256: &[u8; 32], confirmation_id: &str) -> bool {
    let hex = to_lower_hex(action_sha256);
    confirmation_id.strip_prefix(CONFIRMATION_ID_PREFIX) == Some(&hex[..16])
}

fn verify_legacy_entry(
    tx: &StorageTx<'_>,
    expected_owner_id: &str,
    expected_profile_id: &ProfileId,
    next_event_seq: i64,
    leg: &ReceiptEvidence,
) -> Result<Option<&'static str>, StorageError> {
    let profile_str = expected_profile_id.as_str();
    let event = match load_event(tx, expected_owner_id, profile_str, &leg.operation_key)? {
        Ok(row) => row,
        Err(reason) => return Ok(Some(reason)),
    };
    let expected_rsv_id = budget_reservation_id(
        expected_owner_id,
        profile_str,
        TRUST_METHOD_USE,
        &leg.operation_key,
    );
    if event.recipient != leg.recipient
        || event.policy_revision != leg.policy_generation
        || event.current_attempt == 0
        || event.reservation_id.as_deref() != Some(expected_rsv_id.as_str())
        || !legacy_confirmation_matches_digest(&event.action_sha256, &leg.confirmation_id)
    {
        return Ok(Some(REASON_OPERATION_MISMATCH));
    }
    if !is_valid_event_and_reservation_state(&event.state, &event.reservation_state) {
        return Ok(Some(REASON_STATE_MISMATCH));
    }
    let attempt = match load_attempt(
        tx,
        expected_owner_id,
        profile_str,
        &event.event_id,
        event.current_attempt,
    )? {
        Ok(row) => row,
        Err(reason) => return Ok(Some(reason)),
    };
    if attempt.method != TRUST_METHOD_USE
        || attempt.operation_key != leg.operation_key
        || attempt.recipient != leg.recipient
        || attempt.policy_revision != leg.policy_generation
        || attempt.reservation_id != expected_rsv_id
        || !is_valid_attempt_state(&attempt.state)
        || attempt
            .confirmation_id
            .as_deref()
            .is_some_and(|stored| stored != leg.confirmation_id)
    {
        return Ok(Some(REASON_ATTEMPT_MISMATCH));
    }
    verify_accounting(
        tx,
        expected_owner_id,
        profile_str,
        Check::Startup(next_event_seq),
        &event,
        &attempt,
        leg,
    )
}

fn next_event_seq(tx: &StorageTx<'_>) -> Result<i64, StorageError> {
    tx.query_row(
        "SELECT next_event_seq FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
        &[],
    )?
    .get_i64(0)
}

/// A startup snapshot can cover past attempts and completed operations. A settlement
/// hint requires the current attempt with a live possible-send reservation.
pub(in crate::local_profile) fn verify_receiver_ack_tx(
    tx: &StorageTx<'_>,
    owner_id: &str,
    profile_id: &ProfileId,
    rec: &CurrentReceiverSnapshot,
) -> Result<bool, StorageError> {
    let check = Check::CurrentAck(rec.wall_time_ms);
    Ok(verify_current_entry(tx, owner_id, profile_id, check, rec)?.is_none())
}

/// Checks every entry loaded from the independent `receiver.jsonl` against the sender SQLCipher
/// state without mutating any table or performing any external I/O.
pub(super) fn verify_receiver_snapshot_tx(
    tx: &StorageTx<'_>,
    expected_owner_id: &str,
    expected_profile_id: &ProfileId,
    snapshot: &ReceiverSnapshot,
) -> Result<Option<&'static str>, StorageError> {
    let entries = match snapshot {
        ReceiverSnapshot::Absent => return Ok(None),
        ReceiverSnapshot::Loaded(entries) if entries.is_empty() => return Ok(None),
        ReceiverSnapshot::Loaded(entries) => entries,
    };
    let next_event_seq = next_event_seq(tx)?;
    for entry in entries {
        let mismatch = match entry {
            ReceiverSnapshotEntry::Current(rec) => verify_current_entry(
                tx,
                expected_owner_id,
                expected_profile_id,
                Check::Startup(next_event_seq),
                rec,
            )?,
            ReceiverSnapshotEntry::Legacy(leg) => verify_legacy_entry(
                tx,
                expected_owner_id,
                expected_profile_id,
                next_event_seq,
                leg,
            )?,
        };
        if let Some(reason) = mismatch {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}
