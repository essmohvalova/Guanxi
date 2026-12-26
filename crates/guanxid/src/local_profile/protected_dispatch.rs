//! Single-writer `#109` (`bootstrap v3`) bridge combining `#102`, `#103`, `#104`, `#105`, `#106`,
//! `#107`, and `#108`.
//!
//! Keeps one `ProfileWriter` per profile: routes `task.create`, `task.append_journal`, and
//! `task.get_handoff` through the shared `#102` `AtomicHandler` transaction helpers
//! (`create_task_in_protected_tx`, `append_journal_in_protected_tx`,
//! `get_handoff_in_protected_tx`), and calls `storage::dispatch` transaction primitives directly
//! (wrapping `ProtectedDispatchGuard` in `restore::EpochCheckedDispatchGuard`) because
//! `RealDispatchService` takes exclusive ownership of `ProfileStorage`. See
//! `docs/research/local-profile.md` for details.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use guanxi_contract::is_clean_identifier;
use guanxi_contract::rpc::{
    validate_operation_get_receipt_params_shape, AppendJournalAck, DeliveryState,
    GetOperationReceiptRequest, OperationReceipt, OperationReceiptState, TaskRecord,
    OPERATION_GET_RECEIPT_METHOD,
};
use guanxi_contract::task_handoff::HandoffEnvelope;
use serde_json::Value;

use super::protected_rpc::VerifiedReceiverReceipt;
use crate::authorization::{
    sha256_bytes, to_lower_hex, AuditSink, CedarAuthorizer, OwnerContext, PolicyClock, PolicyStore,
};
use crate::rpc::fits_result_budget_with;
use crate::storage::atomic::{
    append_journal_in_protected_tx_with_key_scope, begin_command, commit_command_usage,
    create_task_in_protected_tx_with_key_scope, get_handoff_in_protected_tx, plan_command_usage,
    plan_outbox_event, verify_command_access, write_command_receipt, write_outbox_event,
    AtomicError, CommandRequest, CommandStart, PreparedAppendJournal, PreparedCreateTask,
    PreparedGetHandoff, TrustedContext, ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE,
    ATOMIC_METHOD_GET_HANDOFF,
};
use crate::storage::budgets::{
    self, BudgetUsage, CancelOutcome, CancelProof, CancelReservationRequest, ConfirmOutcome,
    ConfirmUsageRequest, OperationLookup,
};
use crate::storage::dispatch::integration::{budget_reservation_id, decode_action_sha256_hex};
use crate::storage::dispatch::{
    abort_confirmed_not_sent_tx, deliver_marked_attempt, mark_attempt_tx,
    project_receipt_delivery_state_tx, record_outcome_tx, recover_tx, register_event_tx,
    settle_ack_checked_tx, AbortDecision, AckDecision, AttemptDecision, AttemptFacts, AttemptView,
    CancelReservation, ConfirmedAck, CoverageOutcome, DispatchGuard, EventSpec, FirstByteBarrier,
    FirstByteDelivery, MarkPossibleSend, MarkPossibleSendOutcome, MarkRequest, NotSentProof,
    OutcomeDecision, OutcomeReport, RegistrationOutcome, RetryCoverageRequest, SendObservation,
    UsageConfirmation, Verification, MAX_DISPATCH_BATCH,
};
use crate::storage::finalgate::{
    capture_preflight_snapshot, check_stop_and_deadline, decode_storage_error,
    validate_request_facts, verify_committed_before_first_byte, verify_policy_locked,
    CommittedAdmission, ControlRevocationBarrier, FinalAdmissionRequest, FinalDenyCode,
};
use crate::storage::grants::{self, PolicyBinding, RevokeGrantRequest, TrustedAuthority};
use crate::storage::restore::{
    admit_with_epoch_in_tx, verify_admission_epoch_tx, EpochCheckedDispatchGuard,
    ExpectedGeneration, TrustedChannel as RestoreChannel,
};
use crate::storage::trust::{
    self, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver, DomainTrustCommandAction,
    DomainTrustCommandOutcome, TrustCommandEnvelope, TrustFreshness, TRUST_METHOD_USE,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OperationKey, OrderingKey, ProfileId, ProfileStorage,
    ProfileTxHandler, ProfileWriter, QueueError, SourceId, SqlValue, StorageError, StorageTx,
    SubmitOutcome, WorkClass, WorkSpec, WriterCommand, WriterConfig, WriterHandle,
};

const DISPATCH_OUTBOX_TOPIC: &str = "domain_trust.dispatch_requested";
const BUDGET_DISPUTED_TAG: &str = "budget_disputed";
const DISPATCH_LEASE_MS: u64 = 5_000;
const DISPATCH_DEDUP_WINDOW_MS: u64 = 2 * 3_600_000;
const DISPATCH_EXECUTOR_ID: &str = "local-test-executor-1";

fn not_sent_evidence_id(attempt_id: &str) -> String {
    format!("ns:{}", to_lower_hex(&sha256_bytes(attempt_id.as_bytes())))
}

fn ack_result_sha256(confirmation_id: &str, event_id: &str, attempt_id: &str) -> [u8; 32] {
    sha256_bytes(format!("local-rx-ack:{confirmation_id}:{event_id}:{attempt_id}").as_bytes())
}

fn deny_tag_to_code(tag: &str) -> FinalDenyCode {
    match tag {
        "fencing_conflict"
        | "lease_held"
        | "lease_ownership_lost"
        | "retry_not_idempotent"
        | "manual_reconcile"
        | "prior_attempt_ambiguous"
        | "not_cancellable" => FinalDenyCode::AlreadyMarkedReconciliationRequired,
        "deadline_or_lease_expired" | "dedup_window_expired" | "lease_expired" => {
            FinalDenyCode::DeadlineExpired
        }
        "recipient_mismatch" | "action_digest_mismatch" | "reservation_mismatch" => {
            FinalDenyCode::PreflightMismatch
        }
        "admission_closed" | "protected_mode" | "stale_epoch" | "stale_revision"
        | "barrier_fault" => FinalDenyCode::PolicyMismatchOrFault,
        _ => FinalDenyCode::from_tag(tag).unwrap_or(FinalDenyCode::StorageError),
    }
}

fn err_is_atomic(err: &StorageError, tag: &str) -> bool {
    matches!(err, StorageError::TransactionFailed(msg) if msg == &format!("atomic-refusal:{tag}"))
}

fn decode_atomic_err(err: StorageError) -> AtomicError {
    if err_is_atomic(&err, "policy_denied") {
        AtomicError::PolicyDenied
    } else if err_is_atomic(&err, "profile_mismatch") {
        AtomicError::ProfileMismatch
    } else if err_is_atomic(&err, "not_found") {
        AtomicError::NotFound
    } else if err_is_atomic(&err, "receipt_not_found") {
        AtomicError::ReceiptNotFound
    } else if err_is_atomic(&err, "fencing_conflict") {
        AtomicError::FencingConflict
    } else if err_is_atomic(&err, "idempotency_conflict") {
        AtomicError::IdempotencyConflict
    } else if err_is_atomic(&err, "capacity_limit") {
        AtomicError::CapacityLimitExceeded("capacity limit exceeded")
    } else if err_is_atomic(&err, "invalid_params") {
        AtomicError::InvalidParams("request rejected")
    } else {
        match &err {
            StorageError::TransactionFailed(msg) if msg == "restore:fencing_conflict" => {
                AtomicError::FencingConflict
            }
            StorageError::TransactionFailed(msg)
                if matches!(
                    msg.as_str(),
                    "restore:admission_closed"
                        | "restore:protected_mode"
                        | "restore:not_initialized"
                ) =>
            {
                AtomicError::PolicyDenied
            }
            _ => AtomicError::Storage(err),
        }
    }
}

fn ensure_distinct_op_key(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<(), StorageError> {
    let count = tx
        .query_row(
            "SELECT COUNT(*) FROM atomic_receipts
             WHERE owner_id = ?1 AND profile_id = ?2 AND operation_key = ?3
               AND method IN ('task.create', 'task.append_journal', 'vault.use_domain_binding')
               AND method != ?4;",
            &[
                SqlValue::Text(ctx.owner_id().to_owned()),
                SqlValue::Text(ctx.profile_id().as_str().to_owned()),
                SqlValue::Text(operation_key.to_owned()),
                SqlValue::Text(method.to_owned()),
            ],
        )?
        .get_i64(0)?;
    if count != 0 {
        return Err(StorageError::TransactionFailed(
            "atomic-refusal:idempotency_conflict".to_owned(),
        ));
    }
    Ok(())
}

type AtomicReceiptRow = (String, Option<DeliveryState>, Option<String>);

fn load_atomic_receipt_row(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<Option<AtomicReceiptRow>, StorageError> {
    let scope = [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Text(method.to_owned()),
        SqlValue::Text(operation_key.to_owned()),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM atomic_receipts
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
            &scope,
        )?
        .get_i64(0)?;
    if present == 0 {
        return Ok(None);
    }
    let row = tx.query_row(
        "SELECT result_json, receipt_state, delivery_state, outbox_event_id
         FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if row.get_text(1)? != "committed" {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt state".to_owned(),
        });
    }
    let delivery = match row.get(2) {
        None | Some(SqlValue::Null) => None,
        Some(SqlValue::Text(s)) if s == "not_sent" => Some(DeliveryState::NotSent),
        Some(SqlValue::Text(s)) if s == "acked" => Some(DeliveryState::Acked),
        _ => {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid delivery_state".to_owned(),
            });
        }
    };
    let event_id = match row.get(3) {
        None | Some(SqlValue::Null) => None,
        Some(SqlValue::Text(s)) => Some(s.clone()),
        _ => {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid outbox_event_id".to_owned(),
            });
        }
    };
    Ok(Some((row.get_text(0)?.to_owned(), delivery, event_id)))
}

fn load_dispatch_event_ref(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<Option<DispatchEventRef>, StorageError> {
    let scope = [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Text(method.to_owned()),
        SqlValue::Text(operation_key.to_owned()),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM dispatch_events
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
            &scope,
        )?
        .get_i64(0)?;
    if present == 0 {
        return Ok(None);
    }
    let row = tx.query_row(
        "SELECT event_id, state, current_attempt, fencing_epoch, authority_revision,
                policy_revision, generation, deadline_ms, recipient, action_sha256,
                effect_key, billing_key, reservation_id, reservation_state
         FROM dispatch_events
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    let Some(SqlValue::Blob(digest_bytes)) = row.get(9) else {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid dispatch action_sha256".to_owned(),
        });
    };
    if digest_bytes.len() != 32 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid dispatch action_sha256 length".to_owned(),
        });
    }
    let mut action_sha256 = [0u8; 32];
    action_sha256.copy_from_slice(digest_bytes);
    let reservation_id = match row.get(12) {
        None | Some(SqlValue::Null) => None,
        Some(SqlValue::Text(s)) => Some(s.clone()),
        _ => {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid dispatch reservation_id".to_owned(),
            });
        }
    };
    Ok(Some(DispatchEventRef {
        event_id: row.get_text(0)?.to_owned(),
        state: row.get_text(1)?.to_owned(),
        current_attempt: u64::try_from(row.get_i64(2)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid current_attempt".to_owned(),
            }
        })?,
        fencing_epoch: u64::try_from(row.get_i64(3)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid fencing_epoch".to_owned(),
            }
        })?,
        authority_revision: u64::try_from(row.get_i64(4)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid authority_revision".to_owned(),
            }
        })?,
        policy_revision: u64::try_from(row.get_i64(5)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid policy_revision".to_owned(),
            }
        })?,
        generation: u64::try_from(row.get_i64(6)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid dispatch generation".to_owned(),
            }
        })?,
        deadline_ms: u64::try_from(row.get_i64(7)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid deadline_ms".to_owned(),
            }
        })?,
        recipient: row.get_text(8)?.to_owned(),
        action_sha256,
        effect_key: row.get_text(10)?.to_owned(),
        billing_key: row.get_text(11)?.to_owned(),
        reservation_id,
        reservation_state: row.get_text(13)?.to_owned(),
    }))
}

struct DispatchEventRef {
    event_id: String,
    state: String,
    current_attempt: u64,
    fencing_epoch: u64,
    authority_revision: u64,
    policy_revision: u64,
    generation: u64,
    deadline_ms: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reservation_id: Option<String>,
    reservation_state: String,
}

#[derive(Clone)]
struct ActiveLease {
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    lease_expires_ms: u64,
}

#[derive(Default)]
struct LeaseState {
    active_leases: BTreeMap<String, ActiveLease>,
}

impl LeaseState {
    fn register(&mut self, event_id: &str, lease: ActiveLease) {
        self.active_leases.insert(event_id.to_owned(), lease);
    }

    fn clear_attempt(&mut self, event_id: &str, attempt_id: &str) {
        if self
            .active_leases
            .get(event_id)
            .is_some_and(|lease| lease.attempt_id == attempt_id)
        {
            self.active_leases.remove(event_id);
        }
    }

    fn clear_expired(&mut self, now_ms: u64) {
        self.active_leases
            .retain(|_, lease| lease.lease_expires_ms > now_ms);
    }

    fn verify(&self, view: &AttemptView<'_>, lease_expires_ms: u64) -> Result<(), &'static str> {
        let Some(active) = self.active_leases.get(view.event_id) else {
            return Err("lease_ownership_lost");
        };
        if active.attempt_id != view.attempt_id
            || active.attempt_no != view.attempt_no
            || active.executor_id != view.executor_id
            || active.fencing_epoch != view.fencing_epoch
            || active.lease_expires_ms != lease_expires_ms
        {
            return Err("lease_ownership_lost");
        }
        Ok(())
    }
}

struct ProtectedFirstByteBarrier<'a> {
    committed: CommittedAdmission,
    lease_expires_ms: u64,
    method: &'a str,
    leases: &'a Mutex<LeaseState>,
    policy_store: &'a PolicyStore,
    admission_gate: &'a AdmissionGate,
    control_revocations: &'a ControlRevocationBarrier,
    clock: &'a dyn PolicyClock,
    denied_reason: Option<&'static str>,
}

impl ProtectedFirstByteBarrier<'_> {
    fn check_first_byte(&self, view: &AttemptView<'_>) -> Result<(), &'static str> {
        let post_now_ms = self.clock.now_ms();
        if post_now_ms < self.committed.last_checked_now_ms()
            || post_now_ms >= view.deadline_ms
            || post_now_ms >= self.lease_expires_ms
        {
            return Err("deadline_or_lease_expired");
        }
        if let Some(until) = view.dedup_until_ms {
            if post_now_ms >= until {
                return Err("dedup_window_expired");
            }
        }
        let action = self.committed.action();
        let expected_recipient = format!("{}{}", action.origin, action.path);
        if expected_recipient != view.recipient {
            return Err("recipient_mismatch");
        }
        let Ok(expected_digest) = decode_action_sha256_hex(&action.action_sha256) else {
            return Err("action_digest_mismatch");
        };
        if expected_digest != view.action_sha256 {
            return Err("action_digest_mismatch");
        }
        let expected_rsv = budget_reservation_id(
            &action.owner_user_id,
            &action.profile_id,
            self.method,
            action.operation_key.as_str(),
        );
        if expected_rsv != view.reservation_id {
            return Err("reservation_mismatch");
        }
        {
            let Ok(guard) = self.leases.lock() else {
                return Err("barrier_fault");
            };
            guard.verify(view, self.lease_expires_ms)?;
        }
        verify_committed_before_first_byte(
            &self.committed,
            self.policy_store,
            self.admission_gate,
            self.control_revocations,
            post_now_ms,
        )
        .map_err(FinalDenyCode::as_tag)
    }
}

impl FirstByteBarrier for ProtectedFirstByteBarrier<'_> {
    fn allow_first_byte(&mut self, view: &AttemptView<'_>) -> Result<(), &'static str> {
        match self.check_first_byte(view) {
            Ok(()) => {
                self.denied_reason = None;
                Ok(())
            }
            Err(reason) => {
                self.denied_reason = Some(reason);
                Err(reason)
            }
        }
    }
}

struct PendingMarker {
    owner_id: String,
    profile_id: String,
    method: String,
    operation_key: String,
    event_id: String,
    attempt_no: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reservation_id: String,
    reserve_units: i64,
    deadline_ms: u64,
    verified_at_ms: u64,
}

struct StagedAck {
    operation_key: String,
    confirmation_id: String,
    actual: BudgetUsage,
}

struct AttemptGuardInput<'a> {
    request: &'a FinalAdmissionRequest,
    freshness: TrustFreshness,
    hmac_key: &'a DestinationTrustHmacKey,
    initial_pin: (&'a str, u64),
    expected_generation: ExpectedGeneration<'a>,
}

struct ProtectedDispatchGuard<'a> {
    policy_store: &'a PolicyStore,
    authorizer: &'a Arc<CedarAuthorizer>,
    admission_gate: &'a AdmissionGate,
    clock: &'a dyn PolicyClock,
    control_revocations: &'a ControlRevocationBarrier,
    attempt: Option<AttemptGuardInput<'a>>,
    committed_slot: Option<Rc<RefCell<Option<CommittedAdmission>>>>,
    ack: Option<StagedAck>,
    disputed_slot: Option<Rc<Cell<bool>>>,
    cancel_evidence_id: Option<String>,
    pending_marker: Option<PendingMarker>,
}

impl DispatchGuard for ProtectedDispatchGuard<'_> {
    fn verify_attempt(
        &mut self,
        tx: &mut StorageTx<'_>,
        facts: &AttemptFacts<'_>,
    ) -> Result<Verification, StorageError> {
        self.pending_marker = None;
        if facts.is_retry || facts.prior_outcome_ambiguous || facts.reservation_id.is_some() {
            // Ambiguous or prior attempts are never blindly retried in this slice.
            return Ok(Verification::Denied("retry_not_idempotent"));
        }
        let input = self
            .attempt
            .take()
            .ok_or_else(|| StorageError::TransactionFailed("missing_attempt_input".to_owned()))?;
        let req = input.request;
        let expected_recipient = format!("{}{}", req.prepared.origin, req.prepared.path);
        if facts.owner_id != req.channel.owner.user_id
            || facts.profile_id != req.channel.profile_id.as_str()
            || facts.method != TRUST_METHOD_USE
            || facts.operation_key != req.operation_key.as_str()
            || facts.authority_revision != req.authority_revision
            || facts.policy_revision != req.expected_policy.generation
            || facts.deadline_ms != req.deadline_ms
            || u64::try_from(facts.reserve_units).ok() != Some(req.request_budget.max_usd_micros)
            || facts.recipient != expected_recipient
        {
            return Ok(Verification::Denied("params_mismatch"));
        }
        if let Err(code) = self.control_revocations.check(
            std::slice::from_ref(&req.grant_id),
            &req.channel.owner.user_id,
            &req.binding_id,
        ) {
            return Ok(Verification::Denied(code.as_tag()));
        }
        let pre_now = self.clock.now_ms();
        if pre_now < facts.now_ms {
            return Ok(Verification::Denied("deadline_expired"));
        }
        let pre_validated = match validate_request_facts(req, pre_now) {
            Ok(v) => v,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };
        if decode_action_sha256_hex(&pre_validated.action_sha256)? != facts.action_sha256 {
            return Ok(Verification::Denied("params_mismatch"));
        }
        let committed = admit_with_epoch_in_tx(
            tx,
            self.policy_store,
            self.authorizer,
            self.admission_gate,
            self.clock,
            input.hmac_key,
            req,
            input.freshness,
            Some(input.initial_pin),
            input.expected_generation,
        )?;
        if decode_action_sha256_hex(&committed.action().action_sha256)? != facts.action_sha256 {
            return Err(StorageError::TransactionFailed(
                "action_digest_mismatch".to_owned(),
            ));
        }
        let reservation_id = budget_reservation_id(
            facts.owner_id,
            facts.profile_id,
            facts.method,
            facts.operation_key,
        );
        if !is_clean_identifier(&reservation_id, 256) {
            return Err(StorageError::TransactionFailed(
                "invalid_reservation_id".to_owned(),
            ));
        }
        self.pending_marker = Some(PendingMarker {
            owner_id: facts.owner_id.to_owned(),
            profile_id: facts.profile_id.to_owned(),
            method: facts.method.to_owned(),
            operation_key: facts.operation_key.to_owned(),
            event_id: facts.event_id.to_owned(),
            attempt_no: facts.attempt_no,
            recipient: facts.recipient.to_owned(),
            action_sha256: facts.action_sha256,
            effect_key: facts.effect_key.to_owned(),
            billing_key: facts.billing_key.to_owned(),
            reservation_id,
            reserve_units: facts.reserve_units,
            deadline_ms: facts.deadline_ms,
            verified_at_ms: committed.last_checked_now_ms(),
        });
        if let Some(slot) = &self.committed_slot {
            *slot.borrow_mut() = Some(committed);
        }
        Ok(Verification::Verified)
    }

    fn mark_possible_send(
        &mut self,
        _tx: &mut StorageTx<'_>,
        request: &MarkPossibleSend<'_>,
    ) -> Result<MarkPossibleSendOutcome, StorageError> {
        let pending = self
            .pending_marker
            .take()
            .ok_or_else(|| StorageError::TransactionFailed("missing_admitted_marker".to_owned()))?;
        if request.owner_id != pending.owner_id
            || request.profile_id != pending.profile_id
            || request.method != pending.method
            || request.operation_key != pending.operation_key
            || request.event_id != pending.event_id
            || request.attempt_no != pending.attempt_no
            || request.recipient != pending.recipient
            || request.action_sha256 != pending.action_sha256
            || request.effect_key != pending.effect_key
            || request.billing_key != pending.billing_key
            || request.reserve_units != pending.reserve_units
            || request.deadline_ms != pending.deadline_ms
            || request.now_ms > pending.verified_at_ms
        {
            return Err(StorageError::TransactionFailed(
                "marker_scope_mismatch".to_owned(),
            ));
        }
        // `budgets::mark_possible_send` was already written once by `admit_with_epoch_in_tx`.
        Ok(MarkPossibleSendOutcome::Marked {
            reservation_id: pending.reservation_id,
            reservation_units: pending.reserve_units,
        })
    }

    fn check_coverage(
        &mut self,
        _tx: &mut StorageTx<'_>,
        _request: &RetryCoverageRequest<'_>,
    ) -> Result<CoverageOutcome, StorageError> {
        Ok(CoverageOutcome::NotCovered("retry_not_idempotent"))
    }

    fn confirm_usage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &UsageConfirmation<'_>,
    ) -> Result<(), StorageError> {
        let staged = self
            .ack
            .take()
            .ok_or_else(|| StorageError::TransactionFailed("missing_ack_usage".to_owned()))?;
        let actual_units = u64::try_from(request.actual_units)
            .map_err(|_| StorageError::TransactionFailed("invalid_actual_units".to_owned()))?;
        if request.operation_key != staged.operation_key
            || request.confirmation_id != staged.confirmation_id
            || actual_units != staged.actual.usd_micros
        {
            return Err(StorageError::TransactionFailed(
                "ack_usage_mismatch".to_owned(),
            ));
        }
        match budgets::confirm_usage(
            tx,
            &ConfirmUsageRequest {
                owner_id: request.owner_id.to_owned(),
                profile_id: request.profile_id.to_owned(),
                method: request.method.to_owned(),
                operation_key: request.operation_key.to_owned(),
                confirmation_id: request.confirmation_id.to_owned(),
                actual: staged.actual,
                now_ms: request.now_ms,
            },
        )? {
            ConfirmOutcome::Settled(_) | ConfirmOutcome::AlreadySettled(_) => Ok(()),
            ConfirmOutcome::Disputed(_) => {
                if let Some(slot) = &self.disputed_slot {
                    slot.set(true);
                }
                Ok(())
            }
        }
    }

    fn cancel_reservation(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &CancelReservation<'_>,
    ) -> Result<(), StorageError> {
        let proof = match self.cancel_evidence_id.take() {
            Some(evidence_id) => CancelProof::ReconciledNoEffect { evidence_id },
            None => CancelProof::BeforeSend,
        };
        match budgets::cancel_reservation(
            tx,
            &CancelReservationRequest {
                owner_id: request.owner_id.to_owned(),
                profile_id: request.profile_id.to_owned(),
                method: request.method.to_owned(),
                operation_key: request.operation_key.to_owned(),
                proof,
                now_ms: request.now_ms,
            },
        )? {
            CancelOutcome::Released(_) | CancelOutcome::AlreadyReleased(_) => Ok(()),
            CancelOutcome::HeldUnknown(_) => Err(StorageError::TransactionFailed(
                "reservation_held_unknown".to_owned(),
            )),
            CancelOutcome::Disputed(_) => Err(StorageError::TransactionFailed(
                "reservation_disputed".to_owned(),
            )),
        }
    }
}

#[derive(Clone)]
pub(super) struct BindingAnchor {
    pub owner_id: String,
    pub profile_id: String,
    pub binding_id: String,
    pub version: u64,
    pub row_sequence: u64,
    pub revoked: bool,
    pub revoked_at_ms: Option<u64>,
}

pub(super) struct ProtectedReceiptAccess {
    pub owner: OwnerContext,
    pub grant_id: String,
    pub grant_version: u64,
    pub binding_id: String,
    pub expected_binding_version: u64,
    pub expected_policy: PolicyBinding,
    pub action_id: String,
    pub anchor: BindingAnchor,
}

struct ResolvedProtectedAccess {
    owner: OwnerContext,
    grant_id: String,
    grant_version: u64,
    binding_id: String,
    expected_binding_version: u64,
    expected_policy: PolicyBinding,
    action_id: String,
    hmac_key: DestinationTrustHmacKey,
    anchor: BindingAnchor,
    now_ms: u64,
}

struct ProtectedAccessRef<'a> {
    owner: &'a OwnerContext,
    grant_id: &'a str,
    grant_version: u64,
    binding_id: &'a str,
    expected_binding_version: u64,
    expected_policy: &'a PolicyBinding,
    action_id: &'a str,
    hmac_key: &'a DestinationTrustHmacKey,
    anchor: &'a BindingAnchor,
    now_ms: u64,
}

enum AccessCheckOutcome {
    Allowed,
    Denied(FinalDenyCode),
}

struct ReceiptAccessMeta<'a> {
    binding_id: &'a str,
    binding_version: u64,
    grant_id: &'a str,
    grant_version: u64,
    policy_generation: u64,
}

fn parse_receipt_access_meta(value: &Value) -> Result<ReceiptAccessMeta<'_>, StorageError> {
    let binding_id = value
        .get("binding_id")
        .and_then(Value::as_str)
        .filter(|s| is_clean_identifier(s, 256))
        .ok_or_else(|| StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt binding_id".to_owned(),
        })?;
    let binding_version = value
        .get("binding_version")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt binding_version".to_owned(),
        })?;
    let grant_id = value
        .get("grant_id")
        .and_then(Value::as_str)
        .filter(|s| is_clean_identifier(s, 256))
        .ok_or_else(|| StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt grant_id".to_owned(),
        })?;
    let grant_version = value
        .get("grant_version")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt grant_version".to_owned(),
        })?;
    let policy_generation = value
        .get("policy_generation")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt policy_generation".to_owned(),
        })?;
    Ok(ReceiptAccessMeta {
        binding_id,
        binding_version,
        grant_id,
        grant_version,
        policy_generation,
    })
}

fn check_grant_chain_unrevoked_tx(
    tx: &StorageTx<'_>,
    profile_id: &str,
    grant_id: &str,
    grant_version: u64,
    now_ms: u64,
) -> Result<Result<Vec<String>, FinalDenyCode>, StorageError> {
    if !is_clean_identifier(grant_id, 256) || grant_version == 0 {
        return Ok(Err(FinalDenyCode::PolicyMismatchOrFault));
    }
    let mut visited = BTreeSet::new();
    let mut chain_ids = Vec::new();
    let mut cur_id = grant_id.to_owned();
    let mut cur_version = grant_version;
    for _ in 0..grants::MAX_CHAIN_DEPTH {
        if !visited.insert((cur_id.clone(), cur_version)) {
            return Ok(Err(FinalDenyCode::GrantDenied));
        }
        let Ok(ver_i64) = i64::try_from(cur_version) else {
            return Ok(Err(FinalDenyCode::PolicyMismatchOrFault));
        };
        let scope = [
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(cur_id.clone()),
            SqlValue::Integer(ver_i64),
        ];
        let rev_count = tx
            .query_row(
                "SELECT COUNT(*) FROM guanxi_grant_revocations
                 WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3;",
                &scope,
            )?
            .get_i64(0)?;
        if rev_count != 0 {
            return Ok(Err(FinalDenyCode::Revoked));
        }
        let present = tx
            .query_row(
                "SELECT COUNT(*) FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3;",
                &scope,
            )?
            .get_i64(0)?;
        if present != 1 {
            return Ok(Err(FinalDenyCode::GrantDenied));
        }
        let row = tx.query_row(
            "SELECT parent_grant_id, parent_version, issued_at_ms, expires_at_ms
             FROM guanxi_grants
             WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3;",
            &scope,
        )?;
        let parent_id = match row.get(0) {
            None | Some(SqlValue::Null) => None,
            Some(SqlValue::Text(s)) => Some(s.clone()),
            Some(_) => return Ok(Err(FinalDenyCode::GrantDenied)),
        };
        let parent_version = match row.get(1) {
            None | Some(SqlValue::Null) => None,
            Some(SqlValue::Integer(v)) => match u64::try_from(*v) {
                Ok(ver) => Some(ver),
                Err(_) => return Ok(Err(FinalDenyCode::GrantDenied)),
            },
            Some(_) => return Ok(Err(FinalDenyCode::GrantDenied)),
        };
        let Ok(issued_at_ms) = u64::try_from(row.get_i64(2)?) else {
            return Ok(Err(FinalDenyCode::GrantDenied));
        };
        if now_ms < issued_at_ms {
            return Ok(Err(FinalDenyCode::GrantDenied));
        }
        let expires_at_ms = match row.get(3) {
            None | Some(SqlValue::Null) => None,
            Some(SqlValue::Integer(v)) => match u64::try_from(*v) {
                Ok(exp) => Some(exp),
                Err(_) => return Ok(Err(FinalDenyCode::GrantDenied)),
            },
            Some(_) => return Ok(Err(FinalDenyCode::GrantDenied)),
        };
        if expires_at_ms.is_some_and(|exp| now_ms >= exp) {
            return Ok(Err(FinalDenyCode::DeadlineExpired));
        }
        chain_ids.push(cur_id);
        match (parent_id, parent_version) {
            (None, None) => return Ok(Ok(chain_ids)),
            (Some(pid), Some(pver)) if is_clean_identifier(&pid, 256) && pver > 0 => {
                cur_id = pid;
                cur_version = pver;
            }
            _ => return Ok(Err(FinalDenyCode::GrantDenied)),
        }
    }
    Ok(Err(FinalDenyCode::GrantDenied))
}

pub(super) struct SubmitInput {
    pub ctx: TrustedContext,
    pub canonical_payload: Vec<u8>,
    pub request: FinalAdmissionRequest,
    pub freshness: TrustFreshness,
    pub binding_anchor: BindingAnchor,
    pub expected_generation_id: String,
    pub expected_generation_epoch: u64,
}

pub(super) struct CedarFaultReport {
    pub error_class: &'static str,
    pub raw_allow_suppressed: bool,
}

pub(super) type CedarFaultHook = Arc<dyn Fn() -> Option<CedarFaultReport> + Send + Sync>;

pub(super) enum SubmitOutcomeKind {
    Delivered {
        result: Value,
    },
    Denied {
        code: FinalDenyCode,
        post_commit_held: bool,
    },
    CedarFault {
        error_class: &'static str,
        raw_allow_suppressed: bool,
    },
    UncertainAfterSend(&'static str),
    UncertainBeforeSend,
}

pub(super) enum SettleOutcomeKind {
    Settled {
        event_id: String,
        confirmation_id: String,
        actual: BudgetUsage,
        duplicate: bool,
    },
    Disputed(&'static str),
    Denied(&'static str),
}

pub(super) enum ReceiverDelivery {
    Delivered { receipt: VerifiedReceiverReceipt },
    ResponseLost,
}

enum ProtectedCommand {
    SubmitAndMark {
        input: Box<SubmitInput>,
        hmac_key: DestinationTrustHmacKey,
        initial_bundle_version: String,
        initial_revocation_epoch: u64,
        now_ms: u64,
    },
    AbortNotSent {
        ctx: TrustedContext,
        operation_key: String,
        event_id: String,
        attempt_id: String,
        proof: NotSentProof,
        now_ms: u64,
    },
    RecordAmbiguous {
        ctx: TrustedContext,
        operation_key: String,
        event_id: String,
        attempt_id: String,
        attempt_no: u64,
        fencing_epoch: u64,
        code: &'static str,
        now_ms: u64,
    },
    SettleAck {
        ctx: TrustedContext,
        receipt: Box<VerifiedReceiverReceipt>,
        now_ms: u64,
    },
    Recover {
        ctx: TrustedContext,
        now_ms: u64,
    },
    RevokeGrant {
        ctx: TrustedContext,
        operation_key: OperationKey,
        authority: TrustedAuthority,
        request: RevokeGrantRequest,
        policy: PolicyBinding,
        now_ms: u64,
    },
    RevokeBinding {
        ctx: TrustedContext,
        owner: OwnerContext,
        operation_key: OperationKey,
        binding_id: String,
        expected_version: u64,
        hmac_key: DestinationTrustHmacKey,
        now_ms: u64,
    },
    TaskCreate {
        prepared: Box<PreparedCreateTask>,
        expected_generation_id: String,
        expected_generation_epoch: u64,
        protected_access: Option<Box<ResolvedProtectedAccess>>,
    },
    TaskAppend {
        prepared: Box<PreparedAppendJournal>,
        expected_generation_id: String,
        expected_generation_epoch: u64,
        protected_access: Option<Box<ResolvedProtectedAccess>>,
    },
    TaskGetHandoff {
        prepared: Box<PreparedGetHandoff>,
    },
    GetReceipt {
        ctx: TrustedContext,
        request: GetOperationReceiptRequest,
        result_budget: Option<usize>,
        protected_access: Option<Box<ResolvedProtectedAccess>>,
    },
}

struct SizeAcc(Option<usize>);

impl SizeAcc {
    fn new() -> Self {
        Self(Some(0))
    }

    fn add(&mut self, n: usize) {
        self.0 = self.0.and_then(|acc| acc.checked_add(n));
    }

    fn add_str(&mut self, s: &str) {
        self.add(s.len());
    }

    fn add_opt_str(&mut self, s: Option<&str>) {
        if let Some(s) = s {
            self.add_str(s);
        }
    }

    fn add_owner(&mut self, owner: &OwnerContext) {
        self.add_str(&owner.user_id);
        self.add_str(&owner.profile_id);
        self.add_opt_str(owner.project_id.as_deref());
        self.add_opt_str(owner.peer_id.as_deref());
    }

    fn add_ctx(&mut self, ctx: &TrustedContext) {
        self.add_str(ctx.owner_id());
        self.add_str(ctx.profile_id().as_str());
    }

    fn add_anchor(&mut self, anchor: &BindingAnchor) {
        self.add_str(&anchor.owner_id);
        self.add_str(&anchor.profile_id);
        self.add_str(&anchor.binding_id);
    }

    fn add_access(&mut self, access: Option<&ResolvedProtectedAccess>) {
        if let Some(access) = access {
            self.add(std::mem::size_of::<ResolvedProtectedAccess>());
            self.add_owner(&access.owner);
            self.add_str(&access.grant_id);
            self.add_str(&access.binding_id);
            self.add_str(&access.expected_policy.bundle_sha256);
            self.add_str(&access.action_id);
            self.add_anchor(&access.anchor);
        }
    }

    fn finish(self) -> Option<usize> {
        self.0
    }
}

// Conservative bounds for private validated string fields inside external storage structs
// (`IndependentTrustFreshness`, `L4GrantConsent`, `NotSentProof`) that this module cannot edit.
const FRESHNESS_INDEPENDENT_PRIVATE_BOUND: usize = 3 * 256;
const FRESHNESS_CONSENT_PRIVATE_BOUND: usize = 256 + 64 + 256;
const NOT_SENT_PROOF_PRIVATE_IDS_BOUND: usize = 2 * 256;

impl ProtectedCommand {
    fn checked_payload_bytes(&self) -> Option<usize> {
        let mut acc = SizeAcc::new();
        match self {
            Self::SubmitAndMark {
                input,
                initial_bundle_version,
                ..
            } => {
                acc.add_ctx(&input.ctx);
                acc.add(input.canonical_payload.len());
                let req = &input.request;
                acc.add_owner(&req.channel.owner);
                acc.add_str(req.channel.profile_id.as_str());
                acc.add_str(&req.channel.node_id);
                let actor = &req.channel.actor;
                acc.add_str(&actor.owner_user_id);
                acc.add_str(&actor.profile_id);
                acc.add_opt_str(actor.project_id.as_deref());
                acc.add_str(&actor.session_id);
                acc.add_str(&actor.task_id);
                acc.add_str(&actor.node_id);
                acc.add_str(&actor.area_id);
                acc.add_str(&actor.recipient_id);
                acc.add_str(&actor.executor_id);
                acc.add_str(&actor.executor_version);
                acc.add_str(&actor.artifact_sha256);
                let prep = &req.prepared;
                acc.add_str(&prep.origin);
                acc.add_str(&prep.method);
                acc.add_str(&prep.path);
                acc.add_str(&prep.operation_intent);
                acc.add_str(&prep.body_sha256);
                for vault_ref in &prep.vault_refs {
                    acc.add_str(vault_ref.as_str());
                }
                acc.add_opt_str(prep.input_field_hint.as_deref());
                acc.add_opt_str(prep.input_text_preview.as_deref());
                let exp = &req.expected;
                acc.add_str(&exp.origin);
                acc.add_str(&exp.method);
                acc.add_str(&exp.path);
                acc.add_str(&exp.operation_intent);
                acc.add_str(&exp.body_sha256);
                acc.add_str(&req.action_id);
                acc.add_str(&req.grant_id);
                acc.add_str(&req.binding_id);
                acc.add_str(&req.expected_policy.bundle_sha256);
                acc.add_str(req.operation_key.as_str());
                acc.add_str(&req.source.source_id);
                acc.add_str(&req.tariff.tariff_id);
                if let Some(preflight) = &req.preflight {
                    acc.add_str(&preflight.digest_sha256);
                    acc.add_str(&preflight.policy.bundle_sha256);
                }
                match &input.freshness {
                    TrustFreshness::Unverified => {}
                    TrustFreshness::Independent(_) => {
                        acc.add(FRESHNESS_INDEPENDENT_PRIVATE_BOUND);
                    }
                    TrustFreshness::NewConsent { recovery_id, .. } => {
                        acc.add_str(recovery_id);
                        acc.add(FRESHNESS_CONSENT_PRIVATE_BOUND);
                    }
                }
                acc.add_anchor(&input.binding_anchor);
                acc.add_str(&input.expected_generation_id);
                acc.add_str(initial_bundle_version);
            }
            Self::AbortNotSent {
                ctx,
                operation_key,
                event_id,
                attempt_id,
                ..
            } => {
                acc.add_ctx(ctx);
                acc.add_str(operation_key);
                acc.add_str(event_id);
                acc.add_str(attempt_id);
                // `NotSentProof` retains copies of `event_id`/`attempt_id` plus private IDs.
                acc.add_str(event_id);
                acc.add_str(attempt_id);
                acc.add(NOT_SENT_PROOF_PRIVATE_IDS_BOUND);
            }
            Self::RecordAmbiguous {
                ctx,
                operation_key,
                event_id,
                attempt_id,
                code,
                ..
            } => {
                acc.add_ctx(ctx);
                acc.add_str(operation_key);
                acc.add_str(event_id);
                acc.add_str(attempt_id);
                acc.add_str(code);
            }
            Self::SettleAck { ctx, receipt, .. } => {
                acc.add_ctx(ctx);
                acc.add(receipt.retained_bytes()?);
            }
            Self::Recover { ctx, .. } => {
                acc.add_ctx(ctx);
            }
            Self::RevokeGrant {
                ctx,
                operation_key,
                authority,
                request,
                policy,
                ..
            } => {
                acc.add_ctx(ctx);
                acc.add_str(operation_key.as_str());
                acc.add_str(authority.profile_id());
                acc.add_str(&request.grant_id);
                acc.add_str(&request.reason_code);
                acc.add_str(&policy.bundle_sha256);
            }
            Self::RevokeBinding {
                ctx,
                owner,
                operation_key,
                binding_id,
                ..
            } => {
                acc.add_ctx(ctx);
                acc.add_owner(owner);
                acc.add_str(operation_key.as_str());
                acc.add_str(binding_id);
            }
            Self::TaskCreate {
                prepared,
                expected_generation_id,
                protected_access,
                ..
            } => {
                acc.add_access(protected_access.as_deref());
                acc.add(prepared.declared_payload_bytes());
                acc.add_str(expected_generation_id);
            }
            Self::TaskAppend {
                prepared,
                expected_generation_id,
                protected_access,
                ..
            } => {
                acc.add_access(protected_access.as_deref());
                acc.add(prepared.declared_payload_bytes());
                acc.add_str(expected_generation_id);
            }
            Self::TaskGetHandoff { prepared } => {
                acc.add(prepared.declared_payload_bytes());
            }
            Self::GetReceipt {
                ctx,
                request,
                protected_access,
                ..
            } => {
                acc.add_ctx(ctx);
                acc.add_str(&request.method);
                acc.add_str(request.operation_key.as_str());
                acc.add_access(protected_access.as_deref());
            }
        }
        acc.finish()
    }
}

impl WriterCommand for ProtectedCommand {
    fn payload_bytes(&self) -> usize {
        self.checked_payload_bytes().unwrap_or(usize::MAX)
    }
}

enum ProtectedOutput {
    Marked {
        attempt: Box<crate::storage::dispatch::MarkedAttempt>,
        committed: Box<CommittedAdmission>,
        event_id: String,
        revocation_epoch: u64,
        generation_epoch: u64,
        lease_expires_ms: u64,
    },
    ReplaySettled(Value),
    ReplayDenied {
        code: FinalDenyCode,
        post_commit_held: bool,
    },
    Aborted(AbortDecision),
    Outcome(OutcomeDecision),
    Settled(SettleOutcomeKind),
    Recovered(u32),
    RevokedGrant(grants::GrantCommandReceipt<grants::GrantRevocation>),
    RevokedBinding,
    TaskCreated {
        record: TaskRecord,
    },
    TaskAppended {
        ack: AppendJournalAck,
    },
    Handoff(HandoffEnvelope),
    Receipt(OperationReceipt),
}

struct ProtectedHandler {
    profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    control_revocations: Arc<ControlRevocationBarrier>,
    leases: Arc<Mutex<LeaseState>>,
    authorizer: Arc<CedarAuthorizer>,
    admission_gate: AdmissionGate,
    clock: Arc<dyn PolicyClock>,
}

impl ProtectedHandler {
    fn make_restore_channel(ctx: &TrustedContext) -> Result<RestoreChannel, StorageError> {
        RestoreChannel::new(ctx.profile_id().clone(), ctx.owner_id())
    }

    fn verify_protected_read_access(
        &self,
        tx: &mut StorageTx<'_>,
        ctx: &TrustedContext,
        access: &ProtectedAccessRef<'_>,
    ) -> Result<AccessCheckOutcome, StorageError> {
        if ctx.profile_id() != &self.profile_id
            || access.owner.profile_id != self.profile_id.as_str()
            || ctx.owner_id() != access.owner.user_id.as_str()
        {
            return Ok(AccessCheckOutcome::Denied(
                FinalDenyCode::OwnerOrChannelMismatch,
            ));
        }
        if let Err(err) = verify_command_access(tx, ctx, TRUST_METHOD_USE) {
            if err_is_atomic(&err, "policy_denied") {
                return Ok(AccessCheckOutcome::Denied(FinalDenyCode::Revoked));
            }
            if err_is_atomic(&err, "profile_mismatch") {
                return Ok(AccessCheckOutcome::Denied(
                    FinalDenyCode::OwnerOrChannelMismatch,
                ));
            }
            return Err(err);
        }
        let chain_ids = match check_grant_chain_unrevoked_tx(
            tx,
            ctx.profile_id().as_str(),
            access.grant_id,
            access.grant_version,
            access.now_ms,
        )? {
            Ok(ids) => ids,
            Err(code) => return Ok(AccessCheckOutcome::Denied(code)),
        };
        if let Err(code) =
            self.control_revocations
                .check(&chain_ids, &access.owner.user_id, access.binding_id)
        {
            return Ok(AccessCheckOutcome::Denied(code));
        }
        if let Err(code) = verify_policy_locked(
            &self.policy_store,
            access.expected_policy,
            None,
            None,
            &chain_ids,
            access.action_id,
            access.owner.peer_id.as_deref(),
            access.now_ms,
        ) {
            return Ok(AccessCheckOutcome::Denied(code));
        }
        let trust_access = trust::TrustAccessContext {
            ctx,
            owner: access.owner,
            profile_id: ctx.profile_id(),
        };
        let stored = match trust::get_domain_binding(
            tx,
            &trust_access,
            access.hmac_key,
            access.binding_id,
        ) {
            Ok(record) => record,
            Err(err) => {
                let code = decode_storage_error(err.clone());
                if code == FinalDenyCode::StorageError {
                    return Err(err);
                }
                return Ok(AccessCheckOutcome::Denied(code));
            }
        };
        if stored.binding.revoked {
            return Ok(AccessCheckOutcome::Denied(FinalDenyCode::Revoked));
        }
        if stored.version != access.expected_binding_version {
            return Ok(AccessCheckOutcome::Denied(
                FinalDenyCode::HmacOrBindingInvalid,
            ));
        }
        if stored.binding.policy_sha256.as_deref()
            != Some(access.expected_policy.bundle_sha256.as_str())
        {
            return Ok(AccessCheckOutcome::Denied(
                FinalDenyCode::PolicyMismatchOrFault,
            ));
        }
        if access.now_ms < stored.binding.verified_at_ms
            || stored
                .binding
                .expires_at_ms
                .is_some_and(|exp| access.now_ms >= exp)
        {
            return Ok(AccessCheckOutcome::Denied(FinalDenyCode::DeadlineExpired));
        }
        if access.anchor.revoked
            || access.anchor.owner_id != stored.owner_id
            || access.anchor.profile_id != stored.profile_id
            || access.anchor.binding_id != stored.binding.binding_id
            || access.anchor.version != stored.version
            || access.anchor.row_sequence != stored.row_sequence
            || access.anchor.revoked_at_ms != stored.revoked_at_ms
        {
            return Ok(AccessCheckOutcome::Denied(
                FinalDenyCode::HmacOrBindingInvalid,
            ));
        }
        Ok(AccessCheckOutcome::Allowed)
    }

    fn can_check_protected_key_scope(
        &self,
        tx: &mut StorageTx<'_>,
        ctx: &TrustedContext,
        protected_access: Option<ResolvedProtectedAccess>,
    ) -> Result<bool, StorageError> {
        let Some(access) = protected_access else {
            return Ok(false);
        };
        let check = ProtectedAccessRef {
            owner: &access.owner,
            grant_id: &access.grant_id,
            grant_version: access.grant_version,
            binding_id: &access.binding_id,
            expected_binding_version: access.expected_binding_version,
            expected_policy: &access.expected_policy,
            action_id: &access.action_id,
            hmac_key: &access.hmac_key,
            anchor: &access.anchor,
            now_ms: access.now_ms,
        };
        Ok(matches!(
            self.verify_protected_read_access(tx, ctx, &check)?,
            AccessCheckOutcome::Allowed
        ))
    }

    fn exec_submit_and_mark(
        &mut self,
        tx: &mut StorageTx<'_>,
        mut input: SubmitInput,
        hmac_key: DestinationTrustHmacKey,
        initial_bundle_version: String,
        initial_revocation_epoch: u64,
        now_ms: u64,
    ) -> Result<ProtectedOutput, StorageError> {
        let op_key_str = input.request.operation_key.as_str().to_owned();
        // Verify live access (owner/profile, atomic_authority, grant chain, control/policy
        // revocations, HMAC/binding/anchor) and live `#108` restore epoch strictly before
        // `ensure_distinct_op_key` / `begin_command` so revoked or stale callers cannot probe
        // existing keys via `IDEMPOTENCY_CONFLICT` or read settled replays.
        let access = ProtectedAccessRef {
            owner: &input.request.channel.owner,
            grant_id: &input.request.grant_id,
            grant_version: input.request.expected_grant_version,
            binding_id: &input.request.binding_id,
            expected_binding_version: input.request.expected_binding_version,
            expected_policy: &input.request.expected_policy,
            action_id: &input.request.action_id,
            hmac_key: &hmac_key,
            anchor: &input.binding_anchor,
            now_ms,
        };
        if let AccessCheckOutcome::Denied(code) =
            self.verify_protected_read_access(tx, &input.ctx, &access)?
        {
            return Ok(ProtectedOutput::ReplayDenied {
                code,
                post_commit_held: false,
            });
        }
        verify_admission_epoch_tx(
            tx,
            &input.ctx,
            Some(ExpectedGeneration {
                generation_id: &input.expected_generation_id,
                generation_epoch: input.expected_generation_epoch,
            }),
        )?;
        let meta = {
            let cmd_req = CommandRequest {
                ctx: &input.ctx,
                method: TRUST_METHOD_USE,
                operation_key: &input.request.operation_key,
                params_schema_version: 1,
                canonical_payload: &input.canonical_payload,
            };
            match begin_command(tx, &cmd_req)? {
                CommandStart::Replay(stored) => {
                    return self.exec_replay(tx, &input, &stored.result_json, now_ms);
                }
                CommandStart::Fresh(meta) => {
                    ensure_distinct_op_key(tx, &input.ctx, TRUST_METHOD_USE, &op_key_str)?;
                    meta
                }
            }
        };

        let validated = validate_request_facts(&input.request, now_ms)
            .map_err(crate::storage::finalgate::deny_err)?;
        if input.request.preflight.is_none() {
            let preflight =
                capture_preflight_snapshot(&input.request, initial_revocation_epoch, now_ms)
                    .map_err(crate::storage::finalgate::deny_err)?;
            input.request.preflight = Some(preflight);
        }
        let action_sha256 = decode_action_sha256_hex(&validated.action_sha256)?;
        let payload_json = serde_json::json!({
            "binding_id": input.request.binding_id.as_str(),
            "policy_generation": input.request.expected_policy.generation,
            "generation_epoch": input.expected_generation_epoch,
        })
        .to_string();
        let event_plan = plan_outbox_event(&meta, DISPATCH_OUTBOX_TOPIC, &payload_json)?;
        let receipt_meta = serde_json::json!({
            "status": "registered",
            "event_id": event_plan.event_id.as_str(),
            "action_sha256": validated.action_sha256.as_str(),
            "binding_id": input.request.binding_id.as_str(),
            "binding_version": input.request.expected_binding_version,
            "grant_id": input.request.grant_id.as_str(),
            "grant_version": input.request.expected_grant_version,
            "policy_generation": input.request.expected_policy.generation,
            "revocation_epoch": initial_revocation_epoch,
            "restore_generation_epoch": input.expected_generation_epoch,
            "dispatch_generation": input.expected_generation_epoch,
        })
        .to_string();
        let cost = input
            .canonical_payload
            .len()
            .saturating_add(receipt_meta.len())
            .saturating_add(event_plan.payload_json.len());
        let usage = plan_command_usage(&meta, cost)?;
        write_outbox_event(tx, &input.ctx, &event_plan)?;
        let cmd_req = CommandRequest {
            ctx: &input.ctx,
            method: TRUST_METHOD_USE,
            operation_key: &input.request.operation_key,
            params_schema_version: 1,
            canonical_payload: &input.canonical_payload,
        };
        write_command_receipt(tx, &cmd_req, &receipt_meta, Some(&event_plan.event_id))?;
        commit_command_usage(tx, &meta, &usage, Some(&event_plan))?;

        let recipient = format!(
            "{}{}",
            input.request.prepared.origin, input.request.prepared.path
        );
        let chain_id = format!("chain-{}", event_plan.event_id);
        let effect_key = format!("eff-{}", &validated.action_sha256[..32]);
        let billing_key = format!("bill-{}", &validated.action_sha256[..32]);
        let reserve_units = i64::try_from(input.request.request_budget.max_usd_micros)
            .map_err(|_| StorageError::InvalidConfig("reserve units overflow"))?;
        let spec = EventSpec {
            method: TRUST_METHOD_USE,
            operation_key: &op_key_str,
            event_id: &event_plan.event_id,
            chain_id: &chain_id,
            chain_seq: 1,
            recipient: &recipient,
            action_sha256,
            effect_key: &effect_key,
            billing_key: &billing_key,
            dedup_window_ms: DISPATCH_DEDUP_WINDOW_MS,
            deadline_ms: input.request.deadline_ms,
            max_attempts: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 500,
            reserve_units,
            fencing_epoch: 1,
            authority_revision: input.request.authority_revision,
            policy_revision: input.request.expected_policy.generation,
            expected_generation: input.expected_generation_epoch,
            now_ms,
        };
        if register_event_tx(tx, &input.ctx, &spec)? != RegistrationOutcome::Registered {
            return Err(crate::storage::finalgate::deny_err(
                FinalDenyCode::IdempotencyConflict,
            ));
        }

        let committed_slot = Rc::new(RefCell::new(None));
        let inner = ProtectedDispatchGuard {
            policy_store: &self.policy_store,
            authorizer: &self.authorizer,
            admission_gate: &self.admission_gate,
            clock: self.clock.as_ref(),
            control_revocations: &self.control_revocations,
            attempt: Some(AttemptGuardInput {
                request: &input.request,
                freshness: input.freshness,
                hmac_key: &hmac_key,
                initial_pin: (initial_bundle_version.as_str(), initial_revocation_epoch),
                expected_generation: ExpectedGeneration {
                    generation_id: &input.expected_generation_id,
                    generation_epoch: input.expected_generation_epoch,
                },
            }),
            committed_slot: Some(Rc::clone(&committed_slot)),
            ack: None,
            disputed_slot: None,
            cancel_evidence_id: None,
            pending_marker: None,
        };
        let mut epoch_guard =
            EpochCheckedDispatchGuard::new(Self::make_restore_channel(&input.ctx)?, inner);
        let mark_req = MarkRequest {
            method: TRUST_METHOD_USE,
            operation_key: &op_key_str,
            event_id: &event_plan.event_id,
            executor_id: DISPATCH_EXECUTOR_ID,
            fencing_epoch: 1,
            authority_revision: input.request.authority_revision,
            policy_revision: input.request.expected_policy.generation,
            expected_generation: input.expected_generation_epoch,
            expected_attempt: 0,
            expected_deadline_ms: input.request.deadline_ms,
            recipient: &recipient,
            action_sha256,
            effect_key: &effect_key,
            billing_key: &billing_key,
            lease_ms: DISPATCH_LEASE_MS,
            now_ms,
        };
        let attempt = match mark_attempt_tx(tx, &input.ctx, &mut epoch_guard, &mark_req)? {
            AttemptDecision::Marked(attempt) => attempt,
            AttemptDecision::Refused(tag) => {
                return Err(crate::storage::finalgate::deny_err(deny_tag_to_code(tag)));
            }
        };
        let committed = committed_slot.borrow_mut().take().ok_or_else(|| {
            StorageError::TransactionFailed("missing_committed_admission".to_owned())
        })?;
        let lease_expires_ms = now_ms
            .checked_add(DISPATCH_LEASE_MS)
            .ok_or_else(|| StorageError::TransactionFailed("time_overflow".to_owned()))?;
        let event_id = event_plan.event_id;
        let revocation_epoch = committed.action().revocation_epoch;
        let attempt_view_id = format!("att:{}:1", event_id);
        self.leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .register(
                &event_id,
                ActiveLease {
                    attempt_id: attempt_view_id,
                    attempt_no: 1,
                    executor_id: DISPATCH_EXECUTOR_ID.to_owned(),
                    fencing_epoch: 1,
                    lease_expires_ms,
                },
            );
        Ok(ProtectedOutput::Marked {
            attempt: Box::new(attempt),
            committed: Box::new(committed),
            event_id,
            revocation_epoch,
            generation_epoch: input.expected_generation_epoch,
            lease_expires_ms,
        })
    }

    fn exec_replay(
        &mut self,
        tx: &mut StorageTx<'_>,
        input: &SubmitInput,
        stored_result_json: &str,
        now_ms: u64,
    ) -> Result<ProtectedOutput, StorageError> {
        // Current access and live `#108` restore epoch were already verified in
        // `exec_submit_and_mark` inside this same transaction before `begin_command`.
        let op_key_str = input.request.operation_key.as_str();
        let lookup = OperationLookup {
            owner_id: input.ctx.owner_id().to_owned(),
            profile_id: input.ctx.profile_id().as_str().to_owned(),
            method: TRUST_METHOD_USE.to_owned(),
            operation_key: op_key_str.to_owned(),
        };
        let Some(event) = load_dispatch_event_ref(tx, &input.ctx, TRUST_METHOD_USE, op_key_str)?
        else {
            return Ok(ProtectedOutput::ReplayDenied {
                code: FinalDenyCode::ReservationNotActive,
                post_commit_held: false,
            });
        };
        if event.state == "acknowledged" && event.reservation_state == "settled" {
            let meta_val: Value = serde_json::from_str(stored_result_json).map_err(|_| {
                StorageError::IntegrityCheckFailed {
                    detail: "invalid stored receipt result".to_owned(),
                }
            })?;
            let meta = parse_receipt_access_meta(&meta_val)?;
            if meta.binding_id != input.request.binding_id.as_str()
                || meta.binding_version != input.request.expected_binding_version
                || meta.grant_id != input.request.grant_id.as_str()
                || meta.grant_version != input.request.expected_grant_version
                || meta.policy_generation != input.request.expected_policy.generation
            {
                return Ok(ProtectedOutput::ReplayDenied {
                    code: FinalDenyCode::PolicyMismatchOrFault,
                    post_commit_held: false,
                });
            }
            let status = budgets::reservation_status(tx, &lookup)?.ok_or_else(|| {
                StorageError::IntegrityCheckFailed {
                    detail: "settled dispatch missing budget reservation".to_owned(),
                }
            })?;
            if status.state == budgets::ReservationState::Disputed {
                return Ok(ProtectedOutput::ReplayDenied {
                    code: FinalDenyCode::AlreadyMarkedReconciliationRequired,
                    post_commit_held: true,
                });
            }
            if status.state != budgets::ReservationState::Settled {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "settled dispatch reservation state mismatch".to_owned(),
                });
            }
            let settlement_scope = [
                SqlValue::Text(input.ctx.owner_id().to_owned()),
                SqlValue::Text(input.ctx.profile_id().as_str().to_owned()),
                SqlValue::Text(TRUST_METHOD_USE.to_owned()),
                SqlValue::Text(op_key_str.to_owned()),
                SqlValue::Text(event.event_id.clone()),
            ];
            let settlement_count = tx
                .query_row(
                    "SELECT COUNT(*) FROM dispatch_settlements
                     WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
                       AND operation_key = ?4 AND event_id = ?5;",
                    &settlement_scope,
                )?
                .get_i64(0)?;
            if settlement_count != 1 {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "settled dispatch missing settlement record".to_owned(),
                });
            }
            let confirmation_id = tx
                .query_row(
                    "SELECT confirmation_id FROM dispatch_settlements
                     WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
                       AND operation_key = ?4 AND event_id = ?5;",
                    &settlement_scope,
                )?
                .get_text(0)?
                .to_owned();
            let actual = status.actual.unwrap_or_default();
            let result = serde_json::json!({
                "status": "delivered",
                "reservation_state": "settled",
                "settlement_status": "settled",
                "replayed": true,
                "event_id": event.event_id,
                "confirmation_id": confirmation_id,
                "action_sha256": to_lower_hex(&event.action_sha256),
                "binding_id": meta_val["binding_id"],
                "binding_version": meta_val["binding_version"],
                "grant_id": meta_val["grant_id"],
                "grant_version": meta_val["grant_version"],
                "policy_generation": event.policy_revision,
                "revocation_epoch": meta_val["revocation_epoch"],
                "restore_generation_epoch": meta_val["restore_generation_epoch"],
                "dispatch_generation": event.generation,
                "actual_usd_micros": actual.usd_micros,
                "actual_tokens": actual.tokens,
                "actual_steps": actual.steps,
            });
            return Ok(ProtectedOutput::ReplaySettled(result));
        }
        if event.reservation_state == "held" {
            let inner = ProtectedDispatchGuard {
                policy_store: &self.policy_store,
                authorizer: &self.authorizer,
                admission_gate: &self.admission_gate,
                clock: self.clock.as_ref(),
                control_revocations: &self.control_revocations,
                attempt: None,
                committed_slot: None,
                ack: None,
                disputed_slot: None,
                cancel_evidence_id: None,
                pending_marker: None,
            };
            let mut epoch_guard =
                EpochCheckedDispatchGuard::new(Self::make_restore_channel(&input.ctx)?, inner);
            let mark_req = MarkRequest {
                method: TRUST_METHOD_USE,
                operation_key: op_key_str,
                event_id: &event.event_id,
                executor_id: DISPATCH_EXECUTOR_ID,
                fencing_epoch: event.fencing_epoch,
                authority_revision: event.authority_revision,
                policy_revision: event.policy_revision,
                expected_generation: input.expected_generation_epoch,
                expected_attempt: event.current_attempt,
                expected_deadline_ms: event.deadline_ms,
                recipient: &event.recipient,
                action_sha256: event.action_sha256,
                effect_key: &event.effect_key,
                billing_key: &event.billing_key,
                lease_ms: DISPATCH_LEASE_MS,
                now_ms,
            };
            let code = match mark_attempt_tx(tx, &input.ctx, &mut epoch_guard, &mark_req)? {
                AttemptDecision::Marked(_) => {
                    return Err(StorageError::IntegrityCheckFailed {
                        detail: "unexpected retry admission on held reservation".to_owned(),
                    });
                }
                AttemptDecision::Refused(tag) => deny_tag_to_code(tag),
            };
            return Ok(ProtectedOutput::ReplayDenied {
                code,
                post_commit_held: true,
            });
        }
        Ok(ProtectedOutput::ReplayDenied {
            code: FinalDenyCode::ReservationNotActive,
            post_commit_held: false,
        })
    }

    fn exec_settle_ack(
        &mut self,
        tx: &mut StorageTx<'_>,
        ctx: TrustedContext,
        receipt: VerifiedReceiverReceipt,
        now_ms: u64,
    ) -> Result<ProtectedOutput, StorageError> {
        let operation_key = receipt.operation_key().to_owned();
        if receipt.owner_id() != ctx.owner_id()
            || receipt.profile_id() != ctx.profile_id().as_str()
            || receipt.rpc_method() != TRUST_METHOD_USE
        {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "receipt_scope_mismatch",
            )));
        }
        let Some(event) = load_dispatch_event_ref(tx, &ctx, TRUST_METHOD_USE, &operation_key)?
        else {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Denied(
                "not_found",
            )));
        };
        let Some(reservation_id) = event.reservation_id else {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Denied(
                "reservation_missing",
            )));
        };
        if event.current_attempt == 0 {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Denied(
                "attempt_not_found",
            )));
        }
        if receipt.event_id() != event.event_id
            || receipt.attempt_no() != event.current_attempt
            || receipt.fencing_epoch() != event.fencing_epoch
            || receipt.reservation_id() != reservation_id
            || receipt.recipient() != event.recipient
            || receipt.action_sha256() != event.action_sha256
            || receipt.effect_key() != event.effect_key
            || receipt.billing_key() != event.billing_key
        {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "receipt_scope_mismatch",
            )));
        }
        let att_scope = [
            SqlValue::Text(ctx.owner_id().to_owned()),
            SqlValue::Text(ctx.profile_id().as_str().to_owned()),
            SqlValue::Text(event.event_id.clone()),
            SqlValue::Integer(
                i64::try_from(receipt.attempt_no())
                    .map_err(|_| StorageError::InvalidConfig("attempt overflow"))?,
            ),
        ];
        let att_count = tx
            .query_row(
                "SELECT COUNT(*) FROM dispatch_attempts
                 WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3 AND attempt_no = ?4;",
                &att_scope,
            )?
            .get_i64(0)?;
        if att_count != 1 {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "attempt_not_found",
            )));
        }
        let att_row = tx.query_row(
            "SELECT attempt_id, executor_id, method, operation_key, fencing_epoch,
                    recipient, action_sha256, effect_key, billing_key, reservation_id
             FROM dispatch_attempts
             WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3 AND attempt_no = ?4;",
            &att_scope,
        )?;
        let attempt_id = att_row.get_text(0)?.to_owned();
        let executor_id = att_row.get_text(1)?.to_owned();
        let att_method = att_row.get_text(2)?;
        let att_op_key = att_row.get_text(3)?;
        let att_fencing_epoch =
            u64::try_from(att_row.get_i64(4)?).map_err(|_| StorageError::IntegrityCheckFailed {
                detail: "invalid attempt fencing_epoch".to_owned(),
            })?;
        let att_recipient = att_row.get_text(5)?;
        let Some(SqlValue::Blob(att_digest_bytes)) = att_row.get(6) else {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid attempt action_sha256".to_owned(),
            });
        };
        if att_digest_bytes.len() != 32 {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid attempt action_sha256 length".to_owned(),
            });
        }
        let mut att_action_sha256 = [0u8; 32];
        att_action_sha256.copy_from_slice(att_digest_bytes);
        let att_effect_key = att_row.get_text(7)?;
        let att_billing_key = att_row.get_text(8)?;
        let att_reservation_id = att_row.get_text(9)?;
        if att_method != TRUST_METHOD_USE
            || att_op_key != operation_key
            || receipt.attempt_id() != attempt_id
            || receipt.executor_id() != executor_id
            || receipt.fencing_epoch() != att_fencing_epoch
            || receipt.recipient() != att_recipient
            || receipt.action_sha256() != att_action_sha256
            || receipt.effect_key() != att_effect_key
            || receipt.billing_key() != att_billing_key
            || receipt.reservation_id() != att_reservation_id
        {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "receipt_scope_mismatch",
            )));
        }
        let Some((receipt_json, _, outbox_event_id)) =
            load_atomic_receipt_row(tx, &ctx, TRUST_METHOD_USE, &operation_key)?
        else {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "receipt_scope_mismatch",
            )));
        };
        if outbox_event_id.as_deref() != Some(event.event_id.as_str()) {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "receipt_scope_mismatch",
            )));
        }
        let receipt_val: Value = serde_json::from_str(&receipt_json).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid stored receipt result".to_owned(),
            }
        })?;
        let receipt_meta = parse_receipt_access_meta(&receipt_val)?;
        if receipt.binding_id() != receipt_meta.binding_id
            || receipt.binding_version() != receipt_meta.binding_version
            || receipt.grant_id() != receipt_meta.grant_id
            || receipt.grant_version() != receipt_meta.grant_version
            || receipt.policy_generation() != receipt_meta.policy_generation
        {
            return Ok(ProtectedOutput::Settled(SettleOutcomeKind::Disputed(
                "receipt_scope_mismatch",
            )));
        }
        let confirmation_id = receipt.confirmation_id().to_owned();
        let actual = receipt.actual();
        let actual_units = i64::try_from(actual.usd_micros)
            .map_err(|_| StorageError::InvalidConfig("actual_units overflow"))?;
        let result_sha256 = ack_result_sha256(&confirmation_id, &event.event_id, &attempt_id);
        let disputed = Rc::new(Cell::new(false));
        let inner = ProtectedDispatchGuard {
            policy_store: &self.policy_store,
            authorizer: &self.authorizer,
            admission_gate: &self.admission_gate,
            clock: self.clock.as_ref(),
            control_revocations: &self.control_revocations,
            attempt: None,
            committed_slot: None,
            ack: Some(StagedAck {
                operation_key: operation_key.clone(),
                confirmation_id: confirmation_id.clone(),
                actual,
            }),
            disputed_slot: Some(Rc::clone(&disputed)),
            cancel_evidence_id: None,
            pending_marker: None,
        };
        let mut epoch_guard =
            EpochCheckedDispatchGuard::new(Self::make_restore_channel(&ctx)?, inner);
        let ack = ConfirmedAck {
            method: TRUST_METHOD_USE,
            operation_key: &operation_key,
            event_id: &event.event_id,
            attempt_id: &attempt_id,
            attempt_no: event.current_attempt,
            executor_id: &executor_id,
            fencing_epoch: event.fencing_epoch,
            reservation_id: &reservation_id,
            recipient: &event.recipient,
            action_sha256: event.action_sha256,
            effect_key: &event.effect_key,
            billing_key: &event.billing_key,
            confirmation_id: &confirmation_id,
            result_sha256,
            actual_units,
        };
        let decision = settle_ack_checked_tx(tx, &ctx, &mut epoch_guard, &ack, now_ms, |_| {
            disputed.get().then_some(BUDGET_DISPUTED_TAG)
        })?;
        if matches!(
            decision,
            AckDecision::Settled | AckDecision::Disputed(BUDGET_DISPUTED_TAG)
        ) {
            self.leases
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear_attempt(&event.event_id, &attempt_id);
        }
        let kind = match decision {
            AckDecision::Settled => SettleOutcomeKind::Settled {
                event_id: event.event_id,
                confirmation_id,
                actual,
                duplicate: false,
            },
            AckDecision::DuplicateSettled => {
                // `dispatch::settle_ack_inner` already invoked `guard.confirm_usage` (checking
                // `confirmation_id` and full `BudgetUsage`) and `dispute_tag` for this duplicate
                // ACK in the same transaction. Only read and cross-check the durable reservation
                // here without calling `budgets::confirm_usage` a second time.
                let lookup = OperationLookup {
                    owner_id: ctx.owner_id().to_owned(),
                    profile_id: ctx.profile_id().as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key,
                };
                let status = budgets::reservation_status(tx, &lookup)?.ok_or_else(|| {
                    StorageError::IntegrityCheckFailed {
                        detail: "settled dispatch missing budget reservation".to_owned(),
                    }
                })?;
                match status.state {
                    budgets::ReservationState::Settled => {
                        let stored_actual =
                            status
                                .actual
                                .ok_or_else(|| StorageError::IntegrityCheckFailed {
                                    detail: "settled budget reservation missing actual usage"
                                        .to_owned(),
                                })?;
                        if status.dispute.is_some() {
                            return Err(StorageError::IntegrityCheckFailed {
                                detail: "settled budget reservation carries dispute reason"
                                    .to_owned(),
                            });
                        }
                        if stored_actual != actual {
                            return Err(StorageError::IntegrityCheckFailed {
                                detail: "duplicate settlement actual usage mismatch".to_owned(),
                            });
                        }
                        SettleOutcomeKind::Settled {
                            event_id: event.event_id,
                            confirmation_id,
                            actual: stored_actual,
                            duplicate: true,
                        }
                    }
                    budgets::ReservationState::Disputed => {
                        SettleOutcomeKind::Disputed(BUDGET_DISPUTED_TAG)
                    }
                    _ => {
                        return Err(StorageError::IntegrityCheckFailed {
                            detail: "settled dispatch reservation state mismatch".to_owned(),
                        });
                    }
                }
            }
            AckDecision::EvidenceRecorded => SettleOutcomeKind::Disputed("evidence_recorded"),
            AckDecision::Disputed(tag) => SettleOutcomeKind::Disputed(tag),
            AckDecision::Denied(tag) => SettleOutcomeKind::Denied(tag),
        };
        Ok(ProtectedOutput::Settled(kind))
    }

    fn exec_get_receipt(
        &self,
        tx: &mut StorageTx<'_>,
        ctx: TrustedContext,
        request: GetOperationReceiptRequest,
        result_budget: Option<usize>,
        protected_access: Option<ResolvedProtectedAccess>,
    ) -> Result<ProtectedOutput, StorageError> {
        if !matches!(
            request.method.as_str(),
            ATOMIC_METHOD_CREATE | ATOMIC_METHOD_APPEND_JOURNAL | TRUST_METHOD_USE
        ) {
            return Err(StorageError::TransactionFailed(
                "atomic-refusal:invalid_params".to_owned(),
            ));
        }
        if request.method == TRUST_METHOD_USE {
            let Some(access) = protected_access.as_ref() else {
                return Err(StorageError::TransactionFailed(
                    "atomic-refusal:policy_denied".to_owned(),
                ));
            };
            let check = ProtectedAccessRef {
                owner: &access.owner,
                grant_id: &access.grant_id,
                grant_version: access.grant_version,
                binding_id: &access.binding_id,
                expected_binding_version: access.expected_binding_version,
                expected_policy: &access.expected_policy,
                action_id: &access.action_id,
                hmac_key: &access.hmac_key,
                anchor: &access.anchor,
                now_ms: access.now_ms,
            };
            if matches!(
                self.verify_protected_read_access(tx, &ctx, &check)?,
                AccessCheckOutcome::Denied(_)
            ) {
                return Err(StorageError::TransactionFailed(
                    "atomic-refusal:policy_denied".to_owned(),
                ));
            }
        } else {
            let _ = verify_command_access(tx, &ctx, &request.method)?;
        }
        let Some((result_json, base_delivery, outbox_event_id)) =
            load_atomic_receipt_row(tx, &ctx, &request.method, request.operation_key.as_str())?
        else {
            return Err(StorageError::TransactionFailed(
                "atomic-refusal:receipt_not_found".to_owned(),
            ));
        };
        let result: Value =
            serde_json::from_str(&result_json).map_err(|_| StorageError::IntegrityCheckFailed {
                detail: "invalid stored receipt result".to_owned(),
            })?;
        if let Some(access) = protected_access
            .as_ref()
            .filter(|_| request.method == TRUST_METHOD_USE)
        {
            let meta = parse_receipt_access_meta(&result)?;
            if meta.binding_id != access.binding_id.as_str()
                || meta.binding_version != access.expected_binding_version
                || meta.grant_id != access.grant_id.as_str()
                || meta.grant_version != access.grant_version
                || meta.policy_generation != access.expected_policy.generation
            {
                return Err(StorageError::TransactionFailed(
                    "atomic-refusal:policy_denied".to_owned(),
                ));
            }
        }
        let delivery_state = project_receipt_delivery_state_tx(
            tx,
            &ctx,
            &request.method,
            request.operation_key.as_str(),
            outbox_event_id.as_deref(),
            base_delivery,
        )?;
        let receipt = OperationReceipt {
            receipt_state: OperationReceiptState::Committed,
            delivery_state,
            replayed: true,
            result: Some(result),
            approval_id: None,
            approval_status: None,
            lease_still_current: None,
        };
        receipt
            .validate()
            .map_err(|_| StorageError::IntegrityCheckFailed {
                detail: "invalid receipt invariants".to_owned(),
            })?;
        ensure_budget(result_budget, &receipt)?;
        Ok(ProtectedOutput::Receipt(receipt))
    }
}

impl ProfileTxHandler for ProtectedHandler {
    type Command = ProtectedCommand;
    type Output = ProtectedOutput;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: ProtectedCommand,
    ) -> Result<ProtectedOutput, StorageError> {
        match cmd {
            ProtectedCommand::SubmitAndMark {
                input,
                hmac_key,
                initial_bundle_version,
                initial_revocation_epoch,
                now_ms,
            } => self.exec_submit_and_mark(
                tx,
                *input,
                hmac_key,
                initial_bundle_version,
                initial_revocation_epoch,
                now_ms,
            ),
            ProtectedCommand::AbortNotSent {
                ctx,
                operation_key,
                event_id,
                attempt_id,
                proof,
                now_ms,
            } => {
                let mut inner = ProtectedDispatchGuard {
                    policy_store: &self.policy_store,
                    authorizer: &self.authorizer,
                    admission_gate: &self.admission_gate,
                    clock: self.clock.as_ref(),
                    control_revocations: &self.control_revocations,
                    attempt: None,
                    committed_slot: None,
                    ack: None,
                    disputed_slot: None,
                    cancel_evidence_id: Some(not_sent_evidence_id(&attempt_id)),
                    pending_marker: None,
                };
                let decision = abort_confirmed_not_sent_tx(
                    tx,
                    &ctx,
                    TRUST_METHOD_USE,
                    &operation_key,
                    proof,
                    &mut inner,
                    now_ms,
                )?;
                if decision == AbortDecision::Cancelled {
                    self.leases
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_attempt(&event_id, &attempt_id);
                }
                Ok(ProtectedOutput::Aborted(decision))
            }
            ProtectedCommand::RecordAmbiguous {
                ctx,
                operation_key,
                event_id,
                attempt_id,
                attempt_no,
                fencing_epoch,
                code,
                now_ms,
            } => {
                let mut inner = ProtectedDispatchGuard {
                    policy_store: &self.policy_store,
                    authorizer: &self.authorizer,
                    admission_gate: &self.admission_gate,
                    clock: self.clock.as_ref(),
                    control_revocations: &self.control_revocations,
                    attempt: None,
                    committed_slot: None,
                    ack: None,
                    disputed_slot: None,
                    cancel_evidence_id: None,
                    pending_marker: None,
                };
                let report = OutcomeReport {
                    method: TRUST_METHOD_USE,
                    operation_key: &operation_key,
                    event_id: &event_id,
                    attempt_id: &attempt_id,
                    attempt_no,
                    executor_id: DISPATCH_EXECUTOR_ID,
                    fencing_epoch,
                    observation: SendObservation::Ambiguous { code },
                };
                let decision = record_outcome_tx(tx, &ctx, &mut inner, &report, now_ms)?;
                if decision == OutcomeDecision::Recorded {
                    self.leases
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_attempt(&event_id, &attempt_id);
                }
                Ok(ProtectedOutput::Outcome(decision))
            }
            ProtectedCommand::SettleAck {
                ctx,
                receipt,
                now_ms,
            } => self.exec_settle_ack(tx, ctx, *receipt, now_ms),
            ProtectedCommand::Recover { ctx, now_ms } => {
                let recovered = recover_tx(tx, &ctx, now_ms, MAX_DISPATCH_BATCH)?;
                self.leases
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear_expired(now_ms);
                Ok(ProtectedOutput::Recovered(recovered))
            }
            ProtectedCommand::RevokeGrant {
                ctx,
                operation_key,
                authority,
                request,
                policy,
                now_ms,
            } => {
                let rev = grants::revoke_grant_with_context(
                    tx,
                    &ctx,
                    &operation_key,
                    &authority,
                    &request,
                    &policy,
                    now_ms,
                )?;
                self.control_revocations.record_grant(&rev.value.grant_id);
                Ok(ProtectedOutput::RevokedGrant(rev))
            }
            ProtectedCommand::RevokeBinding {
                ctx,
                owner,
                operation_key,
                binding_id,
                expected_version,
                hmac_key,
                now_ms,
            } => {
                let env = TrustCommandEnvelope {
                    ctx: &ctx,
                    owner: &owner,
                    profile_id: ctx.profile_id(),
                    operation_key: &operation_key,
                    params_schema_version: 1,
                };
                let outcome: DomainTrustCommandOutcome = trust::revoke_domain_binding(
                    tx,
                    &env,
                    &hmac_key,
                    &binding_id,
                    expected_version,
                    now_ms,
                )?;
                if outcome.action == DomainTrustCommandAction::Revoke {
                    self.control_revocations
                        .record_binding(&owner.user_id, &outcome.binding_id);
                }
                Ok(ProtectedOutput::RevokedBinding)
            }
            ProtectedCommand::TaskCreate {
                prepared,
                expected_generation_id,
                expected_generation_epoch,
                protected_access,
            } => {
                let check_trust_key = self.can_check_protected_key_scope(
                    tx,
                    prepared.trusted_context(),
                    protected_access.map(|access| *access),
                )?;
                create_task_in_protected_tx_with_key_scope(
                    tx,
                    &self.profile_id,
                    *prepared,
                    ExpectedGeneration {
                        generation_id: &expected_generation_id,
                        generation_epoch: expected_generation_epoch,
                    },
                    check_trust_key,
                )
                .map(|record| ProtectedOutput::TaskCreated { record })
            }
            ProtectedCommand::TaskAppend {
                prepared,
                expected_generation_id,
                expected_generation_epoch,
                protected_access,
            } => {
                let check_trust_key = self.can_check_protected_key_scope(
                    tx,
                    prepared.trusted_context(),
                    protected_access.map(|access| *access),
                )?;
                append_journal_in_protected_tx_with_key_scope(
                    tx,
                    &self.profile_id,
                    *prepared,
                    ExpectedGeneration {
                        generation_id: &expected_generation_id,
                        generation_epoch: expected_generation_epoch,
                    },
                    check_trust_key,
                )
                .map(|ack| ProtectedOutput::TaskAppended { ack })
            }
            ProtectedCommand::TaskGetHandoff { prepared } => {
                get_handoff_in_protected_tx(tx, &self.profile_id, *prepared)
                    .map(ProtectedOutput::Handoff)
            }
            ProtectedCommand::GetReceipt {
                ctx,
                request,
                result_budget,
                protected_access,
            } => self.exec_get_receipt(
                tx,
                ctx,
                request,
                result_budget,
                protected_access.map(|access| *access),
            ),
        }
    }
}

fn ensure_budget<T: serde::Serialize>(
    budget: Option<usize>,
    value: &T,
) -> Result<(), StorageError> {
    if fits_result_budget_with(budget, |w| serde_json::to_writer(w, value)) {
        Ok(())
    } else {
        Err(StorageError::TransactionFailed(
            "atomic-refusal:capacity_limit".to_owned(),
        ))
    }
}

pub(super) struct ProtectedDispatchService {
    writer: Mutex<Option<ProfileWriter<ProtectedCommand, ProtectedOutput>>>,
    handle: WriterHandle<ProtectedCommand, ProtectedOutput>,
    profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    control_revocations: Arc<ControlRevocationBarrier>,
    leases: Arc<Mutex<LeaseState>>,
    admission_gate: AdmissionGate,
    hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
    clock: Arc<dyn PolicyClock>,
    cedar_fault_hook: Mutex<Option<CedarFaultHook>>,
    cmd_seq: AtomicU64,
}

impl ProtectedDispatchService {
    pub(super) fn new(
        storage: ProfileStorage,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
        clock: Arc<dyn PolicyClock>,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        let admission_gate = AdmissionGate::new();
        let control_revocations = Arc::new(ControlRevocationBarrier::default());
        let leases = Arc::new(Mutex::new(LeaseState::default()));
        let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&policy_store), audit_sink));
        let handler = ProtectedHandler {
            profile_id: profile_id.clone(),
            policy_store: Arc::clone(&policy_store),
            control_revocations: Arc::clone(&control_revocations),
            leases: Arc::clone(&leases),
            authorizer,
            admission_gate: admission_gate.clone(),
            clock: Arc::clone(&clock),
        };
        let writer = ProfileWriter::spawn(
            storage,
            handler,
            admission_gate.clone(),
            WriterConfig::default(),
        )
        .map_err(|err| match err {
            QueueError::InvalidConfig(msg) => StorageError::InvalidConfig(msg),
            other => StorageError::Io(format!("protected dispatch writer start failed: {other}")),
        })?;
        let handle = writer.handle();
        Ok(Self {
            writer: Mutex::new(Some(writer)),
            handle,
            profile_id,
            policy_store,
            control_revocations,
            leases,
            admission_gate,
            hmac_resolver,
            clock,
            cedar_fault_hook: Mutex::new(None),
            cmd_seq: AtomicU64::new(1),
        })
    }

    pub(super) fn install_cedar_fault_hook(&self, hook: CedarFaultHook) {
        let mut guard = self
            .cedar_fault_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(hook);
    }

    fn check_cedar_fault(&self) -> Option<CedarFaultReport> {
        let hook = self
            .cedar_fault_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        hook()
    }

    fn submit(
        &self,
        work_class: WorkClass,
        label: &str,
        ordering: Option<OrderingKey>,
        cmd: ProtectedCommand,
    ) -> SubmitOutcome<ProtectedOutput> {
        let seq = self.cmd_seq.fetch_add(1, Ordering::Relaxed);
        let digest = to_lower_hex(&sha256_bytes(format!("{seq}:{label}").as_bytes()));
        let op_key =
            OperationKey::new(format!("pdsp-{}", &digest[..32])).expect("valid generated key");
        let source_id = match work_class {
            WorkClass::Control => SourceId::trusted_core("dispatch-control").expect("source"),
            WorkClass::Settlement => SourceId::trusted_core("dispatch-settlement").expect("source"),
            WorkClass::DeliveryAssign => {
                SourceId::trusted_core("dispatch-runtime").expect("source")
            }
            _ => SourceId::peer("protected-dispatch").expect("source"),
        };
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class,
            operation_key: op_key,
            ordering_key: ordering,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let Some(bytes) = cmd.checked_payload_bytes() else {
            return SubmitOutcome::RejectedPreAdmission(QueueError::SizeOverflow);
        };
        let permit = match self.handle.try_reserve(spec, bytes) {
            Ok(p) => p,
            Err(err) => return SubmitOutcome::RejectedPreAdmission(err),
        };
        let submit = match self.handle.submit_reserved(permit, cmd) {
            Ok(s) => s,
            Err(err) => return SubmitOutcome::RejectedPreAdmission(err),
        };
        submit.wait()
    }

    fn submit_tx(
        &self,
        work_class: WorkClass,
        label: &str,
        cmd: ProtectedCommand,
    ) -> Result<ProtectedOutput, StorageError> {
        match self.submit(work_class, label, None, cmd) {
            SubmitOutcome::Committed { value, .. } => Ok(value),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => Err(error),
            SubmitOutcome::RejectedPreAdmission(err) => {
                Err(StorageError::TransactionFailed(format!("queue: {err}")))
            }
            SubmitOutcome::CancelledBeforeStart { .. } => Err(StorageError::TransactionFailed(
                "cancelled_before_start".to_owned(),
            )),
            SubmitOutcome::UncertainOutcome { .. } => Err(StorageError::TransactionFailed(
                "uncertain_commit".to_owned(),
            )),
        }
    }

    pub(super) fn recover(&self, ctx: TrustedContext, now_ms: u64) -> Result<u32, StorageError> {
        match self.submit_tx(
            WorkClass::DeliveryAssign,
            "recover",
            ProtectedCommand::Recover { ctx, now_ms },
        )? {
            ProtectedOutput::Recovered(n) => Ok(n),
            _ => Err(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            )),
        }
    }

    pub(super) fn revoke_grant(
        &self,
        ctx: TrustedContext,
        operation_key: OperationKey,
        authority: TrustedAuthority,
        request: RevokeGrantRequest,
        policy: PolicyBinding,
        now_ms: u64,
    ) -> Result<grants::GrantCommandReceipt<grants::GrantRevocation>, StorageError> {
        if ctx.profile_id() != &self.profile_id
            || authority.profile_id() != self.profile_id.as_str()
        {
            return Err(StorageError::ProfileMismatch);
        }
        match self.submit_tx(
            WorkClass::Control,
            "revoke-grant",
            ProtectedCommand::RevokeGrant {
                ctx,
                operation_key,
                authority,
                request,
                policy,
                now_ms,
            },
        )? {
            ProtectedOutput::RevokedGrant(rev) => Ok(rev),
            _ => Err(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            )),
        }
    }

    pub(super) fn revoke_binding(
        &self,
        ctx: TrustedContext,
        owner: OwnerContext,
        operation_key: OperationKey,
        binding_id: String,
        expected_version: u64,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let hmac_key = self.hmac_resolver.resolve_hmac_key(&self.profile_id)?;
        match self.submit_tx(
            WorkClass::Control,
            "revoke-binding",
            ProtectedCommand::RevokeBinding {
                ctx,
                owner,
                operation_key,
                binding_id,
                expected_version,
                hmac_key,
                now_ms,
            },
        )? {
            ProtectedOutput::RevokedBinding => Ok(()),
            _ => Err(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            )),
        }
    }

    pub(super) fn submit_and_deliver<F>(
        &self,
        input: SubmitInput,
        exit_after_commit_before_first_byte: bool,
        exit_after_settle_before_reply: bool,
        deliver: F,
    ) -> SubmitOutcomeKind
    where
        F: FnOnce(&AttemptView<'_>) -> ReceiverDelivery,
    {
        if input.request.channel.profile_id != self.profile_id {
            return SubmitOutcomeKind::Denied {
                code: FinalDenyCode::OwnerOrChannelMismatch,
                post_commit_held: false,
            };
        }
        let now_ms = self.clock.now_ms();
        if let Err(code) =
            check_stop_and_deadline(&self.admission_gate, input.request.deadline_ms, now_ms)
        {
            return SubmitOutcomeKind::Denied {
                code,
                post_commit_held: false,
            };
        }
        let initial_grants = [input.request.grant_id.clone()];
        if let Err(code) = self.control_revocations.check(
            &initial_grants,
            &input.request.channel.owner.user_id,
            &input.request.binding_id,
        ) {
            return SubmitOutcomeKind::Denied {
                code,
                post_commit_held: false,
            };
        }
        let initial_pin = match verify_policy_locked(
            &self.policy_store,
            &input.request.expected_policy,
            None,
            None,
            &initial_grants,
            &input.request.action_id,
            input.request.channel.owner.peer_id.as_deref(),
            now_ms,
        ) {
            Ok(pin) => pin,
            Err(code) => {
                return SubmitOutcomeKind::Denied {
                    code,
                    post_commit_held: false,
                };
            }
        };
        if let Some(report) = self.check_cedar_fault() {
            return SubmitOutcomeKind::CedarFault {
                error_class: report.error_class,
                raw_allow_suppressed: report.raw_allow_suppressed,
            };
        }
        let hmac_key = match self.hmac_resolver.resolve_hmac_key(&self.profile_id) {
            Ok(k) => k,
            Err(_) => {
                return SubmitOutcomeKind::Denied {
                    code: FinalDenyCode::HmacUnavailable,
                    post_commit_held: false,
                };
            }
        };
        let op_key_str = input.request.operation_key.as_str().to_owned();
        let ctx_for_post = input.ctx.clone();
        let ordering = OrderingKey::new(format!(
            "op-{}",
            &to_lower_hex(&sha256_bytes(op_key_str.as_bytes()))[..32]
        ))
        .ok();
        let cmd = ProtectedCommand::SubmitAndMark {
            input: Box::new(input),
            hmac_key,
            initial_bundle_version: initial_pin.bundle_version,
            initial_revocation_epoch: initial_pin.revocation_epoch,
            now_ms,
        };
        let outcome = self.submit(WorkClass::NewCommand, "submit", ordering, cmd);
        let (attempt, committed, event_id, revocation_epoch, generation_epoch, lease_expires_ms) =
            match outcome {
                SubmitOutcome::Committed {
                    value: ProtectedOutput::ReplaySettled(result),
                    ..
                } => {
                    return SubmitOutcomeKind::Delivered { result };
                }
                SubmitOutcome::Committed {
                    value:
                        ProtectedOutput::ReplayDenied {
                            code,
                            post_commit_held,
                        },
                    ..
                } => {
                    return SubmitOutcomeKind::Denied {
                        code,
                        post_commit_held,
                    };
                }
                SubmitOutcome::Committed {
                    value:
                        ProtectedOutput::Marked {
                            attempt,
                            committed,
                            event_id,
                            revocation_epoch,
                            generation_epoch,
                            lease_expires_ms,
                        },
                    ..
                } => (
                    *attempt,
                    *committed,
                    event_id,
                    revocation_epoch,
                    generation_epoch,
                    lease_expires_ms,
                ),
                SubmitOutcome::RolledBackBeforeCommit { error, .. } => {
                    let code = if err_is_atomic(&error, "idempotency_conflict") {
                        FinalDenyCode::IdempotencyConflict
                    } else if err_is_atomic(&error, "policy_denied") {
                        FinalDenyCode::Revoked
                    } else if matches!(&error, StorageError::TransactionFailed(m) if m == "restore:fencing_conflict")
                    {
                        FinalDenyCode::AlreadyMarkedReconciliationRequired
                    } else if matches!(&error, StorageError::TransactionFailed(m) if m == "restore:admission_closed" || m == "restore:protected_mode")
                    {
                        FinalDenyCode::PolicyMismatchOrFault
                    } else {
                        decode_storage_error(error)
                    };
                    return SubmitOutcomeKind::Denied {
                        code,
                        post_commit_held: false,
                    };
                }
                SubmitOutcome::UncertainOutcome { .. } => {
                    return SubmitOutcomeKind::UncertainBeforeSend;
                }
                SubmitOutcome::RejectedPreAdmission(_) => {
                    return SubmitOutcomeKind::Denied {
                        code: FinalDenyCode::QueueRejected,
                        post_commit_held: false,
                    };
                }
                SubmitOutcome::CancelledBeforeStart { .. } => {
                    return SubmitOutcomeKind::Denied {
                        code: FinalDenyCode::CancelledBeforeStart,
                        post_commit_held: false,
                    };
                }
                SubmitOutcome::Committed { .. } => {
                    return SubmitOutcomeKind::Denied {
                        code: FinalDenyCode::StorageError,
                        post_commit_held: false,
                    };
                }
            };

        if exit_after_commit_before_first_byte {
            std::process::exit(86);
        }

        let attempt_id = format!("att:{event_id}:1");
        let mut barrier = ProtectedFirstByteBarrier {
            committed,
            lease_expires_ms,
            method: TRUST_METHOD_USE,
            leases: &self.leases,
            policy_store: &self.policy_store,
            admission_gate: &self.admission_gate,
            control_revocations: &self.control_revocations,
            clock: self.clock.as_ref(),
            denied_reason: None,
        };
        let mut captured: Option<VerifiedReceiverReceipt> = None;
        let delivery = deliver_marked_attempt(attempt, &mut barrier, |view| match deliver(view) {
            ReceiverDelivery::Delivered { receipt } => {
                captured = Some(receipt);
                SendObservation::Ambiguous {
                    code: "ack_captured",
                }
            }
            ReceiverDelivery::ResponseLost => SendObservation::Ambiguous {
                code: "response_lost",
            },
        });
        match delivery {
            FirstByteDelivery::Denied(proof) => {
                let deny_code = barrier
                    .denied_reason
                    .map_or(FinalDenyCode::PolicyMismatchOrFault, deny_tag_to_code);
                let abort_now = self.clock.now_ms().max(now_ms);
                match self.submit_tx(
                    WorkClass::Settlement,
                    "abort",
                    ProtectedCommand::AbortNotSent {
                        ctx: ctx_for_post,
                        operation_key: op_key_str,
                        event_id,
                        attempt_id,
                        proof,
                        now_ms: abort_now,
                    },
                ) {
                    Ok(ProtectedOutput::Aborted(AbortDecision::Cancelled)) => {
                        SubmitOutcomeKind::Denied {
                            code: deny_code,
                            post_commit_held: false,
                        }
                    }
                    Ok(ProtectedOutput::Aborted(AbortDecision::Refused(tag))) => {
                        SubmitOutcomeKind::Denied {
                            code: deny_tag_to_code(tag),
                            post_commit_held: true,
                        }
                    }
                    Ok(_) => SubmitOutcomeKind::Denied {
                        code: FinalDenyCode::StorageError,
                        post_commit_held: true,
                    },
                    Err(err) => SubmitOutcomeKind::Denied {
                        code: decode_storage_error(err),
                        post_commit_held: true,
                    },
                }
            }
            FirstByteDelivery::Observed(_) => {
                let ack_now = self.clock.now_ms().max(now_ms);
                if let Some(receipt) = captured {
                    match self.settle_ack(ctx_for_post, receipt, ack_now) {
                        Ok(SettleOutcomeKind::Settled {
                            event_id: settled_ev,
                            confirmation_id: settled_conf,
                            actual,
                            duplicate,
                        }) => {
                            if exit_after_settle_before_reply {
                                std::process::exit(86);
                            }
                            let action = barrier.committed.action();
                            let result = serde_json::json!({
                                "status": "delivered",
                                "reservation_state": "settled",
                                "settlement_status": "settled",
                                "replayed": duplicate,
                                "event_id": settled_ev,
                                "confirmation_id": settled_conf,
                                "action_sha256": action.action_sha256,
                                "binding_id": action.binding_id,
                                "binding_version": action.binding_version,
                                "grant_id": action.grant_id,
                                "grant_version": action.grant_version,
                                "policy_generation": action.policy.generation,
                                "revocation_epoch": revocation_epoch,
                                "restore_generation_epoch": generation_epoch,
                                "dispatch_generation": generation_epoch,
                                "actual_usd_micros": actual.usd_micros,
                                "actual_tokens": actual.tokens,
                                "actual_steps": actual.steps,
                            });
                            SubmitOutcomeKind::Delivered { result }
                        }
                        _ => SubmitOutcomeKind::UncertainAfterSend("uncertain_after_send"),
                    }
                } else {
                    let reason = match self.submit_tx(
                        WorkClass::DeliveryAssign,
                        "outcome-ambiguous",
                        ProtectedCommand::RecordAmbiguous {
                            ctx: ctx_for_post,
                            operation_key: op_key_str,
                            event_id,
                            attempt_id,
                            attempt_no: 1,
                            fencing_epoch: 1,
                            code: "response_lost",
                            now_ms: ack_now,
                        },
                    ) {
                        Ok(ProtectedOutput::Outcome(
                            OutcomeDecision::Recorded
                            | OutcomeDecision::AlreadyRecorded
                            | OutcomeDecision::EvidenceOnly,
                        )) => "uncertain_after_send",
                        Ok(ProtectedOutput::Outcome(
                            OutcomeDecision::Disputed(tag) | OutcomeDecision::Denied(tag),
                        )) => tag,
                        Ok(_) | Err(_) => "record_outcome_failed",
                    };
                    SubmitOutcomeKind::UncertainAfterSend(reason)
                }
            }
        }
    }

    pub(super) fn settle_ack(
        &self,
        ctx: TrustedContext,
        receipt: VerifiedReceiverReceipt,
        now_ms: u64,
    ) -> Result<SettleOutcomeKind, StorageError> {
        match self.submit_tx(
            WorkClass::Settlement,
            "settle-ack",
            ProtectedCommand::SettleAck {
                ctx,
                receipt: Box::new(receipt),
                now_ms,
            },
        )? {
            ProtectedOutput::Settled(kind) => Ok(kind),
            _ => Err(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            )),
        }
    }

    fn resolve_protected_access(
        &self,
        ctx: &TrustedContext,
        access: ProtectedReceiptAccess,
    ) -> Result<Box<ResolvedProtectedAccess>, AtomicError> {
        if ctx.profile_id() != &self.profile_id
            || access.owner.profile_id != self.profile_id.as_str()
        {
            return Err(AtomicError::ProfileMismatch);
        }
        if ctx.owner_id() != access.owner.user_id.as_str() {
            return Err(AtomicError::PolicyDenied);
        }
        let hmac_key = self
            .hmac_resolver
            .resolve_hmac_key(&self.profile_id)
            .map_err(|_| AtomicError::PolicyDenied)?;
        let now_ms = self.clock.now_ms();
        Ok(Box::new(ResolvedProtectedAccess {
            owner: access.owner,
            grant_id: access.grant_id,
            grant_version: access.grant_version,
            binding_id: access.binding_id,
            expected_binding_version: access.expected_binding_version,
            expected_policy: access.expected_policy,
            action_id: access.action_id,
            hmac_key,
            anchor: access.anchor,
            now_ms,
        }))
    }

    fn resolve_optional_protected_access(
        &self,
        ctx: &TrustedContext,
        access: Option<ProtectedReceiptAccess>,
    ) -> Result<Option<Box<ResolvedProtectedAccess>>, AtomicError> {
        let Some(access) = access else {
            return Ok(None);
        };
        if ctx.profile_id() != &self.profile_id
            || access.owner.profile_id != self.profile_id.as_str()
        {
            return Err(AtomicError::ProfileMismatch);
        }
        if ctx.owner_id() != access.owner.user_id.as_str() {
            return Err(AtomicError::PolicyDenied);
        }
        let Ok(hmac_key) = self.hmac_resolver.resolve_hmac_key(&self.profile_id) else {
            return Ok(None);
        };
        let now_ms = self.clock.now_ms();
        Ok(Some(Box::new(ResolvedProtectedAccess {
            owner: access.owner,
            grant_id: access.grant_id,
            grant_version: access.grant_version,
            binding_id: access.binding_id,
            expected_binding_version: access.expected_binding_version,
            expected_policy: access.expected_policy,
            action_id: access.action_id,
            hmac_key,
            anchor: access.anchor,
            now_ms,
        })))
    }

    pub(super) fn task_create(
        &self,
        prepared: PreparedCreateTask,
        expected_generation_id: String,
        expected_generation_epoch: u64,
        protected_access: Option<ProtectedReceiptAccess>,
    ) -> Result<TaskRecord, AtomicError> {
        let resolved_access =
            self.resolve_optional_protected_access(prepared.trusted_context(), protected_access)?;
        match self.submit_tx(
            WorkClass::NewCommand,
            "task-create",
            ProtectedCommand::TaskCreate {
                prepared: Box::new(prepared),
                expected_generation_id,
                expected_generation_epoch,
                protected_access: resolved_access,
            },
        ) {
            Ok(ProtectedOutput::TaskCreated { record }) => Ok(record),
            Ok(_) => Err(AtomicError::Storage(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            ))),
            Err(err) => Err(decode_atomic_err(err)),
        }
    }

    pub(super) fn task_append(
        &self,
        prepared: PreparedAppendJournal,
        expected_generation_id: String,
        expected_generation_epoch: u64,
        protected_access: Option<ProtectedReceiptAccess>,
    ) -> Result<AppendJournalAck, AtomicError> {
        let resolved_access =
            self.resolve_optional_protected_access(prepared.trusted_context(), protected_access)?;
        match self.submit_tx(
            WorkClass::NewCommand,
            "task-append",
            ProtectedCommand::TaskAppend {
                prepared: Box::new(prepared),
                expected_generation_id,
                expected_generation_epoch,
                protected_access: resolved_access,
            },
        ) {
            Ok(ProtectedOutput::TaskAppended { ack }) => Ok(ack),
            Ok(_) => Err(AtomicError::Storage(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            ))),
            Err(err) => Err(decode_atomic_err(err)),
        }
    }

    pub(super) fn task_get_handoff(
        &self,
        prepared: PreparedGetHandoff,
    ) -> Result<HandoffEnvelope, AtomicError> {
        match self.submit_tx(
            WorkClass::NewCommand,
            "task-handoff",
            ProtectedCommand::TaskGetHandoff {
                prepared: Box::new(prepared),
            },
        ) {
            Ok(ProtectedOutput::Handoff(h)) => Ok(h),
            Ok(_) => Err(AtomicError::Storage(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            ))),
            Err(err) => Err(decode_atomic_err(err)),
        }
    }

    pub(super) fn get_receipt(
        &self,
        ctx: TrustedContext,
        request: GetOperationReceiptRequest,
        result_budget: Option<usize>,
        protected_access: Option<ProtectedReceiptAccess>,
    ) -> Result<OperationReceipt, AtomicError> {
        let resolved_access = if request.method == TRUST_METHOD_USE {
            let Some(access) = protected_access else {
                return Err(AtomicError::PolicyDenied);
            };
            Some(self.resolve_protected_access(&ctx, access)?)
        } else {
            None
        };
        match self.submit_tx(
            WorkClass::NewCommand,
            "get-receipt",
            ProtectedCommand::GetReceipt {
                ctx,
                request,
                result_budget,
                protected_access: resolved_access,
            },
        ) {
            Ok(ProtectedOutput::Receipt(r)) => Ok(r),
            Ok(_) => Err(AtomicError::Storage(StorageError::TransactionFailed(
                "unexpected_output".to_owned(),
            ))),
            Err(err) => Err(decode_atomic_err(err)),
        }
    }

    pub(super) fn shutdown_drain(self) -> Result<(), StorageError> {
        let writer = {
            let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        match writer {
            Some(w) => w.shutdown_drain(),
            None => Err(StorageError::Closed),
        }
    }
}

pub(super) fn parse_get_receipt(params: &Value) -> Result<GetOperationReceiptRequest, AtomicError> {
    validate_operation_get_receipt_params_shape(Some(params))
        .map_err(|_| AtomicError::InvalidParams("invalid receipt params"))?;
    let req: GetOperationReceiptRequest = serde_json::from_value(params.clone())
        .map_err(|_| AtomicError::InvalidParams("invalid receipt request"))?;
    req.validate()
        .map_err(|_| AtomicError::InvalidParams("invalid receipt request"))?;
    Ok(req)
}

pub(super) fn protected_method_is_supported(method: &str) -> bool {
    matches!(
        method,
        ATOMIC_METHOD_CREATE
            | ATOMIC_METHOD_APPEND_JOURNAL
            | ATOMIC_METHOD_GET_HANDOFF
            | OPERATION_GET_RECEIPT_METHOD
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn submit_and_mark_direct_for_test(
    storage: &mut ProfileStorage,
    policy_store: Arc<PolicyStore>,
    input: SubmitInput,
    hmac_key: DestinationTrustHmacKey,
    initial_bundle_version: String,
    initial_revocation_epoch: u64,
    now_ms: u64,
) -> Result<&'static str, StorageError> {
    let profile_id = storage.profile_id().clone();
    let authorizer = Arc::new(CedarAuthorizer::new(
        Arc::clone(&policy_store),
        Arc::new(crate::authorization::InMemoryAuditSink::default()),
    ));
    let mut handler = ProtectedHandler {
        profile_id,
        policy_store,
        control_revocations: Arc::new(ControlRevocationBarrier::default()),
        leases: Arc::new(Mutex::new(LeaseState::default())),
        authorizer,
        admission_gate: AdmissionGate::new(),
        clock: Arc::new(crate::authorization::SystemPolicyClock),
    };
    storage.with_transaction(|tx| {
        match handler.exec_submit_and_mark(
            tx,
            input,
            hmac_key,
            initial_bundle_version,
            initial_revocation_epoch,
            now_ms,
        )? {
            ProtectedOutput::ReplaySettled(_) => Ok("replay_settled"),
            ProtectedOutput::ReplayDenied { code, .. } => Ok(code.as_tag()),
            ProtectedOutput::Marked { .. } => Ok("marked"),
            _ => Ok("other"),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use guanxi_contract::mesh_ops::FencingEpoch;
    use guanxi_contract::policy::{BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
    use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
    use guanxi_contract::vault_ipc::{DataSensitivityClass, PeerTrustScope, VaultRef};
    use guanxi_contract::CONTRACT_VERSION;
    use serde_json::json;

    use crate::authorization::{InMemoryAuditSink, OwnerContext, PolicyStore, SystemPolicyClock};
    use crate::storage::atomic::{
        migrate as migrate_atomic, prepare_append_journal_frame, prepare_create_task_frame,
        prepare_get_handoff_frame, set_authority_tx, AtomicLimits, TrustedContext,
        ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE, ATOMIC_METHOD_GET_HANDOFF,
    };
    use crate::storage::budgets::{ensure_budget_schema, TrustedSource, TrustedTariff};
    use crate::storage::dispatch::migrate_dispatch_tx;
    use crate::storage::finalgate::{
        DispatchTargetKind, ExpectedOperationFacts, FinalAdmissionRequest, PreparedExecutorRequest,
        TrustedChannelFacts,
    };
    use crate::storage::grants::{ensure_grant_schema, PolicyBinding, TrustedActorBinding};
    use crate::storage::restore::{
        boot_begin_tx, canonical_artifact_bytes, canonical_envelope_sha256, confirm_boot_tx,
        init_tx, ArtifactPart, BuildEnvelope, BuildKind, BuildManifest, DependencyVersion,
        PreparedBuild, TrustedBuildPin, TrustedChannel as RestoreChannel, TrustedRecoveryAuthority,
    };
    use crate::storage::trust::{
        migrate_domain_trust_bindings, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver,
        TrustFreshness,
    };
    use crate::storage::{
        OpenMode, OperationKey, ProfileId, ProfileResolver, ProfileStorage, QueueError,
        ResolvedProfile, StorageConfig, StorageError, StorageKey, SubmitOutcome, WorkClass,
        WriterCommand, DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES, ENTRY_OVERHEAD_BYTES,
    };

    use super::{BindingAnchor, ProtectedCommand, ProtectedDispatchService, SizeAcc, SubmitInput};

    const OWNER: &str = "owner-pd-size-1";
    const GEN_1: &str = "pd-gen-1";
    const CREATED_AT_MS: u64 = 1_734_437_215_000;
    const KEY_BYTE: u8 = 0x67;

    static PD_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let base = std::env::temp_dir();
            for _ in 0..64 {
                let seq = PD_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("gx-pd-sz-{pid}-{seq}-{tag}"));
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&dir) {
                    Ok(()) => return Self { path: dir },
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("create temp dir: {err}"),
                }
            }
            panic!("exhausted temp dir attempts");
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct StaticResolver {
        path: PathBuf,
    }

    impl ProfileResolver for StaticResolver {
        fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key: StorageKey::from_raw_bytes([KEY_BYTE; 32])?,
            })
        }
    }

    struct StaticHmacResolver;

    impl DestinationTrustHmacKeyResolver for StaticHmacResolver {
        fn resolve_hmac_key(
            &self,
            _profile_id: &ProfileId,
        ) -> Result<DestinationTrustHmacKey, StorageError> {
            DestinationTrustHmacKey::from_raw_bytes([0x68; 32])
        }
    }

    fn build_test_build(
        profile_id: &ProfileId,
        schema_ver: u32,
    ) -> (PreparedBuild, TrustedBuildPin) {
        let mut deps = BTreeMap::new();
        deps.insert(
            "guanxi-pd-test".to_owned(),
            DependencyVersion {
                version: "1.0.0".to_owned(),
                lock_sha256: "a".repeat(64),
            },
        );
        let manifest = BuildManifest {
            theme: json!({}),
            layout: json!({}),
            ui_components: Vec::new(),
            features: Vec::new(),
            plugins: Vec::new(),
            dependency_versions: deps,
            settings: json!({}),
        };
        let envelope = BuildEnvelope {
            generation_id: GEN_1.to_owned(),
            build_kind: BuildKind::BuiltinSafe,
            built_at_ms: i64::try_from(CREATED_AT_MS).expect("timestamp fits i64"),
            contract_version: CONTRACT_VERSION.to_owned(),
            db_schema_min: 1,
            db_schema_max: schema_ver,
            build_metadata_version: 1,
            manifest,
        };
        let mut artifacts = BTreeMap::new();
        for part in ArtifactPart::ALL {
            artifacts.insert(
                part,
                canonical_artifact_bytes(part, &envelope.manifest).expect("canonical artifact"),
            );
        }
        let digest_sha256 = "b".repeat(64);
        let envelope_sha256 = canonical_envelope_sha256(&envelope).expect("envelope sha256");
        let pin = TrustedBuildPin::new(
            profile_id.as_str(),
            GEN_1,
            &digest_sha256,
            &envelope_sha256,
            1,
        )
        .expect("build pin");
        (
            PreparedBuild {
                digest_sha256,
                envelope,
                artifacts,
            },
            pin,
        )
    }

    fn create_frame(task_id: &str, op_key: &str, goal: &str) -> Vec<u8> {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": ATOMIC_METHOD_CREATE,
            "params": {
                "task_id": task_id,
                "goal": goal,
                "budget": {
                    "max_usd_micros": 1000,
                    "max_tokens": 100,
                    "max_wall_time_ms": 5000,
                    "max_steps": 5
                },
                "locality": "local_bound",
                "lease_scope": "LocalSingleNode"
            },
            "operation_key": op_key,
            "params_schema_version": 1
        })
        .to_string()
        .into_bytes()
    }

    fn append_frame(
        task_id: &str,
        op_key: &str,
        entry_id: &str,
        step_index: u64,
        expected_task_version: u64,
        summary: &str,
    ) -> Vec<u8> {
        let entry = TaskJournalEntry {
            entry_id: entry_id.to_owned(),
            task_id: TaskId::new(task_id).expect("task id"),
            step_index,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: summary.to_owned(),
            artifacts: Vec::new(),
            verdict: None,
            timestamp_ms: CREATED_AT_MS,
        };
        let mut params = serde_json::to_value(entry).expect("serialize entry");
        params["expected_task_version"] = json!(expected_task_version);
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": params,
            "operation_key": op_key,
            "params_schema_version": 1
        })
        .to_string()
        .into_bytes()
    }

    fn db_counts(db: &Path, pid: &ProfileId) -> (i64, i64, i64, i64, i64) {
        let mut storage = ProfileStorage::open(
            &StaticResolver {
                path: db.to_path_buf(),
            },
            pid.clone(),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen db");
        let counts = storage
            .with_transaction(|tx| {
                let tasks = tx
                    .query_row("SELECT COUNT(*) FROM atomic_tasks;", &[])?
                    .get_i64(0)?;
                let journal = tx
                    .query_row("SELECT COUNT(*) FROM atomic_journal;", &[])?
                    .get_i64(0)?;
                let receipts = tx
                    .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                    .get_i64(0)?;
                let outbox = tx
                    .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                    .get_i64(0)?;
                let budget = tx
                    .query_row(
                        "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                        &[],
                    )?
                    .get_i64(0)?;
                Ok((tasks, journal, receipts, outbox, budget))
            })
            .expect("query counts");
        storage.close().expect("close reopened db");
        counts
    }

    #[test]
    fn size_acc_overflow_fails_closed() {
        let mut acc = SizeAcc::new();
        acc.add(usize::MAX);
        acc.add(1);
        assert_eq!(acc.finish(), None);
    }

    #[test]
    fn protected_command_accounts_variable_sizes_and_enforces_exact_limits() {
        let tmp = TempDir::new("exact");
        let db = tmp.join("pd.db");
        let seq = PD_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = ProfileId::new(format!("prof-pd-sz-{seq}")).expect("profile id");
        let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("trusted context");

        // 1. SubmitAndMark payload_bytes reflects canonical_payload, preview, and vault_refs.
        let make_submit = |canonical_len: usize, preview: Option<&str>, refs: Vec<VaultRef>| {
            let budget = BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 1000,
                max_steps: 1,
            };
            ProtectedCommand::SubmitAndMark {
                input: Box::new(SubmitInput {
                    ctx: ctx.clone(),
                    canonical_payload: vec![b'x'; canonical_len],
                    request: FinalAdmissionRequest {
                        channel: TrustedChannelFacts {
                            owner: OwnerContext {
                                user_id: OWNER.to_owned(),
                                profile_id: pid.as_str().to_owned(),
                                project_id: None,
                                membership_revision: 1,
                                peer_id: None,
                                is_owner_local: true,
                            },
                            profile_id: pid.clone(),
                            node_id: "node-1".to_owned(),
                            actor: TrustedActorBinding {
                                owner_user_id: OWNER.to_owned(),
                                profile_id: pid.as_str().to_owned(),
                                project_id: None,
                                session_id: "sess-1".to_owned(),
                                task_id: "task-1".to_owned(),
                                node_id: "node-1".to_owned(),
                                area_id: "area-1".to_owned(),
                                recipient_id: "rx-1".to_owned(),
                                executor_id: "ex-1".to_owned(),
                                executor_version: "1.0.0".to_owned(),
                                artifact_sha256: "c".repeat(64),
                            },
                        },
                        prepared: PreparedExecutorRequest {
                            origin: "https://local-test.example".to_owned(),
                            method: "POST".to_owned(),
                            path: "/local-test/protected/submit".to_owned(),
                            operation_intent: "submit:Synthetic".to_owned(),
                            body_sha256: "d".repeat(64),
                            target_kind: DispatchTargetKind::DomainHttp,
                            vault_refs: refs,
                            peer_scope: PeerTrustScope::OwnerLocalOnly,
                            input_field_hint: None,
                            input_text_preview: preview.map(str::to_owned),
                        },
                        expected: ExpectedOperationFacts {
                            origin: "https://local-test.example".to_owned(),
                            method: "POST".to_owned(),
                            path: "/local-test/protected/submit".to_owned(),
                            operation_intent: "submit:Synthetic".to_owned(),
                            body_sha256: "d".repeat(64),
                            sensitivity_class: Some(DataSensitivityClass::PersonalPii),
                            taint_level: Some(TaintLevel::CleanUserIntent),
                            taint_fact_present: true,
                            web_tainted: false,
                            peer_scope: PeerTrustScope::OwnerLocalOnly,
                            target_kind: DispatchTargetKind::DomainHttp,
                            required_trust: TrustLevel::L3,
                            egress_zone: EgressZone::AllowlistedExternal,
                        },
                        action_id: "act-1".to_owned(),
                        grant_id: "grant-1".to_owned(),
                        expected_grant_version: 1,
                        binding_id: "bind-1".to_owned(),
                        expected_binding_version: 1,
                        expected_policy: PolicyBinding {
                            generation: 1,
                            bundle_sha256: "e".repeat(64),
                        },
                        authority_revision: 1,
                        operation_key: OperationKey::new("opk-pd-submit-0000000001").expect("key"),
                        source: TrustedSource {
                            source_id: "src-1".to_owned(),
                            limit: budget,
                            started_at_ms: CREATED_AT_MS,
                            expires_at_ms: None,
                        },
                        tariff: TrustedTariff {
                            tariff_id: "tar-1".to_owned(),
                            tariff_version: 1,
                            max_price: budget,
                        },
                        request_budget: budget,
                        retry: None,
                        preflight: None,
                        deadline_ms: CREATED_AT_MS + 60_000,
                    },
                    freshness: TrustFreshness::Unverified,
                    binding_anchor: BindingAnchor {
                        owner_id: OWNER.to_owned(),
                        profile_id: pid.as_str().to_owned(),
                        binding_id: "bind-1".to_owned(),
                        version: 1,
                        row_sequence: 1,
                        revoked: false,
                        revoked_at_ms: None,
                    },
                    expected_generation_id: GEN_1.to_owned(),
                    expected_generation_epoch: 1,
                }),
                hmac_key: DestinationTrustHmacKey::from_raw_bytes([0x69; 32]).expect("hmac"),
                initial_bundle_version: "v1".to_owned(),
                initial_revocation_epoch: 1,
                now_ms: CREATED_AT_MS,
            }
        };
        let base_submit = make_submit(10, None, Vec::new()).payload_bytes();
        assert!(base_submit > 512);
        let vref = VaultRef::parse("vault://svc/item").expect("vault ref");
        let grown_submit = make_submit(110, Some("preview"), vec![vref.clone()]).payload_bytes();
        assert_eq!(
            grown_submit,
            base_submit + 100 + "preview".len() + vref.as_str().len()
        );

        // 2. Task* commands reuse prepared.declared_payload_bytes() + expected_generation_id.
        let handoff_frame = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": ATOMIC_METHOD_GET_HANDOFF,
            "params": { "task_id": "task-pd-small" }
        })
        .to_string()
        .into_bytes();
        let handoff_prep =
            prepare_get_handoff_frame(&handoff_frame, ctx.clone()).expect("prepare handoff");
        let handoff_expected = handoff_prep.declared_payload_bytes();
        assert_eq!(
            ProtectedCommand::TaskGetHandoff {
                prepared: Box::new(handoff_prep)
            }
            .payload_bytes(),
            handoff_expected
        );

        // 3. Real ProtectedDispatchService: exact limit commits, limit + 1 refuses with 0 writes.
        let mut storage = ProfileStorage::open(
            &StaticResolver { path: db.clone() },
            pid.clone(),
            OpenMode::CreateNew,
            StorageConfig::default(),
        )
        .expect("create db");
        let limits = AtomicLimits {
            initial_budget_units: 10,
            append_reserve_units: 1,
            ..AtomicLimits::default()
        };
        migrate_atomic(&mut storage, limits).expect("migrate atomic");
        let schema_ver = storage.build_info().schema_version;
        let (build1, pin1) = build_test_build(&pid, schema_ver);
        let authority = TrustedRecoveryAuthority::new(
            1,
            vec![pin1],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("authority");
        let channel = RestoreChannel::new(pid.clone(), OWNER).expect("restore channel");
        storage
            .with_transaction(|tx| {
                migrate_domain_trust_bindings(tx)?;
                ensure_grant_schema(tx)?;
                ensure_budget_schema(tx, pid.as_str())?;
                migrate_dispatch_tx(tx)?;
                for method in [
                    ATOMIC_METHOD_CREATE,
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    ATOMIC_METHOD_GET_HANDOFF,
                ] {
                    set_authority_tx(tx, OWNER, &pid, method, 1, false)?;
                }
                init_tx(tx, &channel, tmp.path(), &build1, &authority)?;
                let decision = boot_begin_tx(tx, &channel, tmp.path(), &authority)?;
                let state = confirm_boot_tx(
                    tx,
                    &channel,
                    tmp.path(),
                    GEN_1,
                    decision.attempt_epoch,
                    decision.attempt_sequence,
                    &authority,
                )?;
                assert_eq!(state.generation_epoch, 1);
                Ok(())
            })
            .expect("seed protected db");

        let service = ProtectedDispatchService::new(
            storage,
            Arc::new(PolicyStore::new_in_memory()),
            Arc::new(InMemoryAuditSink::default()),
            Arc::new(StaticHmacResolver),
            Arc::new(SystemPolicyClock),
        )
        .expect("start protected service");

        let limit = DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES - ENTRY_OVERHEAD_BYTES;
        let create_base_op = "opk-pd-create-size-0001";
        let create_base = prepare_create_task_frame(
            &create_frame("task-pd-large", create_base_op, "g"),
            ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare base create");
        let c_base_total = create_base.declared_payload_bytes() + GEN_1.len();
        let c_delta = (limit - c_base_total) / 2;
        let c_rem = (limit - c_base_total) % 2;
        let c_ok_op = format!("{create_base_op}{}", "x".repeat(c_rem));
        let c_ok_goal = "g".repeat(1 + c_delta);
        let c_ok = prepare_create_task_frame(
            &create_frame("task-pd-large", &c_ok_op, &c_ok_goal),
            ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare exact create");
        let c_ok_cmd = ProtectedCommand::TaskCreate {
            prepared: Box::new(c_ok),
            expected_generation_id: GEN_1.to_owned(),
            expected_generation_epoch: 1,
            protected_access: None,
        };
        assert_eq!(c_ok_cmd.payload_bytes(), limit);
        assert!(matches!(
            service.submit(WorkClass::NewCommand, "task-create-ok", None, c_ok_cmd),
            SubmitOutcome::Committed { .. }
        ));

        let c_over_op = format!("{c_ok_op}z");
        let c_over = prepare_create_task_frame(
            &create_frame("task-pd-large", &c_over_op, &c_ok_goal),
            ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare over create");
        let c_over_cmd = ProtectedCommand::TaskCreate {
            prepared: Box::new(c_over),
            expected_generation_id: GEN_1.to_owned(),
            expected_generation_epoch: 1,
            protected_access: None,
        };
        assert_eq!(c_over_cmd.payload_bytes(), limit + 1);
        assert!(matches!(
            service.submit(WorkClass::NewCommand, "task-create-over", None, c_over_cmd),
            SubmitOutcome::RejectedPreAdmission(QueueError::SourceLimitExceeded)
        ));

        let small_create = prepare_create_task_frame(
            &create_frame("task-pd-append", "opk-pd-create-small-001", "goal"),
            ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare small create");
        service
            .task_create(small_create, GEN_1.to_owned(), 1, None)
            .expect("create append target");

        let append_base_op = "opk-pd-append-size-0001";
        let append_base = prepare_append_journal_frame(
            &append_frame("task-pd-append", append_base_op, "e-large", 1, 1, "s"),
            ctx.clone(),
        )
        .expect("prepare base append");
        let a_base_total = append_base.declared_payload_bytes() + GEN_1.len();
        let a_ok_summary = "s".repeat(1 + (limit - a_base_total));
        let a_ok = prepare_append_journal_frame(
            &append_frame(
                "task-pd-append",
                append_base_op,
                "e-large",
                1,
                1,
                &a_ok_summary,
            ),
            ctx.clone(),
        )
        .expect("prepare exact append");
        let a_ok_cmd = ProtectedCommand::TaskAppend {
            prepared: Box::new(a_ok),
            expected_generation_id: GEN_1.to_owned(),
            expected_generation_epoch: 1,
            protected_access: None,
        };
        assert_eq!(a_ok_cmd.payload_bytes(), limit);
        assert!(matches!(
            service.submit(WorkClass::NewCommand, "task-append-ok", None, a_ok_cmd),
            SubmitOutcome::Committed { .. }
        ));

        let a_over_op = format!("{append_base_op}z");
        let a_over = prepare_append_journal_frame(
            &append_frame("task-pd-append", &a_over_op, "e-over1", 2, 2, &a_ok_summary),
            ctx,
        )
        .expect("prepare over append");
        let a_over_cmd = ProtectedCommand::TaskAppend {
            prepared: Box::new(a_over),
            expected_generation_id: GEN_1.to_owned(),
            expected_generation_epoch: 1,
            protected_access: None,
        };
        assert_eq!(a_over_cmd.payload_bytes(), limit + 1);
        assert!(matches!(
            service.submit(WorkClass::NewCommand, "task-append-over", None, a_over_cmd),
            SubmitOutcome::RejectedPreAdmission(QueueError::SourceLimitExceeded)
        ));

        service.shutdown_drain().expect("shutdown service");
        // Only the two committed creates and the single exact-limit append persisted.
        assert_eq!(db_counts(&db, &pid), (2, 1, 3, 0, 9));
    }
}
