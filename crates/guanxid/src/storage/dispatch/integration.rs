//! Real `#105` x `#106` x `#107` integration inside one SQLCipher profile writer.
//!
//! - First launches delegate admission, reservation, coverage check, and the single
//!   `budgets::mark_possible_send` write directly to `finalgate::admit_in_tx` inside the same
//!   `StorageTx` as `dispatch::mark_attempt_tx`. `RealDispatchGuard::mark_possible_send` only
//!   consumes the single-use marker receipt from `admit_in_tx` and never calls
//!   `budgets::mark_possible_send` a second time.
//! - Retries never call `budgets::mark_possible_send` or create a new reserve. After an
//!   ambiguous prior attempt, retry is denied unless `retry.idempotency_confirmed == true` and
//!   real `#106` + `budgets::check_coverage` confirm active coverage inside the declared window;
//!   otherwise the event moves to `manual_reconcile` and the reservation stays held.
//! - Post-`COMMIT`, `FinalFirstByteBarrier` checks exact attempt binding, ownership/lease/epoch,
//!   authority revision/revocation, deadline, dedup expiry, receiver epoch barrier availability,
//!   `AdmissionGate`, `ControlRevocationBarrier`, and `PolicyStore::with_active_snapshot_locked`
//!   under one in-memory barrier with zero I/O or open SQLCipher transaction.
//! - Settlement (`settle_ack_checked_tx` + `budgets::confirm_usage`) runs on
//!   `WorkClass::Settlement` without requiring fresh authority; overrun/conflict atomically
//!   persists `dispatch_attempts.state = 'disputed'`, `dispatch_events.state = 'manual_reconcile'`,
//!   and the `#105` disputed account lock inside the same SQLCipher transaction.

#![allow(dead_code, clippy::large_enum_variant, clippy::too_many_arguments)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use guanxi_contract::policy::{ActionClass, EgressZone, TaintLevel};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, is_lower_sha256_hex};

use crate::authorization::{
    sha256_bytes, to_lower_hex, AuditSink, CedarAuthorizer, OwnerContext, PolicyClock, PolicyStore,
};
use crate::storage::atomic::{self, TrustedContext};
use crate::storage::budgets::{
    self, AccountKind, BudgetAccountBalance, BudgetAccountRef, BudgetUsage, CancelOutcome,
    CancelProof, CancelReservationRequest, ConfirmOutcome, ConfirmUsageRequest,
    MarkPossibleSendRequest, OperationLookup, ReservationState, ReservationStatus,
};
#[cfg(test)]
use crate::storage::finalgate::FinalAdmissionFaultHook;
use crate::storage::finalgate::{
    self, binding_allows_strict_path, build_trusted_budget_context, check_stop_and_deadline,
    check_stop_and_deadlines, compute_admission_deadlines, decode_storage_error, deny_err,
    usage_to_envelope, validate_request_facts, verify_committed_before_first_byte,
    verify_policy_locked, verify_preflight_snapshot, CommittedAdmission, ControlRevocationBarrier,
    FinalAdmissionRequest, FinalDenyCode, OutboxRetryFacts, VerifiedDispatchAction,
};
use crate::storage::grants::{
    self, admit_grant_action_with_domain, PolicyBinding, RevokeGrantRequest, TrustedActionRequest,
    TrustedAuthority,
};
use crate::storage::restore::{
    advance_dispatch_generation_checked_tx, verify_admission_epoch_tx, EpochCheckedDispatchGuard,
    TrustedChannel,
};
use crate::storage::trust::{
    self, DestinationTrustAccessRequest, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver,
    DomainTrustCommandAction, DomainTrustCommandOutcome, PendingRecoveryConsent,
    TrustAccessContext, TrustCommandEnvelope, TrustFreshness, TRUST_METHOD_USE,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OperationKey, OrderingKey, ProfileId, ProfileStorage,
    ProfileTxHandler, ProfileWriter, QueueError, SourceId, StorageError, StorageTx, SubmitOutcome,
    UncertaintyReason, WorkClass, WorkSpec, WriterCommand, WriterConfig, WriterHandle,
};

use super::{
    abort_confirmed_not_sent_tx, advance_epoch_tx, deliver_marked_attempt, inspect_events_page_tx,
    inspect_events_tx, mark_attempt_tx, reconcile_no_effect_tx, record_outcome_tx, recover_tx,
    register_event_tx, settle_ack_checked_tx, AbortDecision, AckDecision, AttemptDecision,
    AttemptFacts, AttemptView, CancelReservation, ConfirmedAck, CoverageOutcome, DispatchGuard,
    EpochDecision, EventCursor, EventFilter, EventSpec, EventStatus, FirstByteBarrier,
    FirstByteDelivery, MarkPossibleSend, MarkPossibleSendOutcome, MarkRequest,
    NoEffectReconciliation, NotSentProof, OutcomeDecision, OutcomeReport, ReconcileDecision,
    RegistrationOutcome, RetryCoverageRequest, SendObservation, UsageConfirmation, Verification,
};

const INTEGRATION_ERR_PREFIX: &str = "dispatch-integration:";
const BUDGET_DISPUTED_TAG: &str = "budget_disputed";

fn integration_err(tag: &'static str) -> StorageError {
    StorageError::TransactionFailed(format!("{INTEGRATION_ERR_PREFIX}{tag}"))
}

/// Deterministic, clean reservation identifier bound to the `#105` reservation primary key.
pub(crate) fn budget_reservation_id(
    owner_id: &str,
    profile_id: &str,
    method: &str,
    operation_key: &str,
) -> String {
    let mut buf = Vec::with_capacity(
        21 + owner_id.len() + profile_id.len() + method.len() + operation_key.len() + 32,
    );
    buf.extend_from_slice(b"guanxi.budget.rsv.v1\0");
    for field in [owner_id, profile_id, method, operation_key] {
        buf.extend_from_slice(&(field.len() as u64).to_be_bytes());
        buf.extend_from_slice(field.as_bytes());
    }
    format!("brsv:{}", to_lower_hex(&sha256_bytes(&buf)))
}

/// Deterministic clean evidence id for a pre-first-byte `NotSentProof` denial.
fn not_sent_evidence_id(attempt_id: &str) -> String {
    format!("ns:{}", to_lower_hex(&sha256_bytes(attempt_id.as_bytes())))
}

/// Strict 64-character lowercase SHA-256 hex decoder.
pub(crate) fn decode_action_sha256_hex(hex: &str) -> Result<[u8; 32], StorageError> {
    if !is_lower_sha256_hex(hex) {
        return Err(integration_err("invalid_action_sha256"));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, StorageError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(integration_err("invalid_action_sha256")),
    }
}

#[derive(Clone)]
struct ActiveLease {
    token: u64,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    generation: u64,
    lease_expires_ms: u64,
}

#[derive(Clone, Copy)]
struct AuthorityFloor {
    /// Highest authority revision observed (pre-`COMMIT` or confirmed).
    min_revision: u64,
    /// Highest revision at which a revocation (`revoked = true`) was observed.
    /// A confirmed `SetAuthority(revoked = false)` at revision `R` can only allow `R`
    /// when `R > max_revoked_revision`.
    max_revoked_revision: Option<u64>,
    /// True while a `SetAuthority(revoked = false)` at `min_revision` has not yet been
    /// confirmed by `ProfileTxHandler::on_committed` (pre-`COMMIT` or uncertain `COMMIT`).
    unconfirmed_unrevoke: bool,
}

fn check_authority_floor(
    floor: Option<AuthorityFloor>,
    expected_authority_revision: u64,
) -> Result<(), &'static str> {
    if let Some(floor) = floor {
        let revoked = floor.max_revoked_revision.is_some_and(|rev_at| {
            rev_at >= floor.min_revision || expected_authority_revision <= rev_at
        });
        if revoked || floor.unconfirmed_unrevoke {
            return Err("authority_revoked");
        }
        if expected_authority_revision < floor.min_revision {
            return Err("stale_authority_revision");
        }
    }
    Ok(())
}

#[derive(Default)]
struct LeaseEpochState {
    min_generation: u64,
    min_event_epoch: BTreeMap<String, u64>,
    closed_attempt_floor: BTreeMap<String, u64>,
    active_leases: BTreeMap<String, ActiveLease>,
    authority: BTreeMap<(String, String, String), AuthorityFloor>,
}

/// Synchronized in-memory lease, fencing-epoch, and authority barrier checked immediately
/// before the first external byte together with `ControlRevocationBarrier` and `PolicyStore`.
#[derive(Default)]
pub(crate) struct LeaseEpochBarrier {
    state: Mutex<LeaseEpochState>,
}

impl LeaseEpochBarrier {
    fn register_lease(&self, event_id: &str, lease: ActiveLease) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if lease.generation < guard.min_generation {
            return;
        }
        if let Some(&min_epoch) = guard.min_event_epoch.get(event_id) {
            if lease.fencing_epoch < min_epoch {
                return;
            }
        }
        if let Some(&closed_attempt_no) = guard.closed_attempt_floor.get(event_id) {
            if lease.attempt_no <= closed_attempt_no {
                return;
            }
        }
        if let Some(existing) = guard.active_leases.get(event_id) {
            if lease.attempt_no < existing.attempt_no
                || lease.fencing_epoch < existing.fencing_epoch
                || lease.generation < existing.generation
            {
                return;
            }
        }
        guard.active_leases.insert(event_id.to_owned(), lease);
    }

    fn remove_lease_by_token(&self, event_id: &str, token: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .active_leases
            .get(event_id)
            .is_some_and(|lease| lease.token == token)
        {
            guard.active_leases.remove(event_id);
        }
    }

    fn clear_lease_if_attempt(&self, event_id: &str, attempt_id: &str, attempt_no: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        {
            let entry = guard
                .closed_attempt_floor
                .entry(event_id.to_owned())
                .or_insert(attempt_no);
            if attempt_no > *entry {
                *entry = attempt_no;
            }
        }
        if guard
            .active_leases
            .get(event_id)
            .is_some_and(|lease| lease.attempt_id == attempt_id)
        {
            guard.active_leases.remove(event_id);
        }
    }

    fn clear_expired_leases(&self, now_ms: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut closed = Vec::new();
        guard.active_leases.retain(|event_id, lease| {
            if lease.lease_expires_ms <= now_ms {
                closed.push((event_id.clone(), lease.attempt_no));
                false
            } else {
                true
            }
        });
        for (event_id, attempt_no) in closed {
            let entry = guard
                .closed_attempt_floor
                .entry(event_id)
                .or_insert(attempt_no);
            if attempt_no > *entry {
                *entry = attempt_no;
            }
        }
    }

    fn record_generation(&self, new_generation: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if new_generation > guard.min_generation {
            guard.min_generation = new_generation;
        }
        let min_generation = guard.min_generation;
        guard
            .active_leases
            .retain(|_, lease| lease.generation >= min_generation);
    }

    fn record_epoch(&self, event_id: &str, new_epoch: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let min_epoch = {
            let entry = guard
                .min_event_epoch
                .entry(event_id.to_owned())
                .or_insert(new_epoch);
            if new_epoch > *entry {
                *entry = new_epoch;
            }
            *entry
        };
        if guard
            .active_leases
            .get(event_id)
            .is_some_and(|lease| lease.fencing_epoch < min_epoch)
        {
            guard.active_leases.remove(event_id);
        }
    }

    /// Pre-`COMMIT` authority barrier update: strictly monotonic denial.
    ///
    /// - `revoked = true` immediately blocks all revisions `<= max(prev, revision)`.
    /// - `revoked = false` never clears `max_revoked_revision` or widens access before
    ///   `COMMIT` is confirmed via `ProfileTxHandler::on_committed`; when advancing past
    ///   `min_revision` (or when no prior entry exists), it sets `unconfirmed_unrevoke = true`
    ///   so any pre-`COMMIT` or uncertain `COMMIT` outcome stays conservatively denied.
    fn record_authority_pre_commit(
        &self,
        owner_id: &str,
        profile_id: &str,
        method: &str,
        revision: u64,
        revoked: bool,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            owner_id.to_owned(),
            profile_id.to_owned(),
            method.to_owned(),
        );
        let prev = guard.authority.get(&key).copied();
        let next = if revoked {
            match prev {
                Some(prev) => AuthorityFloor {
                    min_revision: prev.min_revision.max(revision),
                    max_revoked_revision: Some(
                        prev.max_revoked_revision
                            .map_or(revision, |r| r.max(revision)),
                    ),
                    unconfirmed_unrevoke: if revision >= prev.min_revision {
                        false
                    } else {
                        prev.unconfirmed_unrevoke
                    },
                },
                None => AuthorityFloor {
                    min_revision: revision,
                    max_revoked_revision: Some(revision),
                    unconfirmed_unrevoke: false,
                },
            }
        } else {
            match prev {
                Some(prev) if revision > prev.min_revision => AuthorityFloor {
                    min_revision: revision,
                    max_revoked_revision: prev.max_revoked_revision,
                    unconfirmed_unrevoke: true,
                },
                Some(prev) => prev,
                None => AuthorityFloor {
                    min_revision: revision,
                    max_revoked_revision: None,
                    unconfirmed_unrevoke: true,
                },
            }
        };
        guard.authority.insert(key, next);
    }

    /// Post-`COMMIT` authority barrier update invoked strictly from `ProfileTxHandler::on_committed`.
    ///
    /// A confirmed `revoked = false` at `revision` clears `unconfirmed_unrevoke` only if
    /// `revision >= min_revision` and no revocation has been observed at `>= revision`.
    fn commit_authority(
        &self,
        owner_id: &str,
        profile_id: &str,
        method: &str,
        revision: u64,
        revoked: bool,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            owner_id.to_owned(),
            profile_id.to_owned(),
            method.to_owned(),
        );
        let prev = guard.authority.get(&key).copied();
        let next = if revoked {
            match prev {
                Some(prev) => AuthorityFloor {
                    min_revision: prev.min_revision.max(revision),
                    max_revoked_revision: Some(
                        prev.max_revoked_revision
                            .map_or(revision, |r| r.max(revision)),
                    ),
                    unconfirmed_unrevoke: if revision >= prev.min_revision {
                        false
                    } else {
                        prev.unconfirmed_unrevoke
                    },
                },
                None => AuthorityFloor {
                    min_revision: revision,
                    max_revoked_revision: Some(revision),
                    unconfirmed_unrevoke: false,
                },
            }
        } else {
            match prev {
                Some(prev) if revision < prev.min_revision => prev,
                Some(prev)
                    if prev
                        .max_revoked_revision
                        .is_some_and(|rev_at| rev_at >= revision) =>
                {
                    prev
                }
                Some(prev) => AuthorityFloor {
                    min_revision: revision,
                    max_revoked_revision: prev.max_revoked_revision,
                    unconfirmed_unrevoke: false,
                },
                None => AuthorityFloor {
                    min_revision: revision,
                    max_revoked_revision: None,
                    unconfirmed_unrevoke: false,
                },
            }
        };
        guard.authority.insert(key, next);
    }

    #[cfg(test)]
    fn check_authority(
        &self,
        owner_id: &str,
        profile_id: &str,
        method: &str,
        expected_authority_revision: u64,
    ) -> Result<(), &'static str> {
        let Ok(guard) = self.state.lock() else {
            return Err("barrier_fault");
        };
        let key = (
            owner_id.to_owned(),
            profile_id.to_owned(),
            method.to_owned(),
        );
        check_authority_floor(
            guard.authority.get(&key).copied(),
            expected_authority_revision,
        )
    }

    fn verify_before_first_byte(
        &self,
        view: &AttemptView<'_>,
        committed: &CommittedAdmission,
        lease_expires_ms: u64,
        expected_authority_revision: u64,
        expected_generation: u64,
        method: &str,
        receiver_epoch_barrier_available: bool,
        policy_store: &PolicyStore,
        admission_gate: &AdmissionGate,
        control_revocations: &ControlRevocationBarrier,
        post_now_ms: u64,
    ) -> Result<(), &'static str> {
        if !receiver_epoch_barrier_available {
            return Err("receiver_epoch_barrier_unavailable");
        }
        if post_now_ms < committed.last_checked_now_ms()
            || post_now_ms >= view.deadline_ms
            || post_now_ms >= lease_expires_ms
        {
            return Err("deadline_or_lease_expired");
        }
        if let Some(until) = view.dedup_until_ms {
            if post_now_ms >= until {
                return Err("dedup_window_expired");
            }
        }
        let action = committed.action();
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
            method,
            action.operation_key.as_str(),
        );
        if expected_rsv != view.reservation_id {
            return Err("reservation_mismatch");
        }

        let Ok(guard) = self.state.lock() else {
            return Err("barrier_fault");
        };
        if expected_generation < guard.min_generation {
            return Err("stale_generation");
        }
        if let Some(&min_epoch) = guard.min_event_epoch.get(view.event_id) {
            if view.fencing_epoch < min_epoch {
                return Err("stale_epoch");
            }
        }
        if let Some(&closed_attempt_no) = guard.closed_attempt_floor.get(view.event_id) {
            if view.attempt_no <= closed_attempt_no {
                return Err("lease_ownership_lost");
            }
        }
        let auth_key = (
            action.owner_user_id.clone(),
            action.profile_id.clone(),
            method.to_owned(),
        );
        check_authority_floor(
            guard.authority.get(&auth_key).copied(),
            expected_authority_revision,
        )?;
        let Some(active) = guard.active_leases.get(view.event_id) else {
            return Err("lease_ownership_lost");
        };
        if active.attempt_id != view.attempt_id
            || active.attempt_no != view.attempt_no
            || active.executor_id != view.executor_id
            || active.fencing_epoch != view.fencing_epoch
            || active.generation != expected_generation
            || active.lease_expires_ms != lease_expires_ms
        {
            return Err("lease_ownership_lost");
        }
        verify_committed_before_first_byte(
            committed,
            policy_store,
            admission_gate,
            control_revocations,
            post_now_ms,
        )
        .map_err(FinalDenyCode::as_tag)
    }
}

/// Real single-use first-byte barrier binding a committed `#106` admission to a committed `#107`
/// marked attempt.
pub(crate) struct FinalFirstByteBarrier<'a> {
    committed: CommittedAdmission,
    lease_expires_ms: u64,
    expected_authority_revision: u64,
    expected_generation: u64,
    method: &'a str,
    receiver_epoch_barrier_available: bool,
    lease_epoch_barrier: &'a LeaseEpochBarrier,
    policy_store: &'a PolicyStore,
    admission_gate: &'a AdmissionGate,
    control_revocations: &'a ControlRevocationBarrier,
    clock: &'a dyn PolicyClock,
}

impl FirstByteBarrier for FinalFirstByteBarrier<'_> {
    fn allow_first_byte(&mut self, view: &AttemptView<'_>) -> Result<(), &'static str> {
        let post_now_ms = self.clock.now_ms();
        self.lease_epoch_barrier.verify_before_first_byte(
            view,
            &self.committed,
            self.lease_expires_ms,
            self.expected_authority_revision,
            self.expected_generation,
            self.method,
            self.receiver_epoch_barrier_available,
            self.policy_store,
            self.admission_gate,
            self.control_revocations,
            post_now_ms,
        )
    }
}

struct AttemptInput<'a> {
    request: &'a FinalAdmissionRequest,
    freshness: TrustFreshness,
    hmac_key: &'a DestinationTrustHmacKey,
    initial_pin: Option<(&'a str, u64)>,
    retry_facts: Option<&'a OutboxRetryFacts>,
    declared_dedup_until_ms: Option<u64>,
    #[cfg(test)]
    fault_hook: Option<&'a FinalAdmissionFaultHook>,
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

struct PendingCoverage {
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
    deadline_ms: u64,
    verified_at_ms: u64,
    dedup_until_ms: u64,
}

struct StagedAckUsage {
    operation_key: String,
    confirmation_id: String,
    actual: BudgetUsage,
}

struct StagedCancelProof {
    operation_key: String,
    reservation_id: String,
    evidence_id: String,
}

/// Real single-transaction `DispatchGuard` wiring `#107` onto `#106` (`finalgate::admit_in_tx`)
/// and `#105` (`budgets::check_coverage`, `budgets::confirm_usage`, `budgets::cancel_reservation`).
///
/// One instance is scoped to a single transaction command so no pending marker, coverage receipt,
/// or proof can leak across commands or after rollback.
pub(crate) struct RealDispatchGuard<'a> {
    policy_store: &'a PolicyStore,
    authorizer: &'a Arc<CedarAuthorizer>,
    admission_gate: &'a AdmissionGate,
    clock: &'a dyn PolicyClock,
    control_revocations: &'a ControlRevocationBarrier,
    attempt: Option<AttemptInput<'a>>,
    ack_usage: Option<StagedAckUsage>,
    cancel_proof: Option<StagedCancelProof>,
    pending_marker: Option<PendingMarker>,
    pending_coverage: Option<PendingCoverage>,
    pending_recovery_consent: Option<PendingRecoveryConsent>,
    committed_admission: Option<CommittedAdmission>,
    budget_disputed: bool,
}

impl<'a> RealDispatchGuard<'a> {
    fn for_attempt(
        policy_store: &'a PolicyStore,
        authorizer: &'a Arc<CedarAuthorizer>,
        admission_gate: &'a AdmissionGate,
        clock: &'a dyn PolicyClock,
        control_revocations: &'a ControlRevocationBarrier,
        input: AttemptInput<'a>,
    ) -> Self {
        Self {
            policy_store,
            authorizer,
            admission_gate,
            clock,
            control_revocations,
            attempt: Some(input),
            ack_usage: None,
            cancel_proof: None,
            pending_marker: None,
            pending_coverage: None,
            pending_recovery_consent: None,
            committed_admission: None,
            budget_disputed: false,
        }
    }

    fn for_ack(
        policy_store: &'a PolicyStore,
        authorizer: &'a Arc<CedarAuthorizer>,
        admission_gate: &'a AdmissionGate,
        clock: &'a dyn PolicyClock,
        control_revocations: &'a ControlRevocationBarrier,
        ack_usage: StagedAckUsage,
    ) -> Self {
        Self {
            policy_store,
            authorizer,
            admission_gate,
            clock,
            control_revocations,
            attempt: None,
            ack_usage: Some(ack_usage),
            cancel_proof: None,
            pending_marker: None,
            pending_coverage: None,
            pending_recovery_consent: None,
            committed_admission: None,
            budget_disputed: false,
        }
    }

    fn for_cancel(
        policy_store: &'a PolicyStore,
        authorizer: &'a Arc<CedarAuthorizer>,
        admission_gate: &'a AdmissionGate,
        clock: &'a dyn PolicyClock,
        control_revocations: &'a ControlRevocationBarrier,
        cancel_proof: Option<StagedCancelProof>,
    ) -> Self {
        Self {
            policy_store,
            authorizer,
            admission_gate,
            clock,
            control_revocations,
            attempt: None,
            ack_usage: None,
            cancel_proof,
            pending_marker: None,
            pending_coverage: None,
            pending_recovery_consent: None,
            committed_admission: None,
            budget_disputed: false,
        }
    }

    fn take_committed_admission(&mut self) -> Option<CommittedAdmission> {
        self.committed_admission.take()
    }

    fn take_pending_recovery_consent(&mut self) -> Option<PendingRecoveryConsent> {
        self.pending_recovery_consent.take()
    }

    fn is_budget_disputed(&self) -> bool {
        self.budget_disputed
    }
}

// `restore::verify_admission_epoch_tx`, `trust::verify_domain_binding_record`, and
// `budgets::check_coverage` currently return `StorageError::TransactionFailed` without exported
// typed error enums. Reuse `finalgate::decode_storage_error` for shared mappings and cover only
// the remaining module-specific retry denials (`restore:*` mirrors `epoch_link::map_epoch_err_to_tag`).
fn classify_retry_deny_error(err: &StorageError) -> Option<&'static str> {
    if let StorageError::TransactionFailed(msg) = err {
        match msg.as_str() {
            "restore:fencing_conflict" => return Some("fencing_conflict"),
            "restore:admission_closed" => return Some("admission_closed"),
            "restore:protected_mode" => return Some("protected_mode"),
            // Emitted by `trust.rs` for `DomainDenyCode::BindingMissing` (distinct from
            // `"domain trust binding not found"` in `finalgate::decode_storage_error`).
            "domain trust binding missing" => {
                return Some(FinalDenyCode::HmacOrBindingInvalid.as_tag());
            }
            "budget invariant: trusted time moved backwards" => return None,
            "budget invariant: reservation is not active for budget coverage"
            | "budget invariant: unknown budget reservation" => {
                return Some(FinalDenyCode::ReservationNotActive.as_tag());
            }
            "budget invariant: fresh context does not match reserved material" => {
                return Some(FinalDenyCode::IdempotencyConflict.as_tag());
            }
            "budget invariant: reservation account set does not match normalized context" => {
                return Some(FinalDenyCode::BudgetMismatch.as_tag());
            }
            _ => {}
        }
    }
    match decode_storage_error(err.clone()) {
        FinalDenyCode::StorageError | FinalDenyCode::ForcedFault => None,
        other => Some(other.as_tag()),
    }
}

#[cfg(test)]
#[test]
fn classify_retry_deny_error_maps_domain_and_preserves_rollback() {
    let cases = [
        ("restore:fencing_conflict", Some("fencing_conflict")),
        ("restore:admission_closed", Some("admission_closed")),
        ("restore:protected_mode", Some("protected_mode")),
        ("restore:state_corrupt", None),
        (
            "domain trust binding missing",
            Some(FinalDenyCode::HmacOrBindingInvalid.as_tag()),
        ),
        (
            "domain trust binding not found",
            Some(FinalDenyCode::HmacOrBindingInvalid.as_tag()),
        ),
        ("budget invariant: trusted time moved backwards", None),
        (
            "budget invariant: reservation is not active for budget coverage",
            Some(FinalDenyCode::ReservationNotActive.as_tag()),
        ),
        (
            "budget invariant: unknown budget reservation",
            Some(FinalDenyCode::ReservationNotActive.as_tag()),
        ),
        (
            "budget invariant: fresh context does not match reserved material",
            Some(FinalDenyCode::IdempotencyConflict.as_tag()),
        ),
        (
            "budget invariant: reservation account set does not match normalized context",
            Some(FinalDenyCode::BudgetMismatch.as_tag()),
        ),
        (
            "budget invariant: operation starts before fixed ancestor start",
            None,
        ),
    ];
    for (msg, expected) in cases {
        let err = StorageError::TransactionFailed(msg.to_owned());
        assert_eq!(classify_retry_deny_error(&err), expected, "msg={msg}");
    }
}

impl<'a> RealDispatchGuard<'a> {
    fn verify_retry_in_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        facts: &AttemptFacts<'_>,
        input: AttemptInput<'a>,
        expected_rsv_id: &str,
    ) -> Result<Verification, StorageError> {
        let now_ms = self.clock.now_ms();
        if now_ms < facts.now_ms {
            return Err(deny_err(FinalDenyCode::DeadlineExpired));
        }
        let req = input.request;
        let effective_retry = input.retry_facts.or(req.retry.as_ref());
        if facts.prior_outcome_ambiguous {
            let Some(retry) = effective_retry else {
                return Ok(Verification::Denied("retry_not_idempotent"));
            };
            if !retry.idempotency_confirmed {
                return Ok(Verification::Denied("retry_not_idempotent"));
            }
        } else if effective_retry.is_some_and(|retry| !retry.idempotency_confirmed) {
            return Ok(Verification::Denied("retry_not_idempotent"));
        }

        if let Err(code) = check_stop_and_deadline(self.admission_gate, req.deadline_ms, now_ms) {
            return Ok(Verification::Denied(code.as_tag()));
        }
        let validated = match validate_request_facts(req, now_ms) {
            Ok(v) => v,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };
        if let Some(retry) = effective_retry {
            if validated.effective_taint != TaintLevel::CleanUserIntent {
                return Ok(Verification::Denied(
                    FinalDenyCode::RetryDeniedTaint.as_tag(),
                ));
            }
            if !retry.idempotency_confirmed {
                return Ok(Verification::Denied("retry_not_idempotent"));
            }
            let Some(envelope) = retry.budget_envelope else {
                return Ok(Verification::Denied(
                    FinalDenyCode::RetryDeniedBudgetInvalid.as_tag(),
                ));
            };
            if !envelope.is_js_safe()
                || !req.request_budget.is_js_safe()
                || !req.request_budget.is_narrower_or_equal(&envelope)
                || retry
                    .budget_expires_at_ms
                    .is_none_or(|exp| !is_js_safe_u64(exp) || now_ms >= exp)
            {
                return Ok(Verification::Denied(
                    FinalDenyCode::RetryDeniedBudgetInvalid.as_tag(),
                ));
            }
        }
        if decode_action_sha256_hex(&validated.action_sha256)? != facts.action_sha256 {
            return Ok(Verification::Denied("params_mismatch"));
        }
        if facts.prior_outcome_ambiguous {
            let Some(declared_until) = input.declared_dedup_until_ms else {
                return Ok(Verification::Denied("coverage_missing"));
            };
            if declared_until <= now_ms {
                return Ok(Verification::Denied("coverage_expired"));
            }
        }

        let initial_grants = [req.grant_id.clone()];
        let pre_pin = match verify_policy_locked(
            self.policy_store,
            &req.expected_policy,
            input.initial_pin.map(|(v, _)| v),
            input.initial_pin.map(|(_, e)| e),
            &initial_grants,
            &req.action_id,
            req.channel.owner.peer_id.as_deref(),
            now_ms,
        ) {
            Ok(pin) => pin,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };
        if let Some(preflight) = &req.preflight {
            if let Err(code) =
                verify_preflight_snapshot(preflight, req, &validated, pre_pin.revocation_epoch)
            {
                return Ok(Verification::Denied(code.as_tag()));
            }
        }

        let trust_ctx = match TrustedContext::new(
            req.channel.owner.user_id.clone(),
            req.channel.profile_id.clone(),
            req.authority_revision,
        ) {
            Ok(ctx) => ctx,
            Err(_) => {
                return Ok(Verification::Denied(
                    FinalDenyCode::OwnerOrChannelMismatch.as_tag(),
                ));
            }
        };
        if let Err(err) = atomic::verify_command_access(tx, &trust_ctx, TRUST_METHOD_USE) {
            return match classify_retry_deny_error(&err) {
                Some(tag) => Ok(Verification::Denied(tag)),
                None => Err(err),
            };
        }
        if let Err(err) = verify_admission_epoch_tx(tx, &trust_ctx, None) {
            return match classify_retry_deny_error(&err) {
                Some(tag) => Ok(Verification::Denied(tag)),
                None => Err(err),
            };
        }

        budgets::ensure_budget_schema(tx, req.channel.profile_id.as_str())?;
        let lookup = OperationLookup {
            owner_id: req.channel.owner.user_id.clone(),
            profile_id: req.channel.profile_id.as_str().to_owned(),
            method: TRUST_METHOD_USE.to_owned(),
            operation_key: req.operation_key.as_str().to_owned(),
        };
        let binding_usage_before =
            match budgets::binding_usage_excluding_self(tx, &lookup, &req.binding_id) {
                Ok(usage) => usage,
                Err(err) => {
                    return match classify_retry_deny_error(&err) {
                        Some(tag) => Ok(Verification::Denied(tag)),
                        None => Err(err),
                    };
                }
            };
        let cumulative_spent = match usage_to_envelope(binding_usage_before) {
            Ok(env) => env,
            Err(FinalDenyCode::StorageError) => return Err(deny_err(FinalDenyCode::StorageError)),
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };

        let trust_access = TrustAccessContext {
            ctx: &trust_ctx,
            owner: &req.channel.owner,
            profile_id: &req.channel.profile_id,
        };
        let trust_req = DestinationTrustAccessRequest {
            binding_id: req.binding_id.clone(),
            expected_version: req.expected_binding_version,
            dispatch: validated.dispatch.clone(),
            effective_taint: validated.effective_taint,
            cumulative_spent,
            active_policy_sha256: req.expected_policy.bundle_sha256.clone(),
            now_ms,
        };
        let (binding_rec, pending_consent) = match trust::verify_domain_binding_record_deferred(
            tx,
            &trust_access,
            input.hmac_key,
            &trust_req,
            input.freshness,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return match classify_retry_deny_error(&err) {
                    Some(tag) => Ok(Verification::Denied(tag)),
                    None => Err(err),
                };
            }
        };
        if !binding_allows_strict_path(&binding_rec.binding, &req.prepared.path) {
            return Ok(Verification::Denied(FinalDenyCode::InvalidPath.as_tag()));
        }

        let grant_action = TrustedActionRequest {
            binding: req.channel.actor.clone(),
            membership_revision: req.channel.owner.membership_revision,
            grant_id: req.grant_id.clone(),
            grant_version: req.expected_grant_version,
            action_id: req.action_id.clone(),
            action_class: ActionClass::ExternalWrite,
            required_trust: req.expected.required_trust,
            target_resource: validated.target_resource.clone(),
            trusted_target_path: None,
            trusted_worktree_root: None,
            file_intent: None,
            egress_zone: EgressZone::AllowlistedExternal,
            taint_level: validated.effective_taint,
            web_tainted: req.expected.web_tainted
                || validated.effective_taint != TaintLevel::CleanUserIntent,
            sensitivity_class: Some(validated.sensitivity_class),
            target_origin: Some(validated.dispatch.target_origin.clone()),
            vault_refs: req.prepared.vault_refs.clone(),
            is_owner_local: req.channel.owner.is_owner_local,
            peer_id: req.channel.owner.peer_id.clone(),
            requested_budget: Some(req.request_budget),
            action_sha256: validated.action_sha256.clone(),
        };
        let admitted = match admit_grant_action_with_domain(
            tx,
            self.authorizer,
            &grant_action,
            &req.expected_policy,
            now_ms,
            Some((&binding_rec, &validated.dispatch)),
        ) {
            Ok(admitted) => admitted,
            Err(err) => {
                return match classify_retry_deny_error(&err) {
                    Some(tag) => Ok(Verification::Denied(tag)),
                    None => Err(err),
                };
            }
        };
        if admitted.grant_id() != req.grant_id
            || admitted.grant_version() != req.expected_grant_version
            || admitted.policy() != &req.expected_policy
            || admitted.effective_taint() != TaintLevel::CleanUserIntent
            || admitted.egress_zone() != EgressZone::AllowlistedExternal
            || admitted.action_sha256() != validated.action_sha256
        {
            return Ok(Verification::Denied(FinalDenyCode::GrantDenied.as_tag()));
        }
        let grant_chain_ids: Vec<String> = admitted
            .chain_limits()
            .iter()
            .map(|limit| limit.grant_id.clone())
            .collect();

        let budget_ctx = match build_trusted_budget_context(req, &binding_rec.binding, &admitted) {
            Ok(ctx) => ctx,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };
        let coverage = match budgets::check_coverage(
            tx,
            &MarkPossibleSendRequest {
                context: budget_ctx,
                now_ms,
            },
        ) {
            Ok(cov) => cov,
            Err(err) => {
                return match classify_retry_deny_error(&err) {
                    Some(tag) => Ok(Verification::Denied(tag)),
                    None => Err(err),
                };
            }
        };
        if coverage.state != ReservationState::PossibleSend {
            return Ok(Verification::Denied(
                FinalDenyCode::ReservationNotActive.as_tag(),
            ));
        }
        if coverage.binding_usage_excluding_self != Some(binding_usage_before) {
            return Ok(Verification::Denied(FinalDenyCode::BudgetMismatch.as_tag()));
        }
        let Some(binding_deadline_ms) = coverage.binding_deadline_ms else {
            return Ok(Verification::Denied(FinalDenyCode::BudgetMismatch.as_tag()));
        };
        let profile_id = req.channel.profile_id.as_str();
        let Some(source_bal) = budgets::account_balance(
            tx,
            profile_id,
            &BudgetAccountRef {
                kind: AccountKind::Source,
                account_id: req.source.source_id.clone(),
            },
        )?
        else {
            return Ok(Verification::Denied(FinalDenyCode::BudgetMismatch.as_tag()));
        };
        let stored_source_deadline_ms = source_bal.wall_deadline_ms;
        let mut stored_grant_deadline_ms: Option<u64> = None;
        for limit in admitted.chain_limits() {
            let Some(bal) = budgets::account_balance(
                tx,
                profile_id,
                &BudgetAccountRef {
                    kind: AccountKind::Grant,
                    account_id: limit.grant_id.clone(),
                },
            )?
            else {
                return Ok(Verification::Denied(FinalDenyCode::BudgetMismatch.as_tag()));
            };
            stored_grant_deadline_ms = Some(match stored_grant_deadline_ms {
                Some(cur) => cur.min(bal.wall_deadline_ms),
                None => bal.wall_deadline_ms,
            });
        }
        let Some(stored_grant_deadline_ms) = stored_grant_deadline_ms else {
            return Ok(Verification::Denied(FinalDenyCode::BudgetMismatch.as_tag()));
        };
        let mut deadlines = match compute_admission_deadlines(
            req,
            binding_deadline_ms,
            stored_source_deadline_ms,
            stored_grant_deadline_ms,
            admitted.chain_limits(),
        ) {
            Ok(d) => d,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };
        if let Some(retry) = effective_retry {
            let Some(retry_exp) = retry.budget_expires_at_ms else {
                return Ok(Verification::Denied(
                    FinalDenyCode::DeadlineExpired.as_tag(),
                ));
            };
            deadlines = match deadlines.with_budget_deadline_cap(retry_exp) {
                Ok(d) => d,
                Err(code) => return Ok(Verification::Denied(code.as_tag())),
            };
        }

        let final_now_ms = self.clock.now_ms();
        if final_now_ms < now_ms {
            return Err(deny_err(FinalDenyCode::DeadlineExpired));
        }
        if let Err(code) = check_stop_and_deadlines(self.admission_gate, deadlines, final_now_ms) {
            return Ok(Verification::Denied(code.as_tag()));
        }
        if let Err(code) = self.control_revocations.check(
            &grant_chain_ids,
            &req.channel.owner.user_id,
            &req.binding_id,
        ) {
            return Ok(Verification::Denied(code.as_tag()));
        }
        let verified_pin = match verify_policy_locked(
            self.policy_store,
            &req.expected_policy,
            Some(pre_pin.bundle_version.as_str()),
            Some(pre_pin.revocation_epoch),
            &grant_chain_ids,
            &req.action_id,
            req.channel.owner.peer_id.as_deref(),
            final_now_ms,
        ) {
            Ok(pin) => pin,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };

        if facts.prior_outcome_ambiguous {
            let Some(declared_until) = input.declared_dedup_until_ms else {
                return Ok(Verification::Denied("coverage_missing"));
            };
            let Some(retry_exp) = effective_retry.and_then(|r| r.budget_expires_at_ms) else {
                return Ok(Verification::Denied(
                    FinalDenyCode::RetryDeniedBudgetInvalid.as_tag(),
                ));
            };
            let dedup_until_ms = declared_until
                .min(retry_exp)
                .min(deadlines.budget_deadline_ms())
                .min(req.deadline_ms);
            if dedup_until_ms <= final_now_ms {
                return Ok(Verification::Denied(
                    FinalDenyCode::DeadlineExpired.as_tag(),
                ));
            }
            self.pending_coverage = Some(PendingCoverage {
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
                reservation_id: expected_rsv_id.to_owned(),
                deadline_ms: facts.deadline_ms,
                verified_at_ms: final_now_ms,
                dedup_until_ms,
            });
        }

        let action = VerifiedDispatchAction {
            operation_key: req.operation_key.clone(),
            origin: req.prepared.origin.clone(),
            method: req.prepared.method.clone(),
            path: req.prepared.path.clone(),
            operation_intent: req.prepared.operation_intent.clone(),
            body_sha256: req.prepared.body_sha256.clone(),
            sensitivity_class: validated.sensitivity_class,
            egress_zone: EgressZone::AllowlistedExternal,
            required_trust: req.expected.required_trust,
            effective_taint: validated.effective_taint,
            grant_id: admitted.grant_id().to_owned(),
            grant_version: admitted.grant_version(),
            binding_id: binding_rec.binding.binding_id,
            binding_version: req.expected_binding_version,
            policy: admitted.policy().clone(),
            revocation_epoch: verified_pin.revocation_epoch,
            request_budget: req.request_budget,
            vault_refs: req.prepared.vault_refs.clone(),
            owner_user_id: req.channel.owner.user_id.clone(),
            profile_id: req.channel.profile_id.as_str().to_owned(),
            node_id: req.channel.node_id.clone(),
            action_sha256: admitted.action_sha256().to_owned(),
            is_outbox_retry: true,
            chain_sha256: admitted.chain_sha256(),
        };
        self.pending_recovery_consent = pending_consent;
        self.committed_admission = Some(CommittedAdmission::new_verified(
            action,
            deadlines,
            final_now_ms,
            verified_pin.bundle_version,
            req.action_id.clone(),
            grant_chain_ids,
        ));
        Ok(Verification::Verified)
    }
}

impl DispatchGuard for RealDispatchGuard<'_> {
    fn verify_attempt(
        &mut self,
        tx: &mut StorageTx<'_>,
        facts: &AttemptFacts<'_>,
    ) -> Result<Verification, StorageError> {
        self.pending_marker = None;
        self.pending_coverage = None;
        self.pending_recovery_consent = None;
        self.committed_admission = None;
        let pre_now = self.clock.now_ms();
        if pre_now < facts.now_ms {
            return Err(deny_err(FinalDenyCode::DeadlineExpired));
        }
        let input = self
            .attempt
            .take()
            .ok_or_else(|| integration_err("missing_attempt_input"))?;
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
        let expected_rsv_id = budget_reservation_id(
            facts.owner_id,
            facts.profile_id,
            facts.method,
            facts.operation_key,
        );
        if !is_clean_identifier(&expected_rsv_id, 256) {
            return Err(integration_err("invalid_reservation_id"));
        }
        if let Err(code) = self.control_revocations.check(
            std::slice::from_ref(&req.grant_id),
            &req.channel.owner.user_id,
            &req.binding_id,
        ) {
            return Ok(Verification::Denied(code.as_tag()));
        }

        if facts.is_retry {
            if facts.reservation_id != Some(expected_rsv_id.as_str()) {
                return Ok(Verification::Denied("reservation_mismatch"));
            }
            return self.verify_retry_in_tx(tx, facts, input, &expected_rsv_id);
        }

        if facts.reservation_id.is_some() || req.retry.is_some() || input.retry_facts.is_some() {
            return Ok(Verification::Denied("unexpected_retry_facts"));
        }
        let pre_validated = match validate_request_facts(req, pre_now) {
            Ok(v) => v,
            Err(code) => return Ok(Verification::Denied(code.as_tag())),
        };
        if decode_action_sha256_hex(&pre_validated.action_sha256)? != facts.action_sha256 {
            return Ok(Verification::Denied("params_mismatch"));
        }

        // Single call into `finalgate::admit_in_tx`: executes `#102` access, `#103` HMAC binding,
        // `#104`/Cedar `#85` grant chain, `#105` reserve_budget + check_coverage +
        // mark_possible_send (EXACTLY ONCE), and final in-tx policy/revocation/deadline checks.
        let committed = finalgate::admit_in_tx(
            tx,
            self.policy_store,
            self.authorizer,
            self.admission_gate,
            self.clock,
            input.hmac_key,
            req,
            input.freshness,
            input.initial_pin,
            #[cfg(test)]
            input.fault_hook,
        )?;
        if decode_action_sha256_hex(&committed.action().action_sha256)? != facts.action_sha256 {
            return Err(integration_err("action_digest_mismatch"));
        }
        let verified_at_ms = committed.last_checked_now_ms();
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
            reservation_id: expected_rsv_id,
            reserve_units: facts.reserve_units,
            deadline_ms: facts.deadline_ms,
            verified_at_ms,
        });
        self.committed_admission = Some(committed);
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
            .ok_or_else(|| integration_err("missing_admitted_marker"))?;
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
            return Err(integration_err("marker_scope_mismatch"));
        }
        // Marker was already durably written inside this same tx by `finalgate::admit_in_tx`.
        Ok(MarkPossibleSendOutcome::Marked {
            reservation_id: pending.reservation_id,
            reservation_units: pending.reserve_units,
        })
    }

    fn check_coverage(
        &mut self,
        _tx: &mut StorageTx<'_>,
        request: &RetryCoverageRequest<'_>,
    ) -> Result<CoverageOutcome, StorageError> {
        let pending = self
            .pending_coverage
            .take()
            .ok_or_else(|| integration_err("missing_verified_coverage"))?;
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
            || request.reservation_id != pending.reservation_id
            || request.deadline_ms != pending.deadline_ms
            || request.now_ms > pending.verified_at_ms
            || pending.verified_at_ms >= pending.dedup_until_ms
        {
            return Err(integration_err("coverage_scope_mismatch"));
        }
        Ok(CoverageOutcome::Covered {
            reservation_id: pending.reservation_id,
            effect_key: pending.effect_key,
            billing_key: pending.billing_key,
            dedup_until_ms: pending.dedup_until_ms,
        })
    }

    fn confirm_usage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &UsageConfirmation<'_>,
    ) -> Result<(), StorageError> {
        let staged = self
            .ack_usage
            .take()
            .ok_or_else(|| integration_err("missing_ack_usage"))?;
        let actual_units = u64::try_from(request.actual_units)
            .map_err(|_| integration_err("invalid_actual_units"))?;
        if request.operation_key != staged.operation_key
            || request.confirmation_id != staged.confirmation_id
            || actual_units != staged.actual.usd_micros
        {
            return Err(integration_err("ack_usage_mismatch"));
        }
        self.budget_disputed = false;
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
                // Return Ok so `settle_ack_checked_tx` commits the `#105` dispute/lock atomically
                // with `dispatch_attempts = 'disputed'` and `dispatch_events = 'manual_reconcile'`.
                self.budget_disputed = true;
                Ok(())
            }
        }
    }

    fn cancel_reservation(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &CancelReservation<'_>,
    ) -> Result<(), StorageError> {
        let proof = match self.cancel_proof.take() {
            Some(staged) => {
                if staged.operation_key != request.operation_key
                    || staged.reservation_id != request.reservation_id
                {
                    return Err(integration_err("cancel_scope_mismatch"));
                }
                CancelProof::ReconciledNoEffect {
                    evidence_id: staged.evidence_id,
                }
            }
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
            CancelOutcome::HeldUnknown(_) => Err(integration_err("reservation_held_unknown")),
            CancelOutcome::Disputed(_) => Err(integration_err("reservation_disputed")),
        }
    }
}

/// Owned event registration specification passed across the writer queue.
pub(crate) struct OwnedEventSpec {
    pub method: String,
    pub operation_key: String,
    pub event_id: String,
    pub chain_id: String,
    pub chain_seq: u64,
    pub recipient: String,
    pub action_sha256: [u8; 32],
    pub effect_key: String,
    pub billing_key: String,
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

/// Owned attempt marker request passed across the writer queue.
pub(crate) struct OwnedMarkRequest {
    pub method: String,
    pub operation_key: String,
    pub event_id: String,
    pub executor_id: String,
    pub fencing_epoch: u64,
    pub authority_revision: u64,
    pub policy_revision: u64,
    pub expected_generation: u64,
    pub expected_attempt: u64,
    pub expected_deadline_ms: u64,
    pub recipient: String,
    pub action_sha256: [u8; 32],
    pub effect_key: String,
    pub billing_key: String,
    pub lease_ms: u64,
    pub now_ms: u64,
}

/// Owned outcome report passed across the writer queue.
pub(crate) struct OwnedOutcomeReport {
    pub method: String,
    pub operation_key: String,
    pub event_id: String,
    pub attempt_id: String,
    pub attempt_no: u64,
    pub executor_id: String,
    pub fencing_epoch: u64,
    pub observation: SendObservation,
}

/// Owned trusted ACK settlement request passed across the writer queue.
pub(crate) struct OwnedConfirmedAck {
    pub method: String,
    pub operation_key: String,
    pub event_id: String,
    pub attempt_id: String,
    pub attempt_no: u64,
    pub executor_id: String,
    pub fencing_epoch: u64,
    pub reservation_id: String,
    pub recipient: String,
    pub action_sha256: [u8; 32],
    pub effect_key: String,
    pub billing_key: String,
    pub confirmation_id: String,
    pub result_sha256: [u8; 32],
    pub actual_units: i64,
}

/// Owned trusted no-effect reconciliation request passed across the writer queue.
pub(crate) struct OwnedNoEffectReconciliation {
    pub method: String,
    pub operation_key: String,
    pub event_id: String,
    pub attempt_id: String,
    pub attempt_no: u64,
    pub executor_id: String,
    pub fencing_epoch: u64,
    pub reservation_id: String,
    pub recipient: String,
    pub action_sha256: [u8; 32],
    pub effect_key: String,
    pub billing_key: String,
    pub reconciliation_id: String,
}

/// Result of `RealDispatchService::mark_and_deliver`.
pub(crate) enum RealDeliveryOutcome {
    Observed {
        attempt_id: String,
        attempt_no: u64,
        reservation_id: String,
        observation: SendObservation,
    },
    BarrierDenied {
        proof: NotSentProof,
        reason: &'static str,
    },
    Refused(&'static str),
    Denied(FinalDenyCode),
    UncertainBeforeSend {
        reason: UncertaintyReason,
    },
}

enum DispatchCommand {
    Register {
        ctx: TrustedContext,
        spec: OwnedEventSpec,
    },
    Mark {
        ctx: TrustedContext,
        mark: OwnedMarkRequest,
        lease_token: u64,
        request: Box<FinalAdmissionRequest>,
        freshness: TrustFreshness,
        hmac_key: DestinationTrustHmacKey,
        initial_bundle_version: String,
        initial_revocation_epoch: u64,
        retry_facts: Option<OutboxRetryFacts>,
        declared_dedup_until_ms: Option<u64>,
    },
    Abort {
        ctx: TrustedContext,
        method: String,
        operation_key: String,
        proof: NotSentProof,
        now_ms: u64,
    },
    Outcome {
        ctx: TrustedContext,
        report: OwnedOutcomeReport,
        no_effect_evidence_id: Option<String>,
        now_ms: u64,
    },
    Ack {
        ctx: TrustedContext,
        ack: OwnedConfirmedAck,
        actual_usage: BudgetUsage,
        now_ms: u64,
    },
    Reconcile {
        ctx: TrustedContext,
        rec: OwnedNoEffectReconciliation,
        now_ms: u64,
    },
    Recover {
        ctx: TrustedContext,
        now_ms: u64,
        limit: u32,
    },
    AdvanceEpoch {
        ctx: TrustedContext,
        method: String,
        operation_key: String,
        event_id: String,
        expected_epoch: u64,
        new_epoch: u64,
        now_ms: u64,
    },
    AdvanceGeneration {
        ctx: TrustedContext,
        expected_generation: u64,
        new_generation: u64,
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
    SetAuthority {
        owner_id: String,
        method: String,
        revision: u64,
        revoked: bool,
    },
    Inspect {
        ctx: TrustedContext,
        limit: u32,
    },
    InspectPage {
        ctx: TrustedContext,
        filter: EventFilter,
        after: Option<EventCursor>,
        limit: u32,
    },
    BudgetStatus {
        lookup: OperationLookup,
    },
    AccountBalance {
        account: BudgetAccountRef,
    },
}

impl WriterCommand for DispatchCommand {
    fn payload_bytes(&self) -> usize {
        512
    }
}

enum DispatchOutput {
    Registered(RegistrationOutcome),
    Marked {
        decision: AttemptDecision,
        committed: Option<Box<CommittedAdmission>>,
    },
    Aborted(AbortDecision),
    Outcome(OutcomeDecision),
    Ack(AckDecision),
    Reconciled(ReconcileDecision),
    Recovered(u32),
    Epoch(EpochDecision),
    RevokedGrant(grants::GrantCommandReceipt<grants::GrantRevocation>),
    RevokedBinding(DomainTrustCommandOutcome),
    AuthorityUpdated,
    Events(Vec<EventStatus>),
    BudgetStatus(Option<ReservationStatus>),
    AccountBalance(Option<BudgetAccountBalance>),
}

struct PendingAuthorityCommit {
    owner_id: String,
    method: String,
    revision: u64,
    revoked: bool,
}

struct RealDispatchHandler {
    profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    control_revocations: Arc<ControlRevocationBarrier>,
    lease_epoch_barrier: Arc<LeaseEpochBarrier>,
    authorizer: Arc<CedarAuthorizer>,
    admission_gate: AdmissionGate,
    clock: Arc<dyn PolicyClock>,
    pending_authority_commit: Option<PendingAuthorityCommit>,
    #[cfg(test)]
    fault_hook: Option<FinalAdmissionFaultHook>,
}

impl ProfileTxHandler for RealDispatchHandler {
    type Command = DispatchCommand;
    type Output = DispatchOutput;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: DispatchCommand,
    ) -> Result<DispatchOutput, StorageError> {
        self.pending_authority_commit = None;
        match cmd {
            DispatchCommand::Register { ctx, spec } => {
                let borrowed = EventSpec {
                    method: &spec.method,
                    operation_key: &spec.operation_key,
                    event_id: &spec.event_id,
                    chain_id: &spec.chain_id,
                    chain_seq: spec.chain_seq,
                    recipient: &spec.recipient,
                    action_sha256: spec.action_sha256,
                    effect_key: &spec.effect_key,
                    billing_key: &spec.billing_key,
                    dedup_window_ms: spec.dedup_window_ms,
                    deadline_ms: spec.deadline_ms,
                    max_attempts: spec.max_attempts,
                    base_backoff_ms: spec.base_backoff_ms,
                    max_backoff_ms: spec.max_backoff_ms,
                    reserve_units: spec.reserve_units,
                    fencing_epoch: spec.fencing_epoch,
                    authority_revision: spec.authority_revision,
                    policy_revision: spec.policy_revision,
                    expected_generation: spec.expected_generation,
                    now_ms: spec.now_ms,
                };
                Ok(DispatchOutput::Registered(register_event_tx(
                    tx, &ctx, &borrowed,
                )?))
            }
            DispatchCommand::Mark {
                ctx,
                mark,
                lease_token,
                request,
                freshness,
                hmac_key,
                initial_bundle_version,
                initial_revocation_epoch,
                retry_facts,
                declared_dedup_until_ms,
            } => {
                let trusted_now_ms = self.clock.now_ms();
                if mark.now_ms > trusted_now_ms {
                    return Err(deny_err(FinalDenyCode::DeadlineExpired));
                }
                let channel = TrustedChannel::new(ctx.profile_id().clone(), ctx.owner_id())?;
                let inner_guard = RealDispatchGuard::for_attempt(
                    &self.policy_store,
                    &self.authorizer,
                    &self.admission_gate,
                    self.clock.as_ref(),
                    &self.control_revocations,
                    AttemptInput {
                        request: &request,
                        freshness,
                        hmac_key: &hmac_key,
                        initial_pin: Some((
                            initial_bundle_version.as_str(),
                            initial_revocation_epoch,
                        )),
                        retry_facts: retry_facts.as_ref(),
                        declared_dedup_until_ms,
                        #[cfg(test)]
                        fault_hook: self.fault_hook.as_ref(),
                    },
                );
                let mut guard = EpochCheckedDispatchGuard::new_for_dispatch(channel, inner_guard);
                let req = MarkRequest {
                    method: &mark.method,
                    operation_key: &mark.operation_key,
                    event_id: &mark.event_id,
                    executor_id: &mark.executor_id,
                    fencing_epoch: mark.fencing_epoch,
                    authority_revision: mark.authority_revision,
                    policy_revision: mark.policy_revision,
                    expected_generation: mark.expected_generation,
                    expected_attempt: mark.expected_attempt,
                    expected_deadline_ms: mark.expected_deadline_ms,
                    recipient: &mark.recipient,
                    action_sha256: mark.action_sha256,
                    effect_key: &mark.effect_key,
                    billing_key: &mark.billing_key,
                    lease_ms: mark.lease_ms,
                    now_ms: mark.now_ms,
                };
                let decision = mark_attempt_tx(tx, &ctx, &mut guard, &req)?;
                let post_now_ms = self.clock.now_ms();
                if mark.now_ms > post_now_ms || post_now_ms < trusted_now_ms {
                    return Err(deny_err(FinalDenyCode::DeadlineExpired));
                }
                let committed = match &decision {
                    AttemptDecision::Marked(attempt) => {
                        if let Some(pending) = guard.inner_mut().take_pending_recovery_consent() {
                            trust::consume_pending_recovery_consent(tx, pending)?;
                        }
                        let admitted = guard
                            .inner_mut()
                            .take_committed_admission()
                            .ok_or_else(|| integration_err("missing_committed_admission"))?;
                        let expected_lease_expires = mark
                            .now_ms
                            .checked_add(mark.lease_ms)
                            .ok_or_else(|| integration_err("time_overflow"))?;
                        let lease_expires_ms = match attempt.dedup_until_ms {
                            Some(until) => expected_lease_expires.min(until),
                            None => expected_lease_expires,
                        };
                        // Clear expired leases before registering so inline recovery inside
                        // `mark_attempt_tx` cannot leave a stale lease active on clock rollback.
                        self.lease_epoch_barrier.clear_expired_leases(mark.now_ms);
                        // Register inside the serialized writer handler so no subsequent
                        // Ack/Outcome/Abort/Reconcile/Recover can run before registration.
                        self.lease_epoch_barrier.register_lease(
                            &attempt.event_id,
                            ActiveLease {
                                token: lease_token,
                                attempt_id: attempt.attempt_id.clone(),
                                attempt_no: attempt.attempt_no,
                                executor_id: attempt.executor_id.clone(),
                                fencing_epoch: attempt.fencing_epoch,
                                generation: mark.expected_generation,
                                lease_expires_ms,
                            },
                        );
                        Some(Box::new(admitted))
                    }
                    AttemptDecision::Refused(_) => {
                        // `mark_attempt_tx` can recover and commit closure of an expired
                        // in-flight lease before returning a refusal (`retry_not_idempotent`,
                        // `attempts_exhausted`, `deadline_expired`, `coverage_missing`, etc.).
                        self.lease_epoch_barrier.clear_expired_leases(mark.now_ms);
                        None
                    }
                };
                Ok(DispatchOutput::Marked {
                    decision,
                    committed,
                })
            }
            DispatchCommand::Abort {
                ctx,
                method,
                operation_key,
                proof,
                now_ms,
            } => {
                let event_id = proof.event_id.clone();
                let attempt_id = proof.attempt_id.clone();
                let attempt_no = proof.attempt_no;
                let evidence_id = not_sent_evidence_id(&attempt_id);
                let mut guard = RealDispatchGuard::for_cancel(
                    &self.policy_store,
                    &self.authorizer,
                    &self.admission_gate,
                    self.clock.as_ref(),
                    &self.control_revocations,
                    Some(StagedCancelProof {
                        operation_key: operation_key.clone(),
                        reservation_id: proof.reservation_id.clone(),
                        evidence_id,
                    }),
                );
                let decision = abort_confirmed_not_sent_tx(
                    tx,
                    &ctx,
                    &method,
                    &operation_key,
                    proof,
                    &mut guard,
                    now_ms,
                )?;
                if decision == AbortDecision::Cancelled {
                    self.lease_epoch_barrier.clear_lease_if_attempt(
                        &event_id,
                        &attempt_id,
                        attempt_no,
                    );
                }
                Ok(DispatchOutput::Aborted(decision))
            }
            DispatchCommand::Outcome {
                ctx,
                report,
                no_effect_evidence_id,
                now_ms,
            } => {
                let cancel_proof = no_effect_evidence_id.map(|evidence_id| StagedCancelProof {
                    operation_key: report.operation_key.clone(),
                    reservation_id: budget_reservation_id(
                        ctx.owner_id(),
                        ctx.profile_id().as_str(),
                        &report.method,
                        &report.operation_key,
                    ),
                    evidence_id,
                });
                let mut guard = RealDispatchGuard::for_cancel(
                    &self.policy_store,
                    &self.authorizer,
                    &self.admission_gate,
                    self.clock.as_ref(),
                    &self.control_revocations,
                    cancel_proof,
                );
                let borrowed = OutcomeReport {
                    method: &report.method,
                    operation_key: &report.operation_key,
                    event_id: &report.event_id,
                    attempt_id: &report.attempt_id,
                    attempt_no: report.attempt_no,
                    executor_id: &report.executor_id,
                    fencing_epoch: report.fencing_epoch,
                    observation: report.observation,
                };
                let decision = record_outcome_tx(tx, &ctx, &mut guard, &borrowed, now_ms)?;
                if decision == OutcomeDecision::Recorded {
                    self.lease_epoch_barrier.clear_lease_if_attempt(
                        &report.event_id,
                        &report.attempt_id,
                        report.attempt_no,
                    );
                }
                Ok(DispatchOutput::Outcome(decision))
            }
            DispatchCommand::Ack {
                ctx,
                ack,
                actual_usage,
                now_ms,
            } => {
                let mut guard = RealDispatchGuard::for_ack(
                    &self.policy_store,
                    &self.authorizer,
                    &self.admission_gate,
                    self.clock.as_ref(),
                    &self.control_revocations,
                    StagedAckUsage {
                        operation_key: ack.operation_key.clone(),
                        confirmation_id: ack.confirmation_id.clone(),
                        actual: actual_usage,
                    },
                );
                let borrowed = ConfirmedAck {
                    method: &ack.method,
                    operation_key: &ack.operation_key,
                    event_id: &ack.event_id,
                    attempt_id: &ack.attempt_id,
                    attempt_no: ack.attempt_no,
                    executor_id: &ack.executor_id,
                    fencing_epoch: ack.fencing_epoch,
                    reservation_id: &ack.reservation_id,
                    recipient: &ack.recipient,
                    action_sha256: ack.action_sha256,
                    effect_key: &ack.effect_key,
                    billing_key: &ack.billing_key,
                    confirmation_id: &ack.confirmation_id,
                    result_sha256: ack.result_sha256,
                    actual_units: ack.actual_units,
                };
                let decision =
                    settle_ack_checked_tx(tx, &ctx, &mut guard, &borrowed, now_ms, |g| {
                        g.is_budget_disputed().then_some(BUDGET_DISPUTED_TAG)
                    })?;
                if matches!(
                    decision,
                    AckDecision::Settled | AckDecision::Disputed(BUDGET_DISPUTED_TAG)
                ) {
                    self.lease_epoch_barrier.clear_lease_if_attempt(
                        &ack.event_id,
                        &ack.attempt_id,
                        ack.attempt_no,
                    );
                }
                Ok(DispatchOutput::Ack(decision))
            }
            DispatchCommand::Reconcile { ctx, rec, now_ms } => {
                let mut guard = RealDispatchGuard::for_cancel(
                    &self.policy_store,
                    &self.authorizer,
                    &self.admission_gate,
                    self.clock.as_ref(),
                    &self.control_revocations,
                    Some(StagedCancelProof {
                        operation_key: rec.operation_key.clone(),
                        reservation_id: rec.reservation_id.clone(),
                        evidence_id: rec.reconciliation_id.clone(),
                    }),
                );
                let borrowed = NoEffectReconciliation {
                    method: &rec.method,
                    operation_key: &rec.operation_key,
                    event_id: &rec.event_id,
                    attempt_id: &rec.attempt_id,
                    attempt_no: rec.attempt_no,
                    executor_id: &rec.executor_id,
                    fencing_epoch: rec.fencing_epoch,
                    reservation_id: &rec.reservation_id,
                    recipient: &rec.recipient,
                    action_sha256: rec.action_sha256,
                    effect_key: &rec.effect_key,
                    billing_key: &rec.billing_key,
                    reconciliation_id: &rec.reconciliation_id,
                };
                let decision = reconcile_no_effect_tx(tx, &ctx, &mut guard, &borrowed, now_ms)?;
                if decision == ReconcileDecision::Reconciled {
                    self.lease_epoch_barrier.clear_lease_if_attempt(
                        &rec.event_id,
                        &rec.attempt_id,
                        rec.attempt_no,
                    );
                }
                Ok(DispatchOutput::Reconciled(decision))
            }
            DispatchCommand::Recover { ctx, now_ms, limit } => {
                let recovered = recover_tx(tx, &ctx, now_ms, limit)?;
                self.lease_epoch_barrier.clear_expired_leases(now_ms);
                Ok(DispatchOutput::Recovered(recovered))
            }
            DispatchCommand::AdvanceEpoch {
                ctx,
                method,
                operation_key,
                event_id,
                expected_epoch,
                new_epoch,
                now_ms,
            } => {
                let decision = advance_epoch_tx(
                    tx,
                    &ctx,
                    &method,
                    &operation_key,
                    &event_id,
                    expected_epoch,
                    new_epoch,
                    now_ms,
                )?;
                if decision == EpochDecision::Advanced {
                    self.lease_epoch_barrier.record_epoch(&event_id, new_epoch);
                }
                Ok(DispatchOutput::Epoch(decision))
            }
            DispatchCommand::AdvanceGeneration {
                ctx,
                expected_generation,
                new_generation,
                now_ms,
            } => {
                let decision = advance_dispatch_generation_checked_tx(
                    tx,
                    &ctx,
                    expected_generation,
                    new_generation,
                    now_ms,
                )?;
                if decision == EpochDecision::Advanced {
                    self.lease_epoch_barrier.record_generation(new_generation);
                }
                Ok(DispatchOutput::Epoch(decision))
            }
            DispatchCommand::RevokeGrant {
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
                Ok(DispatchOutput::RevokedGrant(rev))
            }
            DispatchCommand::RevokeBinding {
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
                let outcome = trust::revoke_domain_binding(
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
                Ok(DispatchOutput::RevokedBinding(outcome))
            }
            DispatchCommand::SetAuthority {
                owner_id,
                method,
                revision,
                revoked,
            } => {
                atomic::set_authority_tx(
                    tx,
                    &owner_id,
                    &self.profile_id,
                    &method,
                    revision,
                    revoked,
                )?;
                self.lease_epoch_barrier.record_authority_pre_commit(
                    &owner_id,
                    self.profile_id.as_str(),
                    &method,
                    revision,
                    revoked,
                );
                self.pending_authority_commit = Some(PendingAuthorityCommit {
                    owner_id,
                    method,
                    revision,
                    revoked,
                });
                Ok(DispatchOutput::AuthorityUpdated)
            }
            DispatchCommand::Inspect { ctx, limit } => {
                Ok(DispatchOutput::Events(inspect_events_tx(tx, &ctx, limit)?))
            }
            DispatchCommand::InspectPage {
                ctx,
                filter,
                after,
                limit,
            } => Ok(DispatchOutput::Events(inspect_events_page_tx(
                tx,
                &ctx,
                filter,
                after.as_ref(),
                limit,
            )?)),
            DispatchCommand::BudgetStatus { lookup } => Ok(DispatchOutput::BudgetStatus(
                budgets::reservation_status(tx, &lookup)?,
            )),
            DispatchCommand::AccountBalance { account } => Ok(DispatchOutput::AccountBalance(
                budgets::account_balance(tx, self.profile_id.as_str(), &account)?,
            )),
        }
    }

    fn on_committed(&mut self, _key: &OperationKey, work_class: WorkClass) {
        let Some(pending) = self.pending_authority_commit.take() else {
            return;
        };
        if work_class == WorkClass::Control {
            self.lease_epoch_barrier.commit_authority(
                &pending.owner_id,
                self.profile_id.as_str(),
                &pending.method,
                pending.revision,
                pending.revoked,
            );
        }
    }
}

#[cfg(test)]
pub(super) struct TestAuthorityDriver {
    handler: RealDispatchHandler,
}

#[cfg(test)]
impl TestAuthorityDriver {
    pub(super) fn new(
        profile_id: ProfileId,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        clock: Arc<dyn PolicyClock>,
    ) -> Self {
        let control_revocations = Arc::new(ControlRevocationBarrier::default());
        let lease_epoch_barrier = Arc::new(LeaseEpochBarrier::default());
        let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&policy_store), audit_sink));
        Self {
            handler: RealDispatchHandler {
                profile_id,
                policy_store,
                control_revocations,
                lease_epoch_barrier,
                authorizer,
                admission_gate: AdmissionGate::new(),
                clock,
                pending_authority_commit: None,
                fault_hook: None,
            },
        }
    }

    pub(super) fn exec_set_authority_without_commit(
        &mut self,
        tx: &mut StorageTx<'_>,
        owner_id: String,
        method: String,
        revision: u64,
        revoked: bool,
    ) -> Result<(), StorageError> {
        match self.handler.execute_tx(
            tx,
            DispatchCommand::SetAuthority {
                owner_id,
                method,
                revision,
                revoked,
            },
        )? {
            DispatchOutput::AuthorityUpdated => Ok(()),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(super) fn confirm_control_commit(&mut self) {
        let key = OperationKey::new("test-auth-commit").expect("op key");
        self.handler.on_committed(&key, WorkClass::Control);
    }

    pub(super) fn exec_inspect_and_commit_control(
        &mut self,
        tx: &mut StorageTx<'_>,
        ctx: TrustedContext,
    ) -> Result<(), StorageError> {
        let _ = self
            .handler
            .execute_tx(tx, DispatchCommand::Inspect { ctx, limit: 1 })?;
        let key = OperationKey::new("test-other-commit").expect("op key");
        self.handler.on_committed(&key, WorkClass::Control);
        Ok(())
    }

    pub(super) fn commit_authority_direct(
        &self,
        owner_id: &str,
        profile_id: &str,
        method: &str,
        revision: u64,
        revoked: bool,
    ) {
        self.handler
            .lease_epoch_barrier
            .commit_authority(owner_id, profile_id, method, revision, revoked);
    }

    pub(super) fn check_authority(
        &self,
        owner_id: &str,
        profile_id: &str,
        method: &str,
        expected_revision: u64,
    ) -> Result<(), &'static str> {
        self.handler.lease_epoch_barrier.check_authority(
            owner_id,
            profile_id,
            method,
            expected_revision,
        )
    }
}

/// Single-owner integrated dispatch service executing real `#105`, `#106`, and `#107` on one
/// `ProfileWriter` and one SQLCipher profile connection without any network I/O.
pub(crate) struct RealDispatchService {
    writer: Mutex<Option<ProfileWriter<DispatchCommand, DispatchOutput>>>,
    handle: WriterHandle<DispatchCommand, DispatchOutput>,
    profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    control_revocations: Arc<ControlRevocationBarrier>,
    lease_epoch_barrier: Arc<LeaseEpochBarrier>,
    admission_gate: AdmissionGate,
    hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
    clock: Arc<dyn PolicyClock>,
    cmd_seq: AtomicU64,
    #[cfg(test)]
    post_commit_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl RealDispatchService {
    pub(crate) fn new(
        storage: ProfileStorage,
        admission_gate: AdmissionGate,
        writer_config: WriterConfig,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
        clock: Arc<dyn PolicyClock>,
    ) -> Result<Self, StorageError> {
        Self::build(
            storage,
            admission_gate,
            writer_config,
            policy_store,
            audit_sink,
            hmac_resolver,
            clock,
            #[cfg(test)]
            None,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_hooks(
        storage: ProfileStorage,
        admission_gate: AdmissionGate,
        writer_config: WriterConfig,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
        clock: Arc<dyn PolicyClock>,
        fault_hook: Option<FinalAdmissionFaultHook>,
        post_commit_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, StorageError> {
        Self::build(
            storage,
            admission_gate,
            writer_config,
            policy_store,
            audit_sink,
            hmac_resolver,
            clock,
            fault_hook,
            post_commit_hook,
        )
    }

    fn build(
        storage: ProfileStorage,
        admission_gate: AdmissionGate,
        writer_config: WriterConfig,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
        clock: Arc<dyn PolicyClock>,
        #[cfg(test)] fault_hook: Option<FinalAdmissionFaultHook>,
        #[cfg(test)] post_commit_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        let control_revocations = Arc::new(ControlRevocationBarrier::default());
        let lease_epoch_barrier = Arc::new(LeaseEpochBarrier::default());
        let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&policy_store), audit_sink));
        let handler = RealDispatchHandler {
            profile_id: profile_id.clone(),
            policy_store: Arc::clone(&policy_store),
            control_revocations: Arc::clone(&control_revocations),
            lease_epoch_barrier: Arc::clone(&lease_epoch_barrier),
            authorizer,
            admission_gate: admission_gate.clone(),
            clock: Arc::clone(&clock),
            pending_authority_commit: None,
            #[cfg(test)]
            fault_hook,
        };
        let writer = ProfileWriter::spawn(storage, handler, admission_gate.clone(), writer_config)
            .map_err(|err| match err {
                QueueError::InvalidConfig(msg) => StorageError::InvalidConfig(msg),
                other => StorageError::Io(format!("dispatch writer start failed: {other}")),
            })?;
        let handle = writer.handle();
        Ok(Self {
            writer: Mutex::new(Some(writer)),
            handle,
            profile_id,
            policy_store,
            control_revocations,
            lease_epoch_barrier,
            admission_gate,
            hmac_resolver,
            clock,
            cmd_seq: AtomicU64::new(1),
            #[cfg(test)]
            post_commit_hook,
        })
    }

    fn submit(
        &self,
        work_class: WorkClass,
        op_key_label: &str,
        ordering_key: Option<OrderingKey>,
        cmd: DispatchCommand,
    ) -> SubmitOutcome<DispatchOutput> {
        let seq = self.cmd_seq.fetch_add(1, Ordering::Relaxed);
        let digest = to_lower_hex(&sha256_bytes(format!("{seq}:{op_key_label}").as_bytes()));
        let op_key = OperationKey::new(format!("dsp-{}", &digest[..32]))
            .expect("hex-derived operation key is always valid");
        let source_id = if work_class == WorkClass::Control {
            SourceId::trusted_core("dispatch-control").expect("valid source")
        } else {
            SourceId::trusted_core("dispatch-runtime").expect("valid source")
        };
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class,
            operation_key: op_key,
            ordering_key,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let bytes = cmd.payload_bytes();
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
        op_key_label: &str,
        cmd: DispatchCommand,
    ) -> Result<DispatchOutput, StorageError> {
        match self.submit(work_class, op_key_label, None, cmd) {
            SubmitOutcome::Committed { value, .. } => Ok(value),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => Err(error),
            SubmitOutcome::RejectedPreAdmission(err) => {
                Err(StorageError::TransactionFailed(format!("queue: {err}")))
            }
            SubmitOutcome::CancelledBeforeStart { .. } => Err(integration_err("cancelled")),
            SubmitOutcome::UncertainOutcome { .. } => Err(integration_err("uncertain_commit")),
        }
    }

    pub(crate) fn register_event(
        &self,
        ctx: TrustedContext,
        spec: OwnedEventSpec,
    ) -> Result<RegistrationOutcome, StorageError> {
        let label = format!("reg:{}:{}", spec.event_id, spec.now_ms);
        match self.submit_tx(
            WorkClass::DeliveryAssign,
            &label,
            DispatchCommand::Register { ctx, spec },
        )? {
            DispatchOutput::Registered(outcome) => Ok(outcome),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    /// Atomically runs `#106` admission + `#105` reserve/marker (or retry coverage) + `#107`
    /// `mark_attempt_tx` in one SQLCipher transaction, closes it, verifies the real
    /// `FinalFirstByteBarrier` strictly after `COMMIT`, and executes `transmit` at most once.
    ///
    /// For retries of an operation originally admitted with `request.retry = None`, keep
    /// `request.retry = None` (so the canonical `action_sha256` and `#105` material digest remain
    /// immutable) and pass the retry evidence in `retry_facts`.
    pub(crate) fn mark_and_deliver<F>(
        &self,
        ctx: TrustedContext,
        mark: OwnedMarkRequest,
        request: FinalAdmissionRequest,
        freshness: TrustFreshness,
        retry_facts: Option<OutboxRetryFacts>,
        declared_dedup_until_ms: Option<u64>,
        receiver_epoch_barrier_available: bool,
        transmit: F,
    ) -> RealDeliveryOutcome
    where
        F: FnOnce(&AttemptView<'_>) -> SendObservation,
    {
        if request.channel.profile_id != self.profile_id {
            return RealDeliveryOutcome::Denied(FinalDenyCode::OwnerOrChannelMismatch);
        }
        let now_ms = self.clock.now_ms();
        if let Err(code) =
            check_stop_and_deadline(&self.admission_gate, request.deadline_ms, now_ms)
        {
            return RealDeliveryOutcome::Denied(code);
        }
        if mark.now_ms > now_ms {
            return RealDeliveryOutcome::Denied(FinalDenyCode::DeadlineExpired);
        }
        let initial_grants = [request.grant_id.clone()];
        if let Err(code) = self.control_revocations.check(
            &initial_grants,
            &request.channel.owner.user_id,
            &request.binding_id,
        ) {
            return RealDeliveryOutcome::Denied(code);
        }
        let initial_pin = match verify_policy_locked(
            &self.policy_store,
            &request.expected_policy,
            None,
            None,
            &initial_grants,
            &request.action_id,
            request.channel.owner.peer_id.as_deref(),
            now_ms,
        ) {
            Ok(pin) => pin,
            Err(code) => return RealDeliveryOutcome::Denied(code),
        };
        // Resolve the HMAC key strictly outside the SQLCipher write transaction.
        let hmac_key = match self.hmac_resolver.resolve_hmac_key(&self.profile_id) {
            Ok(k) => k,
            Err(_) => return RealDeliveryOutcome::Denied(FinalDenyCode::HmacUnavailable),
        };
        let work_class =
            if request.retry.is_some() || retry_facts.is_some() || mark.expected_attempt > 0 {
                WorkClass::DeliveryAssign
            } else {
                WorkClass::NewCommand
            };
        let method_for_barrier = mark.method.clone();
        let authority_revision = mark.authority_revision;
        let expected_generation = mark.expected_generation;
        let expected_lease_expires = match mark.now_ms.checked_add(mark.lease_ms) {
            Some(v) => v,
            None => return RealDeliveryOutcome::Refused("time_overflow"),
        };
        let lease_token = self.cmd_seq.fetch_add(1, Ordering::Relaxed);
        let event_id_for_cleanup = mark.event_id.clone();
        let label = format!("mk:{}:{}", mark.event_id, mark.expected_attempt + 1);
        let ordering_key = OrderingKey::new(format!(
            "ev-{}",
            &to_lower_hex(&sha256_bytes(mark.event_id.as_bytes()))[..32]
        ))
        .ok();
        let submit = self.submit(
            work_class,
            &label,
            ordering_key,
            DispatchCommand::Mark {
                ctx,
                mark,
                lease_token,
                request: Box::new(request),
                freshness,
                hmac_key,
                initial_bundle_version: initial_pin.bundle_version,
                initial_revocation_epoch: initial_pin.revocation_epoch,
                retry_facts,
                declared_dedup_until_ms,
            },
        );
        let (attempt, committed) = match submit {
            SubmitOutcome::Committed {
                value:
                    DispatchOutput::Marked {
                        decision: AttemptDecision::Marked(attempt),
                        committed: Some(committed),
                    },
                ..
            } => (attempt, *committed),
            SubmitOutcome::Committed {
                value:
                    DispatchOutput::Marked {
                        decision: AttemptDecision::Refused(code),
                        ..
                    },
                ..
            } => return RealDeliveryOutcome::Refused(code),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => {
                self.lease_epoch_barrier
                    .remove_lease_by_token(&event_id_for_cleanup, lease_token);
                return RealDeliveryOutcome::Denied(decode_storage_error(error));
            }
            SubmitOutcome::UncertainOutcome { reason, .. } => {
                return RealDeliveryOutcome::UncertainBeforeSend { reason };
            }
            SubmitOutcome::RejectedPreAdmission(_) => {
                return RealDeliveryOutcome::Denied(FinalDenyCode::QueueRejected);
            }
            SubmitOutcome::CancelledBeforeStart { .. } => {
                return RealDeliveryOutcome::Denied(FinalDenyCode::CancelledBeforeStart);
            }
            SubmitOutcome::Committed { .. } => {
                return RealDeliveryOutcome::Denied(FinalDenyCode::StorageError);
            }
        };

        let lease_expires_ms = match attempt.dedup_until_ms {
            Some(until) => expected_lease_expires.min(until),
            None => expected_lease_expires,
        };
        let attempt_id = attempt.attempt_id.clone();
        let attempt_no = attempt.attempt_no;
        let reservation_id = attempt.reservation_id.clone();

        #[cfg(test)]
        if let Some(hook) = &self.post_commit_hook {
            hook();
        }

        let mut barrier = FinalFirstByteBarrier {
            committed,
            lease_expires_ms,
            expected_authority_revision: authority_revision,
            expected_generation,
            method: &method_for_barrier,
            receiver_epoch_barrier_available,
            lease_epoch_barrier: &self.lease_epoch_barrier,
            policy_store: &self.policy_store,
            admission_gate: &self.admission_gate,
            control_revocations: &self.control_revocations,
            clock: self.clock.as_ref(),
        };
        match deliver_marked_attempt(attempt, &mut barrier, transmit) {
            FirstByteDelivery::Denied(proof) => {
                let reason = proof.reason;
                RealDeliveryOutcome::BarrierDenied { proof, reason }
            }
            FirstByteDelivery::Observed(observation) => RealDeliveryOutcome::Observed {
                attempt_id,
                attempt_no,
                reservation_id,
                observation,
            },
        }
    }

    pub(crate) fn abort_confirmed_not_sent(
        &self,
        ctx: TrustedContext,
        method: String,
        operation_key: String,
        proof: NotSentProof,
        now_ms: u64,
    ) -> Result<AbortDecision, StorageError> {
        let label = format!("abt:{}:{now_ms}", proof.attempt_id);
        match self.submit_tx(
            WorkClass::Settlement,
            &label,
            DispatchCommand::Abort {
                ctx,
                method,
                operation_key,
                proof,
                now_ms,
            },
        )? {
            DispatchOutput::Aborted(decision) => Ok(decision),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn record_outcome(
        &self,
        ctx: TrustedContext,
        report: OwnedOutcomeReport,
        no_effect_evidence_id: Option<String>,
        now_ms: u64,
    ) -> Result<OutcomeDecision, StorageError> {
        let label = format!("out:{}:{now_ms}", report.attempt_id);
        match self.submit_tx(
            WorkClass::DeliveryAssign,
            &label,
            DispatchCommand::Outcome {
                ctx,
                report,
                no_effect_evidence_id,
                now_ms,
            },
        )? {
            DispatchOutput::Outcome(decision) => Ok(decision),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    /// Settles a trusted ACK on `WorkClass::Settlement` (even after authority revocation).
    /// On a `#105` budget dispute/overrun, the dispute lock, `dispatch_attempts.state = 'disputed'`,
    /// and `dispatch_events.state = 'manual_reconcile'` commit atomically in one transaction.
    pub(crate) fn settle_ack(
        &self,
        ctx: TrustedContext,
        ack: OwnedConfirmedAck,
        actual_usage: BudgetUsage,
        now_ms: u64,
    ) -> Result<AckDecision, StorageError> {
        let label = format!("ack:{}:{}:{now_ms}", ack.attempt_id, ack.confirmation_id);
        match self.submit_tx(
            WorkClass::Settlement,
            &label,
            DispatchCommand::Ack {
                ctx,
                ack,
                actual_usage,
                now_ms,
            },
        )? {
            DispatchOutput::Ack(decision) => Ok(decision),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn reconcile_no_effect(
        &self,
        ctx: TrustedContext,
        rec: OwnedNoEffectReconciliation,
        now_ms: u64,
    ) -> Result<ReconcileDecision, StorageError> {
        let label = format!("rec:{}:{}", rec.attempt_id, rec.reconciliation_id);
        match self.submit_tx(
            WorkClass::Settlement,
            &label,
            DispatchCommand::Reconcile { ctx, rec, now_ms },
        )? {
            DispatchOutput::Reconciled(decision) => Ok(decision),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn recover(
        &self,
        ctx: TrustedContext,
        now_ms: u64,
        limit: u32,
    ) -> Result<u32, StorageError> {
        let label = format!("rcv:{now_ms}:{limit}");
        match self.submit_tx(
            WorkClass::DeliveryAssign,
            &label,
            DispatchCommand::Recover { ctx, now_ms, limit },
        )? {
            DispatchOutput::Recovered(n) => Ok(n),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn advance_epoch(
        &self,
        ctx: TrustedContext,
        method: String,
        operation_key: String,
        event_id: String,
        expected_epoch: u64,
        new_epoch: u64,
        now_ms: u64,
    ) -> Result<EpochDecision, StorageError> {
        let label = format!("ep:{event_id}:{new_epoch}");
        match self.submit_tx(
            WorkClass::Control,
            &label,
            DispatchCommand::AdvanceEpoch {
                ctx,
                method,
                operation_key,
                event_id,
                expected_epoch,
                new_epoch,
                now_ms,
            },
        )? {
            DispatchOutput::Epoch(decision) => Ok(decision),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn advance_generation(
        &self,
        ctx: TrustedContext,
        expected_generation: u64,
        new_generation: u64,
        now_ms: u64,
    ) -> Result<EpochDecision, StorageError> {
        let label = format!("gen:{expected_generation}:{new_generation}");
        match self.submit_tx(
            WorkClass::Control,
            &label,
            DispatchCommand::AdvanceGeneration {
                ctx,
                expected_generation,
                new_generation,
                now_ms,
            },
        )? {
            DispatchOutput::Epoch(decision) => Ok(decision),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn revoke_grant(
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
        let label = format!("rvk-g:{}:{now_ms}", request.grant_id);
        match self.submit_tx(
            WorkClass::Control,
            &label,
            DispatchCommand::RevokeGrant {
                ctx,
                operation_key,
                authority,
                request,
                policy,
                now_ms,
            },
        )? {
            DispatchOutput::RevokedGrant(rev) => Ok(rev),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn revoke_binding(
        &self,
        ctx: TrustedContext,
        owner: OwnerContext,
        operation_key: OperationKey,
        binding_id: String,
        expected_version: u64,
        now_ms: u64,
    ) -> Result<DomainTrustCommandOutcome, StorageError> {
        let hmac_key = self.hmac_resolver.resolve_hmac_key(&self.profile_id)?;
        let label = format!("rvk-b:{binding_id}:{expected_version}");
        match self.submit_tx(
            WorkClass::Control,
            &label,
            DispatchCommand::RevokeBinding {
                ctx,
                owner,
                operation_key,
                binding_id,
                expected_version,
                hmac_key,
                now_ms,
            },
        )? {
            DispatchOutput::RevokedBinding(outcome) => Ok(outcome),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn set_authority(
        &self,
        owner_id: String,
        method: String,
        revision: u64,
        revoked: bool,
    ) -> Result<(), StorageError> {
        let label = format!("auth:{method}:{revision}:{revoked}");
        match self.submit_tx(
            WorkClass::Control,
            &label,
            DispatchCommand::SetAuthority {
                owner_id,
                method,
                revision,
                revoked,
            },
        )? {
            DispatchOutput::AuthorityUpdated => Ok(()),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn inspect_events(
        &self,
        ctx: TrustedContext,
        limit: u32,
    ) -> Result<Vec<EventStatus>, StorageError> {
        match self.submit_tx(
            WorkClass::Background,
            "inspect",
            DispatchCommand::Inspect { ctx, limit },
        )? {
            DispatchOutput::Events(events) => Ok(events),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn inspect_events_page(
        &self,
        ctx: TrustedContext,
        filter: EventFilter,
        after: Option<EventCursor>,
        limit: u32,
    ) -> Result<Vec<EventStatus>, StorageError> {
        match self.submit_tx(
            WorkClass::Background,
            "inspect-page",
            DispatchCommand::InspectPage {
                ctx,
                filter,
                after,
                limit,
            },
        )? {
            DispatchOutput::Events(events) => Ok(events),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn reservation_status(
        &self,
        lookup: OperationLookup,
    ) -> Result<Option<ReservationStatus>, StorageError> {
        let label = format!("bs:{}", lookup.operation_key);
        match self.submit_tx(
            WorkClass::Background,
            &label,
            DispatchCommand::BudgetStatus { lookup },
        )? {
            DispatchOutput::BudgetStatus(status) => Ok(status),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn account_balance(
        &self,
        account: BudgetAccountRef,
    ) -> Result<Option<BudgetAccountBalance>, StorageError> {
        let label = format!("ab:{}", account.account_id);
        match self.submit_tx(
            WorkClass::Background,
            &label,
            DispatchCommand::AccountBalance { account },
        )? {
            DispatchOutput::AccountBalance(bal) => Ok(bal),
            _ => Err(integration_err("unexpected_output")),
        }
    }

    pub(crate) fn shutdown_drain(self) -> Result<(), StorageError> {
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
