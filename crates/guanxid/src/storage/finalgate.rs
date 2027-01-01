//! Final transactional admission barrier before protected-data release (`#106`, `ADR-0009`).
//!
//! # Guarantees
//! - Runs all domain checks inside a single caller/writer-owned SQLCipher `IMMEDIATE` transaction:
//!   `atomic::verify_command_access` -> `budgets::binding_usage_excluding_self` ->
//!   `trust::verify_domain_binding_record` (HMAC + freshness + origin/method/path/budget/peer) ->
//!   `grants::admit_grant_action_with_domain` (real Cedar `#85` + full grant chain + root pins) ->
//!   `budgets::reserve_budget` (or `check_coverage` for an existing `Reserved` hold) ->
//!   active policy/revocation/stop/deadline check -> `budgets::mark_possible_send`.
//! - Never creates a second authorization/ledger engine and never modifies `guanxi-contract`.
//! - Never issues a [`SingleUsePermit`] before SQLCipher `COMMIT` succeeds or when commit outcome
//!   is unknown.
//! - Rejects automatic retry on `AlreadyMarked` (`PossibleSend`); `#107` delivery reconciliation
//!   is integrated separately.
//! - Re-checks `deadline_ms`, `AdmissionGate`, and `PolicyStore::with_active_snapshot_locked`
//!   (pure in-memory check, zero I/O or reentrancy) immediately before handing a non-cloneable
//!   single-use permit to the controlled executor.

// Internal `pub(crate)` admission entry points are tested here and wired by `#107`/`#109`;
// keeping them `pub(crate)` avoids expanding the public API of `guanxid`.
#[allow(dead_code)]
mod facts;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex};

use guanxi_contract::is_js_safe_u64;
use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultRef};

use crate::authorization::{
    constant_time_eq, sha256_bytes, to_lower_hex, AuditSink, CedarAuthorizer, OwnerContext,
    PolicyClock, PolicyStore,
};
use crate::storage::atomic::{verify_command_access, TrustedContext};
use crate::storage::budgets::{
    self, AccountKind, BudgetAccountRef, BudgetUsage, MarkPossibleSendRequest, OperationLookup,
    ReservationState, ReserveBudgetRequest, ReserveOutcome, SendDenyReason, SendOutcome,
};
use crate::storage::grants::{
    self, admit_grant_action_with_domain, PolicyBinding, RevokeGrantRequest, TrustedActionRequest,
    TrustedAuthority,
};
use crate::storage::restore::verify_admission_epoch_tx;
use crate::storage::trust::{
    self, DestinationTrustAccessRequest, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver,
    DomainTrustCommandAction, DomainTrustCommandOutcome, TrustAccessContext, TrustCommandEnvelope,
    TrustFreshness, TRUST_METHOD_USE,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OperationKey, OrderingKey, ProfileId, ProfileStorage,
    ProfileTxHandler, ProfileWriter, QueueError, SourceId, StorageError, StorageTx, SubmitOutcome,
    UncertaintyReason, WorkClass, WorkSpec, WriterCommand, WriterConfig, WriterHandle,
};

#[allow(unused_imports)]
pub(crate) use self::facts::{
    binding_allows_strict_path, build_trusted_budget_context, capture_preflight_snapshot,
    is_rfc3986_path_strict, usage_to_envelope, validate_request_facts, verify_preflight_snapshot,
    DispatchTargetKind, ExpectedOperationFacts, FinalAdmissionRequest, FinalDenyCode,
    OutboxRetryFacts, PreflightSnapshot, PreparedExecutorRequest, TrustedChannelFacts,
    ValidatedFacts,
};

const DENY_PREFIX: &str = "finalgate-deny:";
pub(crate) const CEDAR_DOMAIN_ACTION_ID: &str = "domain.send";
pub(crate) const CEDAR_EGRESS_SCOPE: &str = "egress";

/// Deterministic test-only fault injection points across the `#106` admission pipeline.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalAdmissionFaultPoint {
    BeforeHmacResolve,
    AfterVerifyAccess,
    AfterBindingUsage,
    AfterVerifyBinding,
    AfterCedarAdmit,
    AfterBudgetReserve,
    AfterPolicyRecheck,
    BeforeMarkPossibleSend,
    AfterMarkPossibleSend,
    BeforeCommit,
    AfterCommitBeforeDispatch,
}

#[cfg(test)]
pub(crate) type FinalAdmissionFaultHook =
    Arc<dyn Fn(FinalAdmissionFaultPoint) -> Result<(), FinalDenyCode> + Send + Sync>;

/// Exact immutable action parameters passed to the controlled executor upon single-use admission.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct VerifiedDispatchAction {
    pub operation_key: OperationKey,
    pub origin: String,
    pub method: String,
    pub path: String,
    pub operation_intent: String,
    pub body_sha256: String,
    pub sensitivity_class: DataSensitivityClass,
    pub egress_zone: EgressZone,
    pub required_trust: TrustLevel,
    pub effective_taint: TaintLevel,
    pub grant_id: String,
    pub grant_version: u64,
    pub binding_id: String,
    pub binding_version: u64,
    pub policy: PolicyBinding,
    pub revocation_epoch: u64,
    pub request_budget: BudgetEnvelope,
    pub vault_refs: Vec<VaultRef>,
    pub owner_user_id: String,
    pub profile_id: String,
    pub node_id: String,
    pub action_sha256: String,
    pub is_outbox_retry: bool,
    pub chain_sha256: [u8; 32],
}

/// Non-reproducible, non-cloneable single-use permit created only after `COMMIT`.
#[allow(dead_code)]
struct SingleUsePermit {
    action: VerifiedDispatchAction,
}

impl SingleUsePermit {
    fn execute_once<E: ControlledExecutor>(self, executor: &E) -> ExecutorOutcome {
        executor.dispatch(self.action)
    }
}

/// Result returned by a controlled local executor (no real network effect).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecutorOutcome {
    Delivered {
        confirmation_id: String,
        actual_usage: BudgetUsage,
    },
    ResponseLost,
}

/// Controlled receiver boundary used to verify exact admitted parameters without network I/O.
#[allow(dead_code)]
pub(crate) trait ControlledExecutor: Send + Sync {
    fn dispatch(&self, action: VerifiedDispatchAction) -> ExecutorOutcome;
}

/// Outcome of the end-to-end `#106` admission and single-use controlled dispatch pipeline.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FinalAdmissionOutcome {
    Delivered {
        operation_key: OperationKey,
        action: VerifiedDispatchAction,
        confirmation_id: String,
        actual_usage: BudgetUsage,
    },
    UncertainAfterSend {
        operation_key: OperationKey,
        action: VerifiedDispatchAction,
    },
    UncertainBeforeSend {
        operation_key: OperationKey,
        reason: UncertaintyReason,
    },
    Denied {
        operation_key: OperationKey,
        code: FinalDenyCode,
        post_commit_held: bool,
    },
}

/// Deadlines enforced consistently at reservation, pre-send, pre-COMMIT, and post-COMMIT.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdmissionDeadlines {
    request_deadline_ms: u64,
    budget_deadline_ms: u64,
    request_wall_time_ms: u64,
}

impl AdmissionDeadlines {
    pub(crate) fn budget_deadline_ms(self) -> u64 {
        self.budget_deadline_ms
    }

    pub(crate) fn with_budget_deadline_cap(mut self, cap_ms: u64) -> Result<Self, FinalDenyCode> {
        if !is_js_safe_u64(cap_ms) {
            return Err(FinalDenyCode::DeadlineExpired);
        }
        self.budget_deadline_ms = self.budget_deadline_ms.min(cap_ms);
        Ok(self)
    }

    pub(crate) fn check(self, now_ms: u64) -> Result<(), FinalDenyCode> {
        if !is_js_safe_u64(now_ms)
            || now_ms >= self.request_deadline_ms
            || now_ms >= self.budget_deadline_ms
        {
            return Err(FinalDenyCode::DeadlineExpired);
        }
        let op_end = now_ms
            .checked_add(self.request_wall_time_ms)
            .ok_or(FinalDenyCode::DeadlineExpired)?;
        if !is_js_safe_u64(op_end) || op_end > self.budget_deadline_ms {
            return Err(FinalDenyCode::DeadlineExpired);
        }
        Ok(())
    }
}

fn account_effective_deadline(
    wall_time_ms: u64,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> Result<u64, FinalDenyCode> {
    let wall_deadline = started_at_ms
        .checked_add(wall_time_ms)
        .ok_or(FinalDenyCode::DeadlineExpired)?;
    let deadline = match expires_at_ms {
        Some(expires) => wall_deadline.min(expires),
        None => wall_deadline,
    };
    if !is_js_safe_u64(deadline) {
        return Err(FinalDenyCode::DeadlineExpired);
    }
    Ok(deadline)
}

pub(crate) fn compute_admission_deadlines(
    request: &FinalAdmissionRequest,
    binding_deadline_ms: u64,
    stored_source_deadline_ms: u64,
    stored_grant_deadline_ms: u64,
    chain_limits: &[grants::GrantChainLimit],
) -> Result<AdmissionDeadlines, FinalDenyCode> {
    if !is_js_safe_u64(binding_deadline_ms)
        || !is_js_safe_u64(stored_source_deadline_ms)
        || !is_js_safe_u64(stored_grant_deadline_ms)
    {
        return Err(FinalDenyCode::DeadlineExpired);
    }
    let source_deadline_ms = account_effective_deadline(
        request.source.limit.max_wall_time_ms,
        request.source.started_at_ms,
        request.source.expires_at_ms,
    )?
    .min(stored_source_deadline_ms);
    let mut budget_deadline_ms = binding_deadline_ms
        .min(source_deadline_ms)
        .min(stored_grant_deadline_ms);
    for limit in chain_limits {
        let grant_deadline_ms = account_effective_deadline(
            limit.limit.max_wall_time_ms,
            limit.started_at_ms,
            limit.expires_at_ms,
        )?;
        budget_deadline_ms = budget_deadline_ms.min(grant_deadline_ms);
    }
    if let Some(retry) = &request.retry {
        let Some(retry_exp) = retry.budget_expires_at_ms else {
            return Err(FinalDenyCode::DeadlineExpired);
        };
        if !is_js_safe_u64(retry_exp) {
            return Err(FinalDenyCode::DeadlineExpired);
        }
        budget_deadline_ms = budget_deadline_ms.min(retry_exp);
    }
    Ok(AdmissionDeadlines {
        request_deadline_ms: request.deadline_ms,
        budget_deadline_ms,
        request_wall_time_ms: request.request_budget.max_wall_time_ms,
    })
}

/// Shared in-memory barrier updated inside `FinalGateTxHandler` as soon as a control grant or
/// binding revocation succeeds in SQLCipher (before `submit.wait()` returns `Ok`).
#[derive(Default)]
struct ControlRevocationState {
    revoked_grants: BTreeSet<String>,
    revoked_bindings: BTreeSet<(String, String)>,
}

#[derive(Default)]
pub(crate) struct ControlRevocationBarrier {
    state: Mutex<ControlRevocationState>,
}

impl ControlRevocationBarrier {
    pub(crate) fn record_grant(&self, grant_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.revoked_grants.insert(grant_id.to_owned());
    }

    pub(crate) fn record_binding(&self, owner_id: &str, binding_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .revoked_bindings
            .insert((owner_id.to_owned(), binding_id.to_owned()));
    }

    pub(crate) fn check(
        &self,
        grant_chain_ids: &[String],
        owner_id: &str,
        binding_id: &str,
    ) -> Result<(), FinalDenyCode> {
        let Ok(guard) = self.state.lock() else {
            return Err(FinalDenyCode::Revoked);
        };
        if grant_chain_ids
            .iter()
            .any(|gid| guard.revoked_grants.contains(gid))
        {
            return Err(FinalDenyCode::Revoked);
        }
        if guard
            .revoked_bindings
            .contains(&(owner_id.to_owned(), binding_id.to_owned()))
        {
            return Err(FinalDenyCode::Revoked);
        }
        Ok(())
    }
}

/// Verified transaction output before `COMMIT`; converted to [`SingleUsePermit`] only after
/// durable commit confirmation.
pub(crate) struct CommittedAdmission {
    action: VerifiedDispatchAction,
    deadlines: AdmissionDeadlines,
    last_checked_now_ms: u64,
    bundle_version: String,
    action_id: String,
    grant_chain_ids: Vec<String>,
}

impl CommittedAdmission {
    pub(crate) fn new_verified(
        action: VerifiedDispatchAction,
        deadlines: AdmissionDeadlines,
        last_checked_now_ms: u64,
        bundle_version: String,
        action_id: String,
        grant_chain_ids: Vec<String>,
    ) -> Self {
        Self {
            action,
            deadlines,
            last_checked_now_ms,
            bundle_version,
            action_id,
            grant_chain_ids,
        }
    }

    pub(crate) fn action(&self) -> &VerifiedDispatchAction {
        &self.action
    }

    pub(crate) fn last_checked_now_ms(&self) -> u64 {
        self.last_checked_now_ms
    }
}

impl fmt::Debug for CommittedAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedAdmission")
            .field("request_deadline_ms", &self.deadlines.request_deadline_ms)
            .field("budget_deadline_ms", &self.deadlines.budget_deadline_ms)
            .field("policy_generation", &self.action.policy.generation)
            .finish()
    }
}

#[derive(Debug)]
pub(crate) struct ActivePolicyPin {
    pub(crate) bundle_version: String,
    pub(crate) revocation_epoch: u64,
}

/// Checks active policy generation, digest, version, epoch, freshness, and revocations under
/// `PolicyStore`'s internal lock without I/O or reentrancy.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_policy_locked(
    policy_store: &PolicyStore,
    expected_policy: &PolicyBinding,
    expected_bundle_version: Option<&str>,
    expected_revocation_epoch: Option<u64>,
    grant_chain_ids: &[String],
    action_id: &str,
    peer_id: Option<&str>,
    now_ms: u64,
) -> Result<ActivePolicyPin, FinalDenyCode> {
    let inner = policy_store
        .with_active_snapshot_locked(CEDAR_EGRESS_SCOPE, now_ms, |snap| {
            if snap.generation.generation != expected_policy.generation
                || !constant_time_eq(
                    snap.generation.bundle_sha256.as_bytes(),
                    expected_policy.bundle_sha256.as_bytes(),
                )
            {
                return Err(FinalDenyCode::PolicyMismatchOrFault);
            }
            if let Some(expected_ver) = expected_bundle_version {
                if snap.generation.bundle_version != expected_ver {
                    return Err(FinalDenyCode::PolicyMismatchOrFault);
                }
            }
            if let Some(expected_epoch) = expected_revocation_epoch {
                if snap.revocations.revocation_epoch != expected_epoch {
                    return Err(FinalDenyCode::Revoked);
                }
            }
            let bundle_ver = snap.generation.bundle_version.as_str();
            if snap.revocations.is_request_revoked(
                bundle_ver,
                Some(CEDAR_EGRESS_SCOPE),
                None,
                peer_id,
                action_id,
            ) || snap.revocations.is_request_revoked(
                bundle_ver,
                Some(CEDAR_EGRESS_SCOPE),
                None,
                peer_id,
                CEDAR_DOMAIN_ACTION_ID,
            ) {
                return Err(FinalDenyCode::Revoked);
            }
            for gid in grant_chain_ids {
                if snap.revocations.is_request_revoked(
                    bundle_ver,
                    Some(CEDAR_EGRESS_SCOPE),
                    Some(gid.as_str()),
                    peer_id,
                    CEDAR_DOMAIN_ACTION_ID,
                ) {
                    return Err(FinalDenyCode::Revoked);
                }
            }
            Ok(ActivePolicyPin {
                bundle_version: snap.generation.bundle_version.clone(),
                revocation_epoch: snap.revocations.revocation_epoch,
            })
        })
        .map_err(|_| FinalDenyCode::PolicyMismatchOrFault)?;
    inner
}

pub(crate) fn check_stop_and_deadline(
    admission_gate: &AdmissionGate,
    deadline_ms: u64,
    now_ms: u64,
) -> Result<(), FinalDenyCode> {
    if !admission_gate.is_open() || !admission_gate.snapshot().is_open {
        return Err(FinalDenyCode::Stopped);
    }
    if now_ms >= deadline_ms {
        return Err(FinalDenyCode::DeadlineExpired);
    }
    Ok(())
}

pub(crate) fn check_stop_and_deadlines(
    admission_gate: &AdmissionGate,
    deadlines: AdmissionDeadlines,
    now_ms: u64,
) -> Result<(), FinalDenyCode> {
    if !admission_gate.is_open() || !admission_gate.snapshot().is_open {
        return Err(FinalDenyCode::Stopped);
    }
    deadlines.check(now_ms)
}

/// Verifies a committed admission strictly after SQLCipher `COMMIT` and before any external byte.
pub(crate) fn verify_committed_before_first_byte(
    committed: &CommittedAdmission,
    policy_store: &PolicyStore,
    admission_gate: &AdmissionGate,
    control_revocations: &ControlRevocationBarrier,
    post_now_ms: u64,
) -> Result<(), FinalDenyCode> {
    if post_now_ms < committed.last_checked_now_ms {
        return Err(FinalDenyCode::DeadlineExpired);
    }
    check_stop_and_deadlines(admission_gate, committed.deadlines, post_now_ms)?;
    control_revocations.check(
        &committed.grant_chain_ids,
        &committed.action.owner_user_id,
        &committed.action.binding_id,
    )?;
    verify_policy_locked(
        policy_store,
        &committed.action.policy,
        Some(committed.bundle_version.as_str()),
        Some(committed.action.revocation_epoch),
        &committed.grant_chain_ids,
        &committed.action_id,
        None,
        post_now_ms,
    )?;
    Ok(())
}

/// Runs the complete `#106` final admission barrier inside one caller-owned SQLCipher `StorageTx`.
///
/// Reuses `atomic::verify_command_access`, `budgets::binding_usage_excluding_self`,
/// `trust::verify_domain_binding_record`, `grants::admit_grant_action_with_domain`,
/// `budgets::reserve_budget`, `budgets::check_coverage`, and `budgets::mark_possible_send`.
/// Returns `Err` on every rejection so the caller's transaction rolls back completely without
/// partial state or send markers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_in_tx(
    tx: &mut StorageTx<'_>,
    policy_store: &PolicyStore,
    authorizer: &Arc<CedarAuthorizer>,
    admission_gate: &AdmissionGate,
    clock: &dyn PolicyClock,
    hmac_key: &DestinationTrustHmacKey,
    request: &FinalAdmissionRequest,
    freshness: TrustFreshness,
    initial_pin: Option<(&str, u64)>,
    #[cfg(test)] fault_hook: Option<&FinalAdmissionFaultHook>,
) -> Result<CommittedAdmission, StorageError> {
    let now_ms = clock.now_ms();
    check_stop_and_deadline(admission_gate, request.deadline_ms, now_ms).map_err(deny_err)?;
    let validated = validate_request_facts(request, now_ms).map_err(deny_err)?;

    let initial_grants = [request.grant_id.clone()];
    let pre_pin = verify_policy_locked(
        policy_store,
        &request.expected_policy,
        initial_pin.map(|(v, _)| v),
        initial_pin.map(|(_, e)| e),
        &initial_grants,
        &request.action_id,
        request.channel.owner.peer_id.as_deref(),
        now_ms,
    )
    .map_err(deny_err)?;
    if let Some(preflight) = &request.preflight {
        verify_preflight_snapshot(preflight, request, &validated, pre_pin.revocation_epoch)
            .map_err(deny_err)?;
    }

    // 1. Verify profile file binding, atomic schema, and current authority revision/revocation.
    let trust_ctx = TrustedContext::new(
        request.channel.owner.user_id.clone(),
        request.channel.profile_id.clone(),
        request.authority_revision,
    )
    .map_err(|_| deny_err(FinalDenyCode::OwnerOrChannelMismatch))?;
    let _meta = verify_command_access(tx, &trust_ctx, TRUST_METHOD_USE)?;
    verify_admission_epoch_tx(tx, &trust_ctx, None)?;
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterVerifyAccess)?;

    // 2. Read cumulative binding usage excluding only this operation's own active hold.
    budgets::ensure_budget_schema(tx, request.channel.profile_id.as_str())?;
    let lookup = OperationLookup {
        owner_id: request.channel.owner.user_id.clone(),
        profile_id: request.channel.profile_id.as_str().to_owned(),
        method: TRUST_METHOD_USE.to_owned(),
        operation_key: request.operation_key.as_str().to_owned(),
    };
    let binding_usage_before =
        budgets::binding_usage_excluding_self(tx, &lookup, &request.binding_id)?;
    let cumulative_spent = usage_to_envelope(binding_usage_before).map_err(deny_err)?;
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterBindingUsage)?;

    // 3. Verify HMAC, freshness, exact version, policy digest, origin/method/path, budget, and peer.
    let trust_access = TrustAccessContext {
        ctx: &trust_ctx,
        owner: &request.channel.owner,
        profile_id: &request.channel.profile_id,
    };
    let trust_req = DestinationTrustAccessRequest {
        binding_id: request.binding_id.clone(),
        expected_version: request.expected_binding_version,
        dispatch: validated.dispatch.clone(),
        effective_taint: validated.effective_taint,
        cumulative_spent,
        active_policy_sha256: request.expected_policy.bundle_sha256.clone(),
        now_ms,
    };
    let binding_rec =
        trust::verify_domain_binding_record(tx, &trust_access, hmac_key, &trust_req, freshness)?;
    if !binding_allows_strict_path(&binding_rec.binding, &request.prepared.path) {
        return Err(deny_err(FinalDenyCode::InvalidPath));
    }
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterVerifyBinding)?;

    // 4. Verify full grant chain, root pins, constraints, and real Cedar #85 decision.
    let grant_action = TrustedActionRequest {
        binding: request.channel.actor.clone(),
        membership_revision: request.channel.owner.membership_revision,
        grant_id: request.grant_id.clone(),
        grant_version: request.expected_grant_version,
        action_id: request.action_id.clone(),
        action_class: ActionClass::ExternalWrite,
        required_trust: request.expected.required_trust,
        target_resource: validated.target_resource.clone(),
        trusted_target_path: None,
        trusted_worktree_root: None,
        file_intent: None,
        egress_zone: EgressZone::AllowlistedExternal,
        taint_level: validated.effective_taint,
        web_tainted: request.expected.web_tainted
            || validated.effective_taint != TaintLevel::CleanUserIntent,
        sensitivity_class: Some(validated.sensitivity_class),
        target_origin: Some(validated.dispatch.target_origin.clone()),
        vault_refs: request.prepared.vault_refs.clone(),
        is_owner_local: request.channel.owner.is_owner_local,
        peer_id: request.channel.owner.peer_id.clone(),
        requested_budget: Some(request.request_budget),
        action_sha256: validated.action_sha256.clone(),
    };
    let admitted = admit_grant_action_with_domain(
        tx,
        authorizer,
        &grant_action,
        &request.expected_policy,
        now_ms,
        Some((&binding_rec, &validated.dispatch)),
    )?;
    if admitted.grant_id() != request.grant_id
        || admitted.grant_version() != request.expected_grant_version
        || admitted.policy() != &request.expected_policy
        || admitted.effective_taint() != TaintLevel::CleanUserIntent
        || admitted.egress_zone() != EgressZone::AllowlistedExternal
        || admitted.action_sha256() != validated.action_sha256
    {
        return Err(deny_err(FinalDenyCode::GrantDenied));
    }
    let grant_chain_ids: Vec<String> = admitted
        .chain_limits()
        .iter()
        .map(|limit| limit.grant_id.clone())
        .collect();
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterCedarAdmit)?;

    // 5. Bind TrustedBudgetContext to the admitted #104 grant chain via budgets::bind_admitted_grant.
    let budget_ctx =
        build_trusted_budget_context(request, &binding_rec.binding, &admitted).map_err(deny_err)?;

    // 6. Reserve across source, every ancestor grant, and binding; never auto-retry AlreadyMarked.
    let reserve_outcome = budgets::reserve_budget(
        tx,
        &ReserveBudgetRequest {
            context: budget_ctx.clone(),
            now_ms,
        },
    )?;
    match reserve_outcome {
        ReserveOutcome::Reserved(status) if status.state == ReservationState::Reserved => {}
        ReserveOutcome::Replay(status) => match status.state {
            ReservationState::Reserved => {}
            ReservationState::PossibleSend => {
                return Err(deny_err(FinalDenyCode::AlreadyMarkedReconciliationRequired));
            }
            ReservationState::Settled
            | ReservationState::Cancelled
            | ReservationState::Disputed => {
                return Err(deny_err(FinalDenyCode::ReservationNotActive));
            }
        },
        ReserveOutcome::Reserved(_) => return Err(deny_err(FinalDenyCode::ReservationNotActive)),
    }

    // 7. Verify active coverage and reconcile self-excluded binding usage & binding deadline.
    let coverage = budgets::check_coverage(
        tx,
        &MarkPossibleSendRequest {
            context: budget_ctx.clone(),
            now_ms,
        },
    )?;
    if coverage.state != ReservationState::Reserved {
        return Err(deny_err(FinalDenyCode::ReservationNotActive));
    }
    if coverage.binding_usage_excluding_self != Some(binding_usage_before) {
        return Err(deny_err(FinalDenyCode::BudgetMismatch));
    }
    let Some(binding_deadline_ms) = coverage.binding_deadline_ms else {
        return Err(deny_err(FinalDenyCode::BudgetMismatch));
    };
    let profile_id = request.channel.profile_id.as_str();
    let stored_source_deadline_ms = budgets::account_balance(
        tx,
        profile_id,
        &BudgetAccountRef {
            kind: AccountKind::Source,
            account_id: request.source.source_id.clone(),
        },
    )?
    .ok_or_else(|| deny_err(FinalDenyCode::BudgetMismatch))?
    .wall_deadline_ms;
    let mut stored_grant_deadline_ms: Option<u64> = None;
    for limit in admitted.chain_limits() {
        let bal = budgets::account_balance(
            tx,
            profile_id,
            &BudgetAccountRef {
                kind: AccountKind::Grant,
                account_id: limit.grant_id.clone(),
            },
        )?
        .ok_or_else(|| deny_err(FinalDenyCode::BudgetMismatch))?;
        stored_grant_deadline_ms = Some(match stored_grant_deadline_ms {
            Some(cur) => cur.min(bal.wall_deadline_ms),
            None => bal.wall_deadline_ms,
        });
    }
    let stored_grant_deadline_ms =
        stored_grant_deadline_ms.ok_or_else(|| deny_err(FinalDenyCode::BudgetMismatch))?;
    let deadlines = compute_admission_deadlines(
        request,
        binding_deadline_ms,
        stored_source_deadline_ms,
        stored_grant_deadline_ms,
        admitted.chain_limits(),
    )
    .map_err(deny_err)?;
    deadlines.check(now_ms).map_err(deny_err)?;
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterBudgetReserve)?;

    // 8. Re-check deadline, stop flag, active policy version, and revocations before send marker.
    let pre_mark_now = clock.now_ms();
    if pre_mark_now < now_ms {
        return Err(deny_err(FinalDenyCode::DeadlineExpired));
    }
    check_stop_and_deadlines(admission_gate, deadlines, pre_mark_now).map_err(deny_err)?;
    let verified_pin = verify_policy_locked(
        policy_store,
        &request.expected_policy,
        Some(pre_pin.bundle_version.as_str()),
        Some(pre_pin.revocation_epoch),
        &grant_chain_ids,
        &request.action_id,
        request.channel.owner.peer_id.as_deref(),
        pre_mark_now,
    )
    .map_err(deny_err)?;
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterPolicyRecheck)?;

    // 9. Persist possible-send marker atomically in this same transaction (no AlreadyMarked retry).
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::BeforeMarkPossibleSend)?;
    match budgets::mark_possible_send(
        tx,
        &MarkPossibleSendRequest {
            context: budget_ctx,
            now_ms: pre_mark_now,
        },
    )? {
        SendOutcome::Marked => {}
        SendOutcome::AlreadyMarked => {
            return Err(deny_err(FinalDenyCode::AlreadyMarkedReconciliationRequired));
        }
        SendOutcome::Denied(reason) => return Err(deny_err(map_send_deny(reason))),
    }
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::AfterMarkPossibleSend)?;

    // 10. Final in-tx stop/deadline/policy/revocation recheck strictly before returning for COMMIT.
    let before_commit_now = clock.now_ms();
    if before_commit_now < pre_mark_now {
        return Err(deny_err(FinalDenyCode::DeadlineExpired));
    }
    check_stop_and_deadlines(admission_gate, deadlines, before_commit_now).map_err(deny_err)?;
    let _final_pin = verify_policy_locked(
        policy_store,
        &request.expected_policy,
        Some(verified_pin.bundle_version.as_str()),
        Some(verified_pin.revocation_epoch),
        &grant_chain_ids,
        &request.action_id,
        request.channel.owner.peer_id.as_deref(),
        before_commit_now,
    )
    .map_err(deny_err)?;
    #[cfg(test)]
    hit_fault(fault_hook, FinalAdmissionFaultPoint::BeforeCommit)?;

    let action = VerifiedDispatchAction {
        operation_key: request.operation_key.clone(),
        origin: request.prepared.origin.clone(),
        method: request.prepared.method.clone(),
        path: request.prepared.path.clone(),
        operation_intent: request.prepared.operation_intent.clone(),
        body_sha256: request.prepared.body_sha256.clone(),
        sensitivity_class: validated.sensitivity_class,
        egress_zone: EgressZone::AllowlistedExternal,
        required_trust: request.expected.required_trust,
        effective_taint: validated.effective_taint,
        grant_id: admitted.grant_id().to_owned(),
        grant_version: admitted.grant_version(),
        binding_id: binding_rec.binding.binding_id,
        binding_version: request.expected_binding_version,
        policy: admitted.policy().clone(),
        revocation_epoch: verified_pin.revocation_epoch,
        request_budget: request.request_budget,
        vault_refs: request.prepared.vault_refs.clone(),
        owner_user_id: request.channel.owner.user_id.clone(),
        profile_id: request.channel.profile_id.as_str().to_owned(),
        node_id: request.channel.node_id.clone(),
        action_sha256: admitted.action_sha256().to_owned(),
        is_outbox_retry: request.retry.is_some(),
        chain_sha256: admitted.chain_sha256(),
    };

    Ok(CommittedAdmission {
        action,
        deadlines,
        last_checked_now_ms: before_commit_now,
        bundle_version: verified_pin.bundle_version,
        action_id: request.action_id.clone(),
        grant_chain_ids,
    })
}

enum FinalGateCommand {
    Admit {
        request: Box<FinalAdmissionRequest>,
        freshness: TrustFreshness,
        hmac_key: DestinationTrustHmacKey,
        initial_bundle_version: String,
        initial_revocation_epoch: u64,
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
}

impl WriterCommand for FinalGateCommand {
    fn payload_bytes(&self) -> usize {
        match self {
            Self::Admit { request, .. } => request
                .prepared
                .origin
                .len()
                .saturating_add(request.prepared.path.len())
                .saturating_add(request.prepared.operation_intent.len())
                .saturating_add(request.operation_key.as_str().len())
                .saturating_add(128),
            Self::RevokeGrant { request, .. } => request
                .grant_id
                .len()
                .saturating_add(request.reason_code.len()),
            Self::RevokeBinding {
                binding_id,
                operation_key,
                ..
            } => binding_id
                .len()
                .saturating_add(operation_key.as_str().len()),
        }
    }
}

enum FinalGateOutput {
    Admitted(Box<CommittedAdmission>),
    RevokedGrant(grants::GrantCommandReceipt<grants::GrantRevocation>),
    RevokedBinding(DomainTrustCommandOutcome),
}

struct FinalGateTxHandler {
    policy_store: Arc<PolicyStore>,
    control_revocations: Arc<ControlRevocationBarrier>,
    authorizer: Arc<CedarAuthorizer>,
    admission_gate: AdmissionGate,
    clock: Arc<dyn PolicyClock>,
    #[cfg(test)]
    fault_hook: Option<FinalAdmissionFaultHook>,
}

impl ProfileTxHandler for FinalGateTxHandler {
    type Command = FinalGateCommand;
    type Output = FinalGateOutput;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: FinalGateCommand,
    ) -> Result<FinalGateOutput, StorageError> {
        match cmd {
            FinalGateCommand::Admit {
                request,
                freshness,
                hmac_key,
                initial_bundle_version,
                initial_revocation_epoch,
            } => {
                let initial_grants = [request.grant_id.clone()];
                self.control_revocations
                    .check(
                        &initial_grants,
                        &request.channel.owner.user_id,
                        &request.binding_id,
                    )
                    .map_err(deny_err)?;
                let committed = admit_in_tx(
                    tx,
                    &self.policy_store,
                    &self.authorizer,
                    &self.admission_gate,
                    self.clock.as_ref(),
                    &hmac_key,
                    &request,
                    freshness,
                    Some((initial_bundle_version.as_str(), initial_revocation_epoch)),
                    #[cfg(test)]
                    self.fault_hook.as_ref(),
                )?;
                Ok(FinalGateOutput::Admitted(Box::new(committed)))
            }
            FinalGateCommand::RevokeGrant {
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
                Ok(FinalGateOutput::RevokedGrant(rev))
            }
            FinalGateCommand::RevokeBinding {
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
                Ok(FinalGateOutput::RevokedBinding(outcome))
            }
        }
    }
}

/// Single-owner final admission service serialized over [`ProfileWriter`] and SQLCipher.
#[allow(dead_code)]
pub(crate) struct FinalAdmissionService {
    writer: Mutex<Option<ProfileWriter<FinalGateCommand, FinalGateOutput>>>,
    handle: WriterHandle<FinalGateCommand, FinalGateOutput>,
    profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    control_revocations: Arc<ControlRevocationBarrier>,
    admission_gate: AdmissionGate,
    hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
    clock: Arc<dyn PolicyClock>,
    #[cfg(test)]
    fault_hook: Option<FinalAdmissionFaultHook>,
}

#[allow(dead_code)]
impl FinalAdmissionService {
    /// Starts the service on a single encrypted profile with guaranteed shared `PolicyStore`
    /// between `CedarAuthorizer` and the locked post-commit admission barrier.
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
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_fault_hook(
        storage: ProfileStorage,
        admission_gate: AdmissionGate,
        writer_config: WriterConfig,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
        clock: Arc<dyn PolicyClock>,
        fault_hook: Option<FinalAdmissionFaultHook>,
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
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        storage: ProfileStorage,
        admission_gate: AdmissionGate,
        writer_config: WriterConfig,
        policy_store: Arc<PolicyStore>,
        audit_sink: Arc<dyn AuditSink>,
        hmac_resolver: Arc<dyn DestinationTrustHmacKeyResolver + Send + Sync>,
        clock: Arc<dyn PolicyClock>,
        #[cfg(test)] fault_hook: Option<FinalAdmissionFaultHook>,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        let control_revocations = Arc::new(ControlRevocationBarrier::default());
        let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&policy_store), audit_sink));
        let handler = FinalGateTxHandler {
            policy_store: Arc::clone(&policy_store),
            control_revocations: Arc::clone(&control_revocations),
            authorizer,
            admission_gate: admission_gate.clone(),
            clock: Arc::clone(&clock),
            #[cfg(test)]
            fault_hook: fault_hook.clone(),
        };
        let writer = ProfileWriter::spawn(storage, handler, admission_gate.clone(), writer_config)
            .map_err(|err| match err {
                QueueError::InvalidConfig(msg) => StorageError::InvalidConfig(msg),
                other => StorageError::Io(format!("finalgate writer start failed: {other}")),
            })?;
        let handle = writer.handle();
        Ok(Self {
            writer: Mutex::new(Some(writer)),
            handle,
            profile_id,
            policy_store,
            control_revocations,
            admission_gate,
            hmac_resolver,
            clock,
            #[cfg(test)]
            fault_hook,
        })
    }

    fn verify_post_commit(
        &self,
        committed: &CommittedAdmission,
        post_now_ms: u64,
    ) -> Result<(), FinalDenyCode> {
        verify_committed_before_first_byte(
            committed,
            &self.policy_store,
            &self.admission_gate,
            &self.control_revocations,
            post_now_ms,
        )
    }

    /// Runs the full `#106` pre-tx, single-transaction, and post-COMMIT dispatch barrier.
    pub(crate) fn admit_and_dispatch<E: ControlledExecutor>(
        &self,
        request: FinalAdmissionRequest,
        freshness: TrustFreshness,
        executor: &E,
    ) -> FinalAdmissionOutcome {
        let op_key = request.operation_key.clone();
        let deny = |code: FinalDenyCode| FinalAdmissionOutcome::Denied {
            operation_key: op_key.clone(),
            code,
            post_commit_held: false,
        };

        if request.channel.profile_id != self.profile_id {
            return deny(FinalDenyCode::OwnerOrChannelMismatch);
        }
        let now_ms = self.clock.now_ms();
        if let Err(code) =
            check_stop_and_deadline(&self.admission_gate, request.deadline_ms, now_ms)
        {
            return deny(code);
        }
        let validated = match validate_request_facts(&request, now_ms) {
            Ok(v) => v,
            Err(code) => return deny(code),
        };
        let initial_grants = [request.grant_id.clone()];
        if let Err(code) = self.control_revocations.check(
            &initial_grants,
            &request.channel.owner.user_id,
            &request.binding_id,
        ) {
            return deny(code);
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
            Err(code) => return deny(code),
        };
        if let Some(preflight) = &request.preflight {
            if let Err(code) = verify_preflight_snapshot(
                preflight,
                &request,
                &validated,
                initial_pin.revocation_epoch,
            ) {
                return deny(code);
            }
        }

        #[cfg(test)]
        if let Err(code) = hit_fault(
            self.fault_hook.as_ref(),
            FinalAdmissionFaultPoint::BeforeHmacResolve,
        )
        .map_err(decode_storage_error)
        {
            return deny(code);
        }

        // Resolve the separate HMAC key strictly outside the SQLCipher write transaction.
        let hmac_key = match self.hmac_resolver.resolve_hmac_key(&self.profile_id) {
            Ok(k) => k,
            Err(_) => return deny(FinalDenyCode::HmacUnavailable),
        };

        let work_class = if request.retry.is_some() {
            WorkClass::DeliveryAssign
        } else {
            WorkClass::NewCommand
        };
        let source_id = match SourceId::peer("finalgate-dispatch") {
            Ok(s) => s,
            Err(_) => return deny(FinalDenyCode::QueueRejected),
        };
        let ordering_digest = to_lower_hex(&sha256_bytes(request.binding_id.as_bytes()));
        let ordering_key = match OrderingKey::new(format!("bnd-{}", &ordering_digest[..32])) {
            Ok(k) => Some(k),
            Err(_) => return deny(FinalDenyCode::MissingRequiredFact),
        };
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class,
            operation_key: op_key.clone(),
            ordering_key,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let cmd = FinalGateCommand::Admit {
            request: Box::new(request),
            freshness,
            hmac_key,
            initial_bundle_version: initial_pin.bundle_version,
            initial_revocation_epoch: initial_pin.revocation_epoch,
        };
        let payload_bytes = cmd.payload_bytes();
        let permit = match self.handle.try_reserve(spec, payload_bytes) {
            Ok(p) => p,
            Err(_) => return deny(FinalDenyCode::QueueRejected),
        };
        let submit = match self.handle.submit_reserved(permit, cmd) {
            Ok(s) => s,
            Err(_) => return deny(FinalDenyCode::QueueRejected),
        };

        let committed = match submit.wait() {
            SubmitOutcome::Committed {
                value: FinalGateOutput::Admitted(committed),
                ..
            } => *committed,
            SubmitOutcome::Committed { .. } => return deny(FinalDenyCode::StorageError),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => {
                return deny(decode_storage_error(error));
            }
            SubmitOutcome::UncertainOutcome { reason, .. } => {
                return FinalAdmissionOutcome::UncertainBeforeSend {
                    operation_key: op_key,
                    reason,
                };
            }
            SubmitOutcome::RejectedPreAdmission(_) => return deny(FinalDenyCode::QueueRejected),
            SubmitOutcome::CancelledBeforeStart { .. } => {
                return deny(FinalDenyCode::CancelledBeforeStart);
            }
        };

        // Post-COMMIT uncertainty fault simulation (0 executor calls, PossibleSend stays held).
        #[cfg(test)]
        if hit_fault(
            self.fault_hook.as_ref(),
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
        )
        .is_err()
        {
            return FinalAdmissionOutcome::UncertainBeforeSend {
                operation_key: op_key,
                reason: UncertaintyReason::FailedDuringCommit,
            };
        }

        // Strict post-COMMIT, pre-dispatch ordering check against stop, deadline, and revocation.
        let post_now_ms = self.clock.now_ms();
        if let Err(code) = self.verify_post_commit(&committed, post_now_ms) {
            return FinalAdmissionOutcome::Denied {
                operation_key: op_key,
                code,
                post_commit_held: true,
            };
        }

        let single_use = SingleUsePermit {
            action: committed.action.clone(),
        };
        match single_use.execute_once(executor) {
            ExecutorOutcome::Delivered {
                confirmation_id,
                actual_usage,
            } => FinalAdmissionOutcome::Delivered {
                operation_key: op_key,
                action: committed.action,
                confirmation_id,
                actual_usage,
            },
            ExecutorOutcome::ResponseLost => FinalAdmissionOutcome::UncertainAfterSend {
                operation_key: op_key,
                action: committed.action,
            },
        }
    }

    /// Submits an atomic grant revocation on the dedicated `WorkClass::Control` reserve so
    /// revocations remain ordered ahead of queued admissions and persist receipt/audit/outbox
    /// together via [`grants::revoke_grant_with_context`].
    pub(crate) fn submit_control_revoke_grant(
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
        let source_id = SourceId::trusted_core("finalgate-control")
            .map_err(|_| StorageError::InvalidConfig("invalid control source"))?;
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class: WorkClass::Control,
            operation_key: operation_key.clone(),
            ordering_key: None,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let cmd = FinalGateCommand::RevokeGrant {
            ctx,
            operation_key,
            authority,
            request,
            policy,
            now_ms,
        };
        let bytes = cmd.payload_bytes();
        let permit = self
            .handle
            .try_reserve(spec, bytes)
            .map_err(|_| StorageError::TransactionFailed("control reserve rejected".to_owned()))?;
        let submit = self
            .handle
            .submit_reserved(permit, cmd)
            .map_err(|_| StorageError::TransactionFailed("control submit rejected".to_owned()))?;
        match submit.wait() {
            SubmitOutcome::Committed {
                value: FinalGateOutput::RevokedGrant(rev),
                ..
            } => Ok(rev),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => Err(error),
            _ => Err(StorageError::TransactionFailed(
                "control grant revoke failed or uncertain".to_owned(),
            )),
        }
    }

    /// Submits a domain-binding revocation on the dedicated `WorkClass::Control` reserve with
    /// the separate HMAC key resolved outside the transaction.
    pub(crate) fn submit_control_revoke_binding(
        &self,
        ctx: TrustedContext,
        owner: OwnerContext,
        operation_key: OperationKey,
        binding_id: String,
        expected_version: u64,
        now_ms: u64,
    ) -> Result<DomainTrustCommandOutcome, StorageError> {
        let hmac_key = self.hmac_resolver.resolve_hmac_key(&self.profile_id)?;
        let source_id = SourceId::trusted_core("finalgate-control")
            .map_err(|_| StorageError::InvalidConfig("invalid control source"))?;
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class: WorkClass::Control,
            operation_key: operation_key.clone(),
            ordering_key: None,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let cmd = FinalGateCommand::RevokeBinding {
            ctx,
            owner,
            operation_key,
            binding_id,
            expected_version,
            hmac_key,
            now_ms,
        };
        let bytes = cmd.payload_bytes();
        let permit = self
            .handle
            .try_reserve(spec, bytes)
            .map_err(|_| StorageError::TransactionFailed("control reserve rejected".to_owned()))?;
        let submit = self
            .handle
            .submit_reserved(permit, cmd)
            .map_err(|_| StorageError::TransactionFailed("control submit rejected".to_owned()))?;
        match submit.wait() {
            SubmitOutcome::Committed {
                value: FinalGateOutput::RevokedBinding(outcome),
                ..
            } => Ok(outcome),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => Err(error),
            _ => Err(StorageError::TransactionFailed(
                "control binding revoke failed or uncertain".to_owned(),
            )),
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

#[cfg(test)]
fn hit_fault(
    hook: Option<&FinalAdmissionFaultHook>,
    point: FinalAdmissionFaultPoint,
) -> Result<(), StorageError> {
    if let Some(f) = hook {
        f(point).map_err(deny_err)?;
    }
    Ok(())
}

pub(crate) fn deny_err(code: FinalDenyCode) -> StorageError {
    StorageError::TransactionFailed(format!("{DENY_PREFIX}{}", code.as_tag()))
}

fn map_send_deny(reason: SendDenyReason) -> FinalDenyCode {
    match reason {
        SendDenyReason::Revoked => FinalDenyCode::Revoked,
        SendDenyReason::Expired => FinalDenyCode::DeadlineExpired,
        SendDenyReason::NotReserved => FinalDenyCode::ReservationNotActive,
        SendDenyReason::AccountLocked => FinalDenyCode::AccountLocked,
        SendDenyReason::LimitExceeded => FinalDenyCode::BudgetExceeded,
    }
}

pub(crate) fn decode_storage_error(err: StorageError) -> FinalDenyCode {
    match err {
        StorageError::ProfileMismatch => FinalDenyCode::OwnerOrChannelMismatch,
        StorageError::KeyUnavailable(_) | StorageError::EmptyKey | StorageError::InvalidKey(_) => {
            FinalDenyCode::HmacUnavailable
        }
        StorageError::IntegrityCheckFailed { detail }
            if detail.contains("domain trust binding hmac")
                || detail.contains("domain trust binding row is malformed") =>
        {
            FinalDenyCode::HmacOrBindingInvalid
        }
        StorageError::TransactionFailed(msg) => {
            if let Some(tag) = msg.strip_prefix(DENY_PREFIX) {
                return FinalDenyCode::from_tag(tag).unwrap_or(FinalDenyCode::StorageError);
            }
            if msg == "atomic-refusal:profile_mismatch" {
                return FinalDenyCode::OwnerOrChannelMismatch;
            }
            if msg == "atomic-refusal:policy_denied" {
                return FinalDenyCode::Revoked;
            }
            match msg.as_str() {
                "domain trust binding revoked" => FinalDenyCode::Revoked,
                "domain trust owner mismatch" => FinalDenyCode::PeerScopeDenied,
                "domain trust taint denied" => FinalDenyCode::TaintDenied,
                "domain trust origin denied" => FinalDenyCode::InvalidOrigin,
                "domain trust class denied" => FinalDenyCode::MissingRequiredFact,
                "domain trust ttl denied" => FinalDenyCode::DeadlineExpired,
                "domain trust policy mismatch" => FinalDenyCode::PolicyMismatchOrFault,
                "domain trust method denied" => FinalDenyCode::InvalidMethod,
                "domain trust path denied" => FinalDenyCode::InvalidPath,
                "domain trust single budget denied" | "domain trust cumulative budget denied" => {
                    FinalDenyCode::BudgetExceeded
                }
                "domain trust binding version conflict" => FinalDenyCode::PreflightMismatch,
                "domain trust binding not found"
                | "domain trust binding freshness unverified"
                | "domain trust binding freshness mismatch"
                | "domain trust freshness consent must be new"
                | "domain trust freshness consent predates binding"
                | "domain trust recovery id already consumed"
                | "domain trust approval id already consumed" => {
                    FinalDenyCode::HmacOrBindingInvalid
                }
                "budget invariant: operation key reused with different material parameters" => {
                    FinalDenyCode::IdempotencyConflict
                }
                "budget invariant: budget authority or binding is revoked" => {
                    FinalDenyCode::Revoked
                }
                "budget invariant: budget account is locked by a dispute" => {
                    FinalDenyCode::AccountLocked
                }
                "budget invariant: cumulative budget limit exceeded"
                | "budget invariant: binding single-request limit exceeded"
                | "budget invariant: existing reservation no longer fits current limits" => {
                    FinalDenyCode::BudgetExceeded
                }
                "budget invariant: operation exceeds fixed ancestor wall-time window"
                | "budget invariant: reservation exceeds fixed wall-time window" => {
                    FinalDenyCode::DeadlineExpired
                }
                "grant denied: GRANT_REVOKED" => FinalDenyCode::Revoked,
                "grant denied: GRANT_EXPIRED" => FinalDenyCode::DeadlineExpired,
                "grant denied: GRANT_STALE_POLICY_OR_GENERATION" => {
                    FinalDenyCode::PolicyMismatchOrFault
                }
                "grant denied: GRANT_BUDGET_ESCALATION" => FinalDenyCode::BudgetExceeded,
                "grant denied: GRANT_OWNER_LOCAL_ONLY"
                | "grant denied: GRANT_DOMAIN_PEER_SCOPE_MISMATCH" => {
                    FinalDenyCode::PeerScopeDenied
                }
                "grant denied: BANK_CARD_DENY" => FinalDenyCode::BankCardDenied,
                _ if msg.starts_with("grant denied:") => FinalDenyCode::GrantDenied,
                _ => FinalDenyCode::StorageError,
            }
        }
        _ => FinalDenyCode::StorageError,
    }
}

#[cfg(test)]
mod tests;
