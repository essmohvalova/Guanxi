//! Single-point Cedar authorization wrapper converting `cedar_policy::Response` into
//! `PolicyDecision` / sanitized `PortError` and grouped `PolicyAuditEvent` (`#80`, `ADR-0009`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use cedar_policy::{Authorizer, Context, Decision, Entities, Request, Response};
use guanxi_contract::is_clean_identifier;
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, EgressZone, PolicyDecision, PolicyEffect, TaintLevel, TrustLevel,
};
use guanxi_contract::ports::PortError;
use guanxi_contract::rpc::RpcErrorCode;

use super::audit::{
    classify_cedar_error_display, elapsed_us, format_client_message, sanitize_audit_label,
    AuditSink, FaultRecordInput, PolicyAuditEvent, PolicyErrorClass, PolicyOutcomeCode,
};
use super::bundle::{build_entity_uid, classify_context_json_error, merge_entity_json_arrays};
use super::store::{
    is_id_revoked, PolicySnapshot, PolicyStore, SnapshotError, MAX_REVOCATION_ID_LEN,
};

/// Keys reserved for canonical contract fields — untrusted `extra_context` may never override them.
const PROTECTED_CONTEXT_KEYS: &[&str] = &[
    "effective_taint",
    "taint",
    "taint_level",
    "web_tainted",
    "full_access",
    "trust_level",
    "action_class",
    "egress_zone",
    "target_resource",
    "grant_id",
    "peer_id",
    "worktree_path",
    "canonical_target_path",
    "target_origin",
    "sensitivity_class",
];

/// Autonomy mode requested for an action.
///
/// [`AuthorizationMode::FullAccess`] grants **zero** relaxation on policy validation, diagnostic
/// errors, revocation, expiration, or mandatory fact checks (`#80`, `ADR-0009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthorizationMode {
    #[default]
    Standard,
    FullAccess,
}

/// Execution state indicating whether an external effect may already have occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EffectState {
    #[default]
    NotStarted,
    /// Effect may already have been sent: execution must stop until reconciled via retries.
    PossiblySent,
}

/// Sanitized raw decision reported by Cedar (never contains attributes or error strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawDecisionKind {
    Allow,
    Deny,
}

/// Request submitted to [`CedarAuthorizer::evaluate`].
#[derive(Debug, Clone)]
pub struct PolicyEvalRequest {
    pub envelope: ActionEnvelope,
    pub scope: String,
    pub principal_type: String,
    pub principal_id: String,
    pub action_type: String,
    pub action_id: String,
    pub resource_type: String,
    pub resource_id: String,
    /// Optional additional Cedar context JSON object (cannot override protected canonical keys).
    pub extra_context: serde_json::Map<String, serde_json::Value>,
    /// Optional per-request Cedar entity array merged with base entities (duplicates rejected).
    pub entities_json: Option<serde_json::Value>,
    /// Set to `false` when an N-1 caller omitted both `web_tainted` and `taint_level` so mandatory
    /// fact checks fail closed even for policies guarded by `context has taint`.
    pub taint_fact_present: bool,
    /// Optional expected generation pin; mismatches fail closed with `StaleGeneration`.
    pub expected_generation: Option<u64>,
    /// Optional evaluation deadline (`ms`); late answers are discarded with `TimeoutOrLateResult`.
    pub deadline_ms: Option<u64>,
    pub mode: AuthorizationMode,
    pub effect_state: EffectState,
    /// Advisory human confirmation flag — never overrides an `EvaluationFault` or `ExplicitForbid`.
    pub human_approved: bool,
    /// Advisory model vote — ignored in Tier-0 (`ADR-0002`).
    pub model_vote_allow: bool,
}

/// Complete authorization outcome returned by [`CedarAuthorizer::evaluate`].
#[derive(Debug, Clone)]
pub struct AuthorizationOutcome {
    pub code: PolicyOutcomeCode,
    pub decision: PolicyDecision,
    pub port_error: Option<PortError>,
    pub audit_event: Option<PolicyAuditEvent>,
    pub client_message: String,
    pub generation: Option<u64>,
    pub bundle_version: Option<String>,
    pub revocation_epoch: u64,
    pub secondary_reason: Option<String>,
    pub error_class: Option<PolicyErrorClass>,
    pub cedar_raw_decision: Option<RawDecisionKind>,
    pub error_count: usize,
    pub requires_reconciliation: bool,
    pub allow_execution: bool,
    /// Monotonic elapsed microseconds until the warning event was queued (excludes human wait).
    pub warning_queued_us: Option<u64>,
}

/// Result of the single unified conversion function [`classify_cedar_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedCedarResponse {
    pub code: PolicyOutcomeCode,
    pub raw_decision: RawDecisionKind,
    pub matched_policy_id: Option<String>,
    pub error_class: Option<PolicyErrorClass>,
    pub error_count: usize,
    pub secondary_reason: Option<String>,
    pub allow_execution: bool,
}

/// Single authoritative conversion from a raw `cedar_policy::Response` into stable `#80` codes.
///
/// Rules:
/// - Any non-empty `diagnostics().errors()` -> [`PolicyOutcomeCode::EvaluationFault`],
///   `allow_execution = false` (even when Cedar returned `Decision::Allow`!).
/// - `Decision::Deny` with errors preserves `secondary_reason` (`"implicit_deny"` or
///   `"explicit_forbid"`) without leaking raw diagnostic strings or entity data.
/// - `Decision::Allow` with zero errors -> [`PolicyOutcomeCode::Allow`].
/// - `Decision::Deny` with zero errors and empty `reason()` -> [`PolicyOutcomeCode::ImplicitDeny`].
/// - `Decision::Deny` with zero errors and non-empty `reason()` ->
///   [`PolicyOutcomeCode::ExplicitForbid`].
pub fn classify_cedar_response(
    response: &Response,
    known_policy_ids: &BTreeSet<String>,
) -> ClassifiedCedarResponse {
    let raw_decision = match response.decision() {
        Decision::Allow => RawDecisionKind::Allow,
        Decision::Deny => RawDecisionKind::Deny,
    };
    let diagnostics = response.diagnostics();
    let reasons: Vec<String> = diagnostics.reason().map(ToString::to_string).collect();
    let errors = diagnostics.errors();
    #[cfg(test)]
    let errors = errors.inspect(|_| super::reaction::detected());
    let errors: Vec<String> = errors.map(ToString::to_string).collect();

    if !errors.is_empty() {
        let mut chosen_class = None;
        let mut fault_policy_id = None;
        for err_text in &errors {
            let (pid, cls) = classify_cedar_error_display(err_text, known_policy_ids);
            let should_take = match chosen_class {
                None => true,
                Some(prev) => error_class_priority(cls) > error_class_priority(prev),
            };
            if should_take {
                chosen_class = Some(cls);
                fault_policy_id = pid;
            }
        }
        let chosen_class = chosen_class.unwrap_or(PolicyErrorClass::EngineEvaluationError);
        let secondary_reason = match raw_decision {
            RawDecisionKind::Allow => Some("cedar_allow_suppressed_by_error".to_owned()),
            RawDecisionKind::Deny if reasons.is_empty() => Some("implicit_deny".to_owned()),
            RawDecisionKind::Deny => Some("explicit_forbid".to_owned()),
        };
        return ClassifiedCedarResponse {
            code: PolicyOutcomeCode::EvaluationFault,
            raw_decision,
            matched_policy_id: fault_policy_id,
            error_class: Some(chosen_class),
            error_count: errors.len(),
            secondary_reason,
            allow_execution: false,
        };
    }

    match raw_decision {
        RawDecisionKind::Allow => ClassifiedCedarResponse {
            code: PolicyOutcomeCode::Allow,
            raw_decision,
            matched_policy_id: first_known_reason(&reasons, known_policy_ids),
            error_class: None,
            error_count: 0,
            secondary_reason: None,
            allow_execution: true,
        },
        RawDecisionKind::Deny if reasons.is_empty() => ClassifiedCedarResponse {
            code: PolicyOutcomeCode::ImplicitDeny,
            raw_decision,
            matched_policy_id: None,
            error_class: None,
            error_count: 0,
            secondary_reason: None,
            allow_execution: false,
        },
        RawDecisionKind::Deny => ClassifiedCedarResponse {
            code: PolicyOutcomeCode::ExplicitForbid,
            raw_decision,
            matched_policy_id: first_known_reason(&reasons, known_policy_ids),
            error_class: None,
            error_count: 0,
            secondary_reason: None,
            allow_execution: false,
        },
    }
}

/// Tier-0 in-process Cedar authorizer backed by [`PolicyStore`] and [`AuditSink`].
///
/// Contains zero LLM calls and enforces fail-closed pre- and post-evaluation fences.
pub struct CedarAuthorizer {
    store: Arc<PolicyStore>,
    audit_sink: Arc<dyn AuditSink>,
    authorizer: Authorizer,
}

/// Separated monotonic evaluation stage timings (nanoseconds) captured inside [`CedarAuthorizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct EvalTimings {
    pub(crate) prep_ns: u64,
    pub(crate) cedar_ns: u64,
    pub(crate) post_fence_ns: u64,
}

pub(crate) fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

impl CedarAuthorizer {
    pub fn new(store: Arc<PolicyStore>, audit_sink: Arc<dyn AuditSink>) -> Self {
        Self {
            store,
            audit_sink,
            authorizer: Authorizer::new(),
        }
    }

    pub(crate) fn active_snapshot(&self, now_ms: u64) -> Result<PolicySnapshot, SnapshotError> {
        self.store.active_snapshot(now_ms)
    }

    pub(crate) fn active_snapshot_for_scope(
        &self,
        scope: &str,
        now_ms: u64,
    ) -> Result<PolicySnapshot, SnapshotError> {
        self.store.active_snapshot_for_scope(scope, now_ms)
    }

    pub(crate) fn current_revocation_epoch(&self) -> u64 {
        self.store
            .revocation_state()
            .map(|r| r.revocation_epoch)
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_external_fault(
        &self,
        started: Instant,
        bundle_version: Option<&str>,
        generation: Option<u64>,
        revocation_epoch: u64,
        error_class: PolicyErrorClass,
        action_label: &str,
        scope_label: &str,
    ) -> AuthorizationOutcome {
        self.emit_fault(
            started,
            bundle_version,
            generation,
            None,
            revocation_epoch,
            error_class,
            action_label,
            scope_label,
            None,
            None,
            0,
            false,
        )
    }

    /// Evaluates `req` at `now_ms`, using the single unified Cedar response conversion path.
    pub fn evaluate(&self, req: &PolicyEvalRequest, now_ms: u64) -> AuthorizationOutcome {
        self.evaluate_with_hook(req, || now_ms, || {})
    }

    /// Evaluates `req` with an explicit clock closure and post-Cedar hook so callers/tests can
    /// deterministically exercise generation swaps, revocations, expirations, and late answers
    /// occurring in flight between Cedar evaluation and the post-evaluation fence.
    pub fn evaluate_with_hook<C, H>(
        &self,
        req: &PolicyEvalRequest,
        now_fn: C,
        after_cedar_hook: H,
    ) -> AuthorizationOutcome
    where
        C: Fn() -> u64,
        H: FnOnce(),
    {
        self.evaluate_with_hook_timed(req, now_fn, after_cedar_hook)
            .0
    }

    pub(crate) fn evaluate_with_hook_timed<C, H>(
        &self,
        req: &PolicyEvalRequest,
        now_fn: C,
        after_cedar_hook: H,
    ) -> (AuthorizationOutcome, EvalTimings)
    where
        C: Fn() -> u64,
        H: FnOnce(),
    {
        let started = Instant::now();
        let start_now_ms = now_fn();
        let fallback_action = action_class_str(req.envelope.action_class);
        let pre_snap_scope = "unknown_scope";
        let pre_fault = |out: AuthorizationOutcome| {
            (
                out,
                EvalTimings {
                    prep_ns: elapsed_ns(started),
                    cedar_ns: 0,
                    post_fence_ns: 0,
                },
            )
        };

        // 0. If an external effect may already have started, require reconciliation before any
        //    re-execution — regardless of FullAccess, model vote, or human approval.
        if req.effect_state == EffectState::PossiblySent {
            return pre_fault(self.emit_fault(
                started,
                None,
                None,
                None,
                0,
                PolicyErrorClass::ReconciliationRequired,
                fallback_action,
                pre_snap_scope,
                None,
                None,
                0,
                true,
            ));
        }

        // 1. Deadline check before starting authorization.
        if req.deadline_ms.is_some_and(|d| start_now_ms >= d) {
            return pre_fault(self.emit_fault(
                started,
                None,
                None,
                None,
                0,
                PolicyErrorClass::TimeoutOrLateResult,
                fallback_action,
                pre_snap_scope,
                None,
                None,
                0,
                false,
            ));
        }

        // 2. Acquire active immutable snapshot (lock released immediately).
        let snap = match self.store.active_snapshot(start_now_ms) {
            Ok(s) => s,
            Err(err) => {
                let err_class = snapshot_error_class(err);
                let rev_epoch = self
                    .store
                    .revocation_state()
                    .map(|r| r.revocation_epoch)
                    .unwrap_or(0);
                return pre_fault(self.emit_fault(
                    started,
                    None,
                    None,
                    None,
                    rev_epoch,
                    err_class,
                    fallback_action,
                    pre_snap_scope,
                    None,
                    None,
                    0,
                    false,
                ));
            }
        };

        let gen = &snap.generation;
        let bundle_ver = gen.bundle_version.as_str();
        let gen_num = gen.generation;
        let rev_epoch = snap.revocations.revocation_epoch;
        // Only reflect `req.scope` and `req.action_id` in audit/client messages when declared in
        // the validated bundle/schema (prevents secret canaries in untrusted identifiers).
        let scope_label = if gen.scopes.contains(&req.scope) {
            sanitize_audit_label(&req.scope, "redacted_scope")
        } else {
            "redacted_scope".to_owned()
        };
        let action_label = if gen.known_action_ids.contains(&req.action_id) {
            sanitize_audit_label(&req.action_id, fallback_action)
        } else {
            fallback_action.to_owned()
        };

        if is_id_revoked(&snap.revocations.revoked_scopes, &req.scope) {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::RevokedScope,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }
        if !gen.scopes.contains(&req.scope) {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::ScopeNotCovered,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }

        // Reject envelope/request action mismatch before revocation checks or Cedar evaluation.
        if req.envelope.action_id != req.action_id {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }

        // 3. Expected generation pin check.
        if req
            .expected_generation
            .is_some_and(|expected| expected != gen_num)
        {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::StaleGeneration,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }

        // 4. Pre-evaluation revocation fence (bundle, scope, grant, peer, action).
        if snap.revocations.is_request_revoked(
            bundle_ver,
            Some(req.scope.as_str()),
            req.envelope.context.grant_id.as_deref(),
            req.envelope.context.peer_id.as_deref(),
            req.action_id.as_str(),
        ) {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::RevokedScope,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }

        // Reject unnormalized, control-containing, empty, or oversized grant/peer IDs after the
        // revocation fence so revoked padded IDs remain `RevokedScope` and never reach Cedar.
        if req
            .envelope
            .context
            .grant_id
            .as_deref()
            .is_some_and(|g| !is_clean_identifier(g, MAX_REVOCATION_ID_LEN))
            || req
                .envelope
                .context
                .peer_id
                .as_deref()
                .is_some_and(|p| !is_clean_identifier(p, MAX_REVOCATION_ID_LEN))
        {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }

        // 5. Mandatory facts check (effective_taint() + N-1 gap + required_context_fields).
        if !req.taint_fact_present {
            #[cfg(test)]
            super::reaction::detected();
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }
        for key in req.extra_context.keys() {
            if PROTECTED_CONTEXT_KEYS.contains(&key.as_str()) {
                return pre_fault(self.emit_fault(
                    started,
                    Some(bundle_ver),
                    Some(gen_num),
                    None,
                    rev_epoch,
                    PolicyErrorClass::InvalidRequest,
                    &action_label,
                    &scope_label,
                    None,
                    None,
                    0,
                    false,
                ));
            }
        }
        for field in &gen.required_context_fields {
            if !has_required_context_fact(req, field) {
                return pre_fault(self.emit_fault(
                    started,
                    Some(bundle_ver),
                    Some(gen_num),
                    None,
                    rev_epoch,
                    PolicyErrorClass::MissingRequiredFact,
                    &action_label,
                    &scope_label,
                    None,
                    None,
                    0,
                    false,
                ));
            }
        }

        // 6. Build strictly validated Cedar UIDs, Context, Entities, and Request.
        let (Some(principal), Some(action), Some(resource)) = (
            build_entity_uid(&req.principal_type, &req.principal_id),
            build_entity_uid(&req.action_type, &req.action_id),
            build_entity_uid(&req.resource_type, &req.resource_id),
        ) else {
            return pre_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        };

        let ctx_json = build_cedar_context_json(req);
        let context = match Context::from_json_value(ctx_json.clone(), Some((&gen.schema, &action)))
        {
            Ok(c) => c,
            Err(_) => {
                let err_class = classify_context_json_error(
                    &gen.context_schemas,
                    &req.action_type,
                    &req.action_id,
                    &ctx_json,
                );
                return pre_fault(self.emit_fault(
                    started,
                    Some(bundle_ver),
                    Some(gen_num),
                    None,
                    rev_epoch,
                    err_class,
                    &action_label,
                    &scope_label,
                    None,
                    None,
                    0,
                    false,
                ));
            }
        };

        let entities = match &req.entities_json {
            Some(extra) => {
                let merged =
                    merge_entity_json_arrays(&gen.base_entities_json, &gen.base_entity_uids, extra);
                match merged.and_then(|m| Entities::from_json_value(m, Some(&gen.schema)).ok()) {
                    Some(e) => e,
                    None => {
                        return pre_fault(self.emit_fault(
                            started,
                            Some(bundle_ver),
                            Some(gen_num),
                            None,
                            rev_epoch,
                            PolicyErrorClass::InvalidRequest,
                            &action_label,
                            &scope_label,
                            None,
                            None,
                            0,
                            false,
                        ));
                    }
                }
            }
            None => gen.base_entities.clone(),
        };

        let cedar_request =
            match Request::new(principal, action, resource, context, Some(&gen.schema)) {
                Ok(r) => r,
                Err(_) => {
                    let err_class = classify_context_json_error(
                        &gen.context_schemas,
                        &req.action_type,
                        &req.action_id,
                        &ctx_json,
                    );
                    return pre_fault(self.emit_fault(
                        started,
                        Some(bundle_ver),
                        Some(gen_num),
                        None,
                        rev_epoch,
                        err_class,
                        &action_label,
                        &scope_label,
                        None,
                        None,
                        0,
                        false,
                    ));
                }
            };

        // 7. Execute real in-process Cedar authorization with NO locks held.
        let prep_ns = elapsed_ns(started);
        let cedar_started = Instant::now();
        let response = self
            .authorizer
            .is_authorized(&cedar_request, &gen.policy_set, &entities);
        let cedar_ns = elapsed_ns(cedar_started);

        // Allow deterministic concurrency testing between evaluation and post-check fence.
        after_cedar_hook();

        // 8. Post-evaluation freshness, deadline, generation, and revocation epoch fence.
        let post_started = Instant::now();
        let post_fault = |out: AuthorizationOutcome| {
            (
                out,
                EvalTimings {
                    prep_ns,
                    cedar_ns,
                    post_fence_ns: elapsed_ns(post_started),
                },
            )
        };
        let post_now_ms = now_fn();
        if req.deadline_ms.is_some_and(|d| post_now_ms >= d) {
            return post_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                rev_epoch,
                PolicyErrorClass::TimeoutOrLateResult,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }
        let post_snap = match self
            .store
            .active_snapshot_for_scope(&req.scope, post_now_ms)
        {
            Ok(s) => s,
            Err(err) => {
                let err_class = snapshot_error_class(err);
                let current_epoch = self
                    .store
                    .revocation_state()
                    .map(|r| r.revocation_epoch)
                    .unwrap_or(rev_epoch);
                return post_fault(self.emit_fault(
                    started,
                    Some(bundle_ver),
                    Some(gen_num),
                    None,
                    current_epoch,
                    err_class,
                    &action_label,
                    &scope_label,
                    None,
                    None,
                    0,
                    false,
                ));
            }
        };
        if post_snap.generation.generation != gen_num {
            return post_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                post_snap.revocations.revocation_epoch,
                PolicyErrorClass::StaleGeneration,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }
        if post_snap.revocations.revocation_epoch != rev_epoch {
            return post_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                None,
                post_snap.revocations.revocation_epoch,
                PolicyErrorClass::RevokedScope,
                &action_label,
                &scope_label,
                None,
                None,
                0,
                false,
            ));
        }

        // 9. Single unified response classification (same path used by isolated engine tests).
        let classified = classify_cedar_response(&response, &gen.policy_ids);
        if classified.code == PolicyOutcomeCode::EvaluationFault {
            let err_class = classified
                .error_class
                .unwrap_or(PolicyErrorClass::EngineEvaluationError);
            return post_fault(self.emit_fault(
                started,
                Some(bundle_ver),
                Some(gen_num),
                classified.matched_policy_id,
                rev_epoch,
                err_class,
                &action_label,
                &scope_label,
                classified.secondary_reason,
                Some(classified.raw_decision),
                classified.error_count,
                false,
            ));
        }

        // 10. Non-fault outcomes (Allow, ImplicitDeny, ExplicitForbid).
        //     `human_approved` and `model_vote_allow` NEVER turn Deny/Forbid into Allow here.
        let client_message = format_client_message(classified.code, None, &action_label, None);
        let (effect, reason_code) = match classified.code {
            PolicyOutcomeCode::Allow => (PolicyEffect::Allow, "CEDAR_ALLOW"),
            PolicyOutcomeCode::ImplicitDeny => (PolicyEffect::Deny, "CEDAR_IMPLICIT_DENY"),
            PolicyOutcomeCode::ExplicitForbid => (PolicyEffect::Deny, "CEDAR_EXPLICIT_FORBID"),
            PolicyOutcomeCode::EvaluationFault => (PolicyEffect::Deny, "POLICY_EVALUATION_FAULT"),
        };

        let safe_matched_rule = classified
            .matched_policy_id
            .as_deref()
            .map(|p| sanitize_audit_label(p, "redacted_policy"));
        let outcome = AuthorizationOutcome {
            code: classified.code,
            decision: PolicyDecision {
                effect,
                reason_code: reason_code.to_owned(),
                explanation: client_message.clone(),
                matched_rule: safe_matched_rule,
            },
            port_error: None,
            audit_event: None,
            client_message,
            generation: Some(gen_num),
            bundle_version: Some(bundle_ver.to_owned()),
            revocation_epoch: rev_epoch,
            secondary_reason: None,
            error_class: None,
            cedar_raw_decision: Some(classified.raw_decision),
            error_count: 0,
            requires_reconciliation: false,
            allow_execution: classified.allow_execution,
            warning_queued_us: None,
        };
        (
            outcome,
            EvalTimings {
                prep_ns,
                cedar_ns,
                post_fence_ns: elapsed_ns(post_started),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_fault(
        &self,
        started: Instant,
        bundle_version: Option<&str>,
        generation: Option<u64>,
        policy_id: Option<String>,
        revocation_epoch: u64,
        error_class: PolicyErrorClass,
        action_label: &str,
        scope_label: &str,
        secondary_reason: Option<String>,
        raw_decision: Option<RawDecisionKind>,
        error_count: usize,
        requires_reconciliation: bool,
    ) -> AuthorizationOutcome {
        let eval_elapsed_us = elapsed_us(started);
        let audit_bundle_version = bundle_version
            .map(|v| sanitize_audit_label(v, "unknown"))
            .unwrap_or_else(|| "none".to_owned());
        let safe_policy_id = policy_id
            .as_deref()
            .map(|p| sanitize_audit_label(p, "redacted_policy"));
        let audit_event = self.audit_sink.record_fault(FaultRecordInput {
            bundle_version: audit_bundle_version,
            policy_id: safe_policy_id.clone(),
            error_class,
            action_type: action_label.to_owned(),
            scope: scope_label.to_owned(),
            generation,
            duration_us: eval_elapsed_us,
            secondary_reason: secondary_reason.clone(),
            warning_queued_us: eval_elapsed_us,
            started: Some(started),
        });
        let queued_us = audit_event.warning_queued_us.max(eval_elapsed_us);
        let client_message = format_client_message(
            PolicyOutcomeCode::EvaluationFault,
            Some(error_class),
            action_label,
            Some(audit_event.event_id),
        );
        let port_error = PortError::with_data(
            RpcErrorCode::POLICY_DENIED,
            client_message.clone(),
            serde_json::json!({
                "outcome_code": PolicyOutcomeCode::EvaluationFault.as_str(),
                "error_class": error_class.as_str(),
                "event_id": audit_event.event_id,
                "repeat_count": audit_event.repeat_count,
                "generation": generation,
                "bundle_version": audit_event.bundle_version,
                "secondary_reason": secondary_reason,
                "requires_reconciliation": requires_reconciliation,
            }),
        );
        AuthorizationOutcome {
            code: PolicyOutcomeCode::EvaluationFault,
            decision: PolicyDecision {
                effect: PolicyEffect::Deny,
                reason_code: "POLICY_EVALUATION_FAULT".to_owned(),
                explanation: client_message.clone(),
                matched_rule: safe_policy_id,
            },
            port_error: Some(port_error),
            audit_event: Some(audit_event),
            client_message,
            generation,
            bundle_version: bundle_version.map(ToOwned::to_owned),
            revocation_epoch,
            secondary_reason,
            error_class: Some(error_class),
            cedar_raw_decision: raw_decision,
            error_count,
            requires_reconciliation,
            allow_execution: false,
            warning_queued_us: Some(queued_us),
        }
    }
}

/// Builds the Cedar context JSON strictly from sanitized contract facts and non-protected extras.
///
/// `input_text_preview` is deliberately NEVER added to Cedar context.
fn build_cedar_context_json(req: &PolicyEvalRequest) -> serde_json::Value {
    let eff_taint = req.envelope.context.effective_taint();
    let mut map = serde_json::Map::new();
    map.insert(
        "effective_taint".to_owned(),
        serde_json::Value::String(taint_str(eff_taint).to_owned()),
    );
    map.insert(
        "taint".to_owned(),
        serde_json::Value::Bool(eff_taint != TaintLevel::CleanUserIntent),
    );
    map.insert(
        "full_access".to_owned(),
        serde_json::Value::Bool(matches!(req.mode, AuthorizationMode::FullAccess)),
    );
    map.insert(
        "trust_level".to_owned(),
        serde_json::Value::String(trust_str(req.envelope.required_trust).to_owned()),
    );
    map.insert(
        "action_class".to_owned(),
        serde_json::Value::String(action_class_str(req.envelope.action_class).to_owned()),
    );
    map.insert(
        "egress_zone".to_owned(),
        serde_json::Value::String(egress_zone_str(req.envelope.context.egress_zone).to_owned()),
    );
    map.insert(
        "target_resource".to_owned(),
        serde_json::Value::String(req.envelope.target_resource.clone()),
    );
    if let Some(ref grant_id) = req.envelope.context.grant_id {
        map.insert(
            "grant_id".to_owned(),
            serde_json::Value::String(grant_id.clone()),
        );
    }
    if let Some(ref peer_id) = req.envelope.context.peer_id {
        map.insert(
            "peer_id".to_owned(),
            serde_json::Value::String(peer_id.clone()),
        );
    }
    if let Some(ref wt) = req.envelope.context.worktree_path {
        map.insert(
            "worktree_path".to_owned(),
            serde_json::Value::String(wt.clone()),
        );
    }
    if let Some(ref path) = req.envelope.context.canonical_target_path {
        map.insert(
            "canonical_target_path".to_owned(),
            serde_json::Value::String(path.clone()),
        );
    }
    if let Some(ref origin) = req.envelope.context.target_origin {
        map.insert(
            "target_origin".to_owned(),
            serde_json::Value::String(origin.clone()),
        );
    }
    if let Some(class) = req.envelope.context.sensitivity_class {
        if let Ok(serde_json::Value::String(s)) = serde_json::to_value(class) {
            map.insert("sensitivity_class".to_owned(), serde_json::Value::String(s));
        }
    }
    for (k, v) in &req.extra_context {
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

fn has_required_context_fact(req: &PolicyEvalRequest, field: &str) -> bool {
    match field {
        "effective_taint" | "taint" => req.taint_fact_present,
        "full_access" | "trust_level" | "action_class" | "egress_zone" | "target_resource" => true,
        "grant_id" => req.envelope.context.grant_id.is_some(),
        "peer_id" => req.envelope.context.peer_id.is_some(),
        "worktree_path" => req.envelope.context.worktree_path.is_some(),
        "canonical_target_path" => req.envelope.context.canonical_target_path.is_some(),
        "target_origin" => req.envelope.context.target_origin.is_some(),
        "sensitivity_class" => req.envelope.context.sensitivity_class.is_some(),
        other => matches!(req.extra_context.get(other), Some(v) if !v.is_null()),
    }
}

pub(crate) fn snapshot_error_class(err: SnapshotError) -> PolicyErrorClass {
    match err {
        SnapshotError::NoActivePolicy => PolicyErrorClass::NoActivePolicy,
        SnapshotError::PolicyExpired => PolicyErrorClass::PolicyExpired,
        SnapshotError::BundleRevoked | SnapshotError::ScopeRevoked => {
            PolicyErrorClass::RevokedScope
        }
        SnapshotError::ScopeNotCovered => PolicyErrorClass::ScopeNotCovered,
        SnapshotError::FreshnessUnconfirmed => PolicyErrorClass::FreshnessUnconfirmed,
        SnapshotError::InternalLockError => PolicyErrorClass::InternalLockError,
    }
}

fn error_class_priority(cls: PolicyErrorClass) -> u8 {
    match cls {
        PolicyErrorClass::IntegerOverflow => 5,
        PolicyErrorClass::MissingEntity => 4,
        PolicyErrorClass::MissingAttribute => 3,
        PolicyErrorClass::TypeError | PolicyErrorClass::ExtensionError => 2,
        _ => 1,
    }
}

fn first_known_reason(reasons: &[String], known_policy_ids: &BTreeSet<String>) -> Option<String> {
    reasons
        .iter()
        .find(|id| known_policy_ids.is_empty() || known_policy_ids.contains(*id))
        .cloned()
}

const fn taint_str(taint: TaintLevel) -> &'static str {
    match taint {
        TaintLevel::CleanUserIntent => "clean_user_intent",
        TaintLevel::UntrustedWeb => "untrusted_web",
        TaintLevel::UntrustedExternal => "untrusted_external",
    }
}

const fn trust_str(trust: TrustLevel) -> &'static str {
    match trust {
        TrustLevel::L0 => "L0",
        TrustLevel::L1 => "L1",
        TrustLevel::L2 => "L2",
        TrustLevel::L3 => "L3",
        TrustLevel::L4 => "L4",
    }
}

pub(crate) const fn action_class_str(cls: ActionClass) -> &'static str {
    match cls {
        ActionClass::ReadOnly => "read_only",
        ActionClass::DraftLocal => "draft_local",
        ActionClass::ReversibleWorktree => "reversible_worktree",
        ActionClass::ExternalWrite => "external_write",
        ActionClass::CriticalBiometric => "critical_biometric",
        ActionClass::BrowserInput => "browser_input",
    }
}

const fn egress_zone_str(zone: EgressZone) -> &'static str {
    match zone {
        EgressZone::ZeroEgress => "zero_egress",
        EgressZone::LocalOnly => "local_only",
        EgressZone::SecretVault => "secret_vault",
        EgressZone::AllowlistedExternal => "allowlisted_external",
        EgressZone::PublicWeb => "public_web",
    }
}
