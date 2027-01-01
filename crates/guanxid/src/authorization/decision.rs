//! Single-action Tier-0 `PolicyPort` evaluator layered directly on `#80` (`PolicyStore`,
//! `CedarAuthorizer`, `AuditSink`) without `MockEngine` or policy duplication (`#85`, `ADR-0008`,
//! `ADR-0009`, `ADR-0010`).
//!
//! Rust prepares verified facts (`Request::context`), canonical `realpath` containment, TOCTOU
//! handles, and post-`Allow` `SecUiApproval` binding; Allow/Deny is decided strictly by validated
//! AWS Cedar. Passing a single-action domain check here is NOT a standalone send pass (`#104`).

use std::sync::Arc;
use std::time::Instant;

use guanxi_contract::is_clean_identifier;
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, EgressZone, GrantToken, PolicyDecision, PolicyEffect,
    PolicyRequestContext, TaintLevel, TrustLevel,
};
use guanxi_contract::ports::{PolicyPort, PortError};
use guanxi_contract::rpc::{MintSubgrantParams, RpcErrorCode};
use guanxi_contract::task_handoff::TaskId;
use guanxi_contract::vault_ipc::{
    contains_bank_card_input, is_canonical_https_origin, is_sensitive_card_field,
    DataSensitivityClass,
};
use guanxi_contract::BANK_CARD_DENY;

use super::audit::{PolicyErrorClass, PolicyOutcomeCode};
use super::authorizer::{
    action_class_str, elapsed_ns, snapshot_error_class, AuthorizationOutcome, CedarAuthorizer,
    PolicyEvalRequest,
};
use super::crypto::{constant_time_eq, to_lower_hex, CanonicalWriter};
use super::domain::{verify_domain_dispatch, DomainDenyCode};
use super::providers::{
    compute_input_binding_sha256, compute_secui_binding_sha256, min_trust_for_action_class,
    strictest_taint, ActionFactsProvider, DomainDispatchFacts, DomainTrustProvider,
    FileAccessIntent, GrantProvider, GrantRecord, IdentityProvider, OwnerContext, PolicyClock,
    SecUiApprovalProvider, SecUiBindingParams, SystemPolicyClock,
};
use super::store::MAX_REVOCATION_ID_LEN;
use super::target_guard::{finalize_after_allow, prepare_target, TargetError, VerifiedTarget};

const MAX_ENTITY_ID_INPUT_LEN: usize = 128;

/// Separated monotonic stage timings in nanoseconds (`ADR-0010`, `#93`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DecisionTiming {
    pub prep_ns: u64,
    pub cedar_ns: u64,
    pub post_fence_ns: u64,
}

/// Complete single-action evaluation result exposing timings and sealed [`VerifiedTarget`] for `#93`.
#[derive(Debug)]
pub struct DecisionEvaluation {
    pub outcome: AuthorizationOutcome,
    pub decision: PolicyDecision,
    pub timing: DecisionTiming,
    pub verified_target: Option<VerifiedTarget>,
}

/// Production single-action `PolicyPort` implementation backed by [`CedarAuthorizer`] and
/// read-only trusted providers.
pub struct DecisionPolicyEvaluator {
    authorizer: Arc<CedarAuthorizer>,
    identity_provider: Arc<dyn IdentityProvider>,
    grant_provider: Arc<dyn GrantProvider>,
    domain_provider: Arc<dyn DomainTrustProvider>,
    secui_provider: Arc<dyn SecUiApprovalProvider>,
    facts_provider: Arc<dyn ActionFactsProvider>,
    clock: Arc<dyn PolicyClock>,
}

impl DecisionPolicyEvaluator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authorizer: Arc<CedarAuthorizer>,
        identity_provider: Arc<dyn IdentityProvider>,
        grant_provider: Arc<dyn GrantProvider>,
        domain_provider: Arc<dyn DomainTrustProvider>,
        secui_provider: Arc<dyn SecUiApprovalProvider>,
        facts_provider: Arc<dyn ActionFactsProvider>,
    ) -> Self {
        Self::with_clock(
            authorizer,
            identity_provider,
            grant_provider,
            domain_provider,
            secui_provider,
            facts_provider,
            Arc::new(SystemPolicyClock),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_clock(
        authorizer: Arc<CedarAuthorizer>,
        identity_provider: Arc<dyn IdentityProvider>,
        grant_provider: Arc<dyn GrantProvider>,
        domain_provider: Arc<dyn DomainTrustProvider>,
        secui_provider: Arc<dyn SecUiApprovalProvider>,
        facts_provider: Arc<dyn ActionFactsProvider>,
        clock: Arc<dyn PolicyClock>,
    ) -> Self {
        Self {
            authorizer,
            identity_provider,
            grant_provider,
            domain_provider,
            secui_provider,
            facts_provider,
            clock,
        }
    }

    /// Evaluates one `ActionEnvelope` through trusted facts, canonical target preparation,
    /// validated Cedar, post-evaluation fences, and post-`Allow` `SecUiApproval`.
    pub fn evaluate_action(&self, envelope: &ActionEnvelope) -> DecisionEvaluation {
        self.evaluate_action_with_hook(envelope, || {})
    }

    /// Same as [`Self::evaluate_action`], running `after_cedar_hook` strictly between
    /// `Authorizer::is_authorized` and the post-evaluation fences for deterministic race testing.
    pub fn evaluate_action_with_hook<H>(
        &self,
        envelope: &ActionEnvelope,
        after_cedar_hook: H,
    ) -> DecisionEvaluation
    where
        H: FnOnce(),
    {
        let prep_started = Instant::now();
        let now_ms = self.clock.now_ms();
        let fallback_action = action_class_str(envelope.action_class);

        // 1. Acquire active immutable policy snapshot (provides generation, revocation, bundle SHA).
        let snap = match self.authorizer.active_snapshot(now_ms) {
            Ok(s) => s,
            Err(err) => {
                let rev_epoch = self.authorizer.current_revocation_epoch();
                return self.fault_eval(
                    prep_started,
                    None,
                    None,
                    rev_epoch,
                    snapshot_error_class(err),
                    fallback_action,
                    "unknown_scope",
                );
            }
        };
        let gen_num = snap.generation.generation;
        let bundle_ver = snap.generation.bundle_version.as_str();
        let rev_epoch = snap.revocations.revocation_epoch;

        // 2. Check revocation before identifier hygiene so padded revoked IDs return RevokedScope.
        if snap.revocations.is_request_revoked(
            bundle_ver,
            None,
            envelope.context.grant_id.as_deref(),
            envelope.context.peer_id.as_deref(),
            &envelope.action_id,
        ) {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::RevokedScope,
                fallback_action,
                "unknown_scope",
            );
        }

        // 3. Resolve authenticated identity and server-side action facts (never trust client alone).
        let Some(owner) = self.identity_provider.resolve_identity(&envelope.task_id) else {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                fallback_action,
                "unknown_scope",
            );
        };
        if !is_clean_identifier(&owner.user_id, MAX_ENTITY_ID_INPUT_LEN)
            || !is_clean_identifier(&owner.profile_id, MAX_ENTITY_ID_INPUT_LEN)
            || owner
                .project_id
                .as_deref()
                .is_some_and(|p| !is_clean_identifier(p, MAX_ENTITY_ID_INPUT_LEN))
        {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                fallback_action,
                "unknown_scope",
            );
        }
        if owner.peer_id.as_deref().is_some_and(|p| {
            snap.revocations.is_request_revoked(
                bundle_ver,
                None,
                None,
                Some(p),
                &envelope.action_id,
            )
        }) {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::RevokedScope,
                fallback_action,
                "unknown_scope",
            );
        }
        if owner
            .peer_id
            .as_deref()
            .is_some_and(|p| !is_clean_identifier(p, MAX_REVOCATION_ID_LEN))
        {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                fallback_action,
                "unknown_scope",
            );
        }

        let Some(facts) = self.facts_provider.resolve_facts(envelope) else {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                fallback_action,
                "unknown_scope",
            );
        };
        if !facts.taint_fact_present {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                fallback_action,
                "unknown_scope",
            );
        }

        let Some(trusted_taint) = facts.trusted_taint_level else {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                fallback_action,
                "unknown_scope",
            );
        };

        // 4. Require trusted action_class/egress_zone and reject client mismatches explicitly.
        let Some(effective_action_class) = facts.trusted_action_class else {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                fallback_action,
                "unknown_scope",
            );
        };
        if effective_action_class != envelope.action_class {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                fallback_action,
                "unknown_scope",
            );
        }
        if facts.domain_dispatch.is_some() && effective_action_class != ActionClass::ExternalWrite {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                action_class_str(effective_action_class),
                "unknown_scope",
            );
        }
        let Some(trusted_egress) = facts.trusted_egress_zone else {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::MissingRequiredFact,
                action_class_str(effective_action_class),
                "unknown_scope",
            );
        };
        if trusted_egress != envelope.context.egress_zone {
            return self.fault_eval(
                prep_started,
                Some(bundle_ver),
                Some(gen_num),
                rev_epoch,
                PolicyErrorClass::InvalidRequest,
                action_class_str(effective_action_class),
                "unknown_scope",
            );
        }
        let effective_egress = trusted_egress;
        let effective_sensitivity = match (
            facts.trusted_sensitivity_class,
            envelope.context.sensitivity_class,
        ) {
            (Some(t), Some(c)) if t != c => {
                return self.fault_eval(
                    prep_started,
                    Some(bundle_ver),
                    Some(gen_num),
                    rev_epoch,
                    PolicyErrorClass::InvalidRequest,
                    action_class_str(effective_action_class),
                    "unknown_scope",
                );
            }
            (Some(t), _) => Some(t),
            (None, Some(_)) => {
                return self.fault_eval(
                    prep_started,
                    Some(bundle_ver),
                    Some(gen_num),
                    rev_epoch,
                    PolicyErrorClass::MissingRequiredFact,
                    action_class_str(effective_action_class),
                    "unknown_scope",
                );
            }
            (None, None) => None,
        };
        if let Some(ref dispatch) = facts.domain_dispatch {
            if effective_sensitivity.is_some_and(|s| s != dispatch.sensitivity_class) {
                return self.fault_eval(
                    prep_started,
                    Some(bundle_ver),
                    Some(gen_num),
                    rev_epoch,
                    PolicyErrorClass::InvalidRequest,
                    action_class_str(effective_action_class),
                    "unknown_scope",
                );
            }
        }
        let effective_sensitivity = facts
            .domain_dispatch
            .as_ref()
            .map(|d| d.sensitivity_class)
            .or(effective_sensitivity);

        // 5. Monotonic trust floor, taint, egress zone, and Cedar action/scope mapping.
        let action_floor = match facts.trusted_required_trust {
            Some(tr) => min_trust_for_action_class(effective_action_class).max(tr),
            None => min_trust_for_action_class(effective_action_class),
        };
        let requested_trust = envelope.required_trust;
        let effective_trust = requested_trust.max(action_floor);
        let effective_taint = strictest_taint(envelope.context.effective_taint(), trusted_taint);

        let has_domain_context = facts.domain_dispatch.is_some()
            || envelope.context.target_origin.is_some()
            || facts.trusted_target_origin.is_some()
            || effective_sensitivity.is_some()
            || !envelope.vault_refs.is_empty()
            || effective_egress == EgressZone::SecretVault;
        let (cedar_action_id, scope) =
            map_action_and_scope(effective_action_class, has_domain_context);
        let is_file_action = matches!(
            cedar_action_id,
            "file.read" | "draft.write" | "worktree.edit"
        );

        // 6. Verify owner consistency and single GrantToken (chain/mint belong to #86).
        let mut owner_matches = true;
        if let Some(claimed_peer) = envelope.context.peer_id.as_deref() {
            if owner.peer_id.as_deref() != Some(claimed_peer) {
                owner_matches = false;
            }
        }
        let grant_id_opt = match (
            facts.trusted_grant_id.as_deref(),
            envelope.context.grant_id.as_deref(),
        ) {
            (Some(t), Some(c)) if t != c => None,
            (Some(t), _) => Some(t),
            (None, _) => None,
        };
        if let Some(gid) = grant_id_opt {
            if snap.revocations.is_request_revoked(
                bundle_ver,
                Some(scope),
                Some(gid),
                None,
                cedar_action_id,
            ) {
                return self.fault_eval(
                    prep_started,
                    Some(bundle_ver),
                    Some(gen_num),
                    rev_epoch,
                    PolicyErrorClass::RevokedScope,
                    cedar_action_id,
                    scope,
                );
            }
        }
        let (grant_valid, grant_rec_opt, grant_max_trust_rank) = match grant_id_opt {
            Some(gid) if is_clean_identifier(gid, MAX_REVOCATION_ID_LEN) => {
                match self.grant_provider.get_grant(gid) {
                    Some(rec) => {
                        let owner_ok = rec.owner_user_id == owner.user_id
                            && rec.profile_id == owner.profile_id
                            && rec.project_id == owner.project_id;
                        if !owner_ok {
                            owner_matches = false;
                        }
                        let valid = owner_ok
                            && !rec.revoked
                            && rec.grant.grant_id == gid
                            && rec.grant.expires_at_ms.is_none_or(|exp| now_ms < exp);
                        let max_rank = if valid {
                            i64::from(rec.grant.max_trust as u8)
                        } else {
                            -1
                        };
                        (valid, Some(rec), max_rank)
                    }
                    None => (false, None, -1),
                }
            }
            _ => (false, None, -1),
        };

        // 7. Verify outbound domain dispatch facts strictly beyond matches_origin_and_class.
        let domain_dispatch_present = facts.domain_dispatch.is_some();
        let (domain_verified, domain_deny_reason, verified_origin) =
            if cedar_action_id == "domain.send" {
                if effective_egress != EgressZone::AllowlistedExternal {
                    (false, Some("DOMAIN_ORIGIN_DENIED"), None)
                } else {
                    match facts.domain_dispatch.as_ref() {
                        Some(dispatch) => {
                            let origin_claim_mismatch = envelope
                                .context
                                .target_origin
                                .as_deref()
                                .is_some_and(|co| co != dispatch.target_origin)
                                || facts
                                    .trusted_target_origin
                                    .as_deref()
                                    .is_some_and(|to| to != dispatch.target_origin);
                            if origin_claim_mismatch {
                                (false, Some("DOMAIN_ORIGIN_DENIED"), None)
                            } else {
                                let rec = self.domain_provider.find_binding(
                                    &dispatch.target_origin,
                                    &owner.user_id,
                                    &owner.profile_id,
                                );
                                match verify_domain_dispatch(
                                    dispatch,
                                    rec.as_ref(),
                                    &owner,
                                    effective_taint,
                                    &snap.generation.bundle_sha256,
                                    now_ms,
                                ) {
                                    Ok(()) => (true, None, Some(dispatch.target_origin.clone())),
                                    Err(code) => (false, Some(code.as_str()), None),
                                }
                            }
                        }
                        None => (false, Some("DOMAIN_BINDING_MISSING"), None),
                    }
                }
            } else {
                let safe_origin = facts
                    .trusted_target_origin
                    .as_deref()
                    .filter(|o| is_canonical_https_origin(o))
                    .map(ToOwned::to_owned);
                (false, None, safe_origin)
            };

        // 8. Unconditional BANK_CARD_DENY scan (strips input_text_preview before Cedar/logs).
        let raw_card_hit = contains_bank_card_input(&envelope.target_resource)
            || contains_bank_card_input(&envelope.action_id)
            || envelope
                .context
                .input_text_preview
                .as_deref()
                .is_some_and(contains_bank_card_input)
            || envelope
                .context
                .input_field_hint
                .as_deref()
                .is_some_and(|h| contains_bank_card_input(h) || is_sensitive_card_field(h))
            || facts
                .trusted_input_text_preview
                .as_deref()
                .is_some_and(contains_bank_card_input)
            || facts
                .trusted_input_field_hint
                .as_deref()
                .is_some_and(|h| contains_bank_card_input(h) || is_sensitive_card_field(h))
            || envelope.vault_refs.iter().any(|r| {
                contains_bank_card_input(r.as_str()) || is_sensitive_card_field(r.as_str())
            })
            || envelope
                .context
                .target_origin
                .as_deref()
                .is_some_and(|o| contains_bank_card_input(o) || is_sensitive_card_field(o))
            || facts
                .trusted_target_origin
                .as_deref()
                .is_some_and(|o| contains_bank_card_input(o) || is_sensitive_card_field(o))
            || facts.domain_dispatch.as_ref().is_some_and(|d| {
                contains_bank_card_input(&d.path)
                    || contains_bank_card_input(&d.target_origin)
                    || is_sensitive_card_field(&d.target_origin)
            })
            || facts
                .trusted_target_path
                .as_deref()
                .and_then(|p| p.to_str())
                .is_some_and(contains_bank_card_input);
        let blind_card_domain_ok = cedar_action_id == "domain.send"
            && effective_taint == TaintLevel::CleanUserIntent
            && effective_egress == EgressZone::AllowlistedExternal
            && domain_dispatch_present
            && domain_verified;
        let bank_card_hit = raw_card_hit
            || (effective_sensitivity == Some(DataSensitivityClass::BankCard)
                && !blind_card_domain_ok);
        let sensitivity_sensitive_egress = matches!(
            effective_sensitivity,
            Some(DataSensitivityClass::BankCard | DataSensitivityClass::GovIdDocument)
        );

        // 9. Canonical `realpath` containment and TOCTOU parent-pinning for file actions.
        let mut prepared_target = None;
        let mut path_within_allowed = false;
        let mut path_within_worktree = false;
        let mut sanitized_canonical_target = None;
        let mut sanitized_worktree = None;
        let mut target_deny_reason = None;
        let mut target_intent_label = "none";

        if is_file_action {
            let Some(target_path) = facts.trusted_target_path.as_deref() else {
                return self.fault_eval(
                    prep_started,
                    Some(bundle_ver),
                    Some(gen_num),
                    rev_epoch,
                    PolicyErrorClass::MissingRequiredFact,
                    cedar_action_id,
                    scope,
                );
            };
            let requested_intent = match (effective_action_class, facts.file_intent) {
                (ActionClass::ReadOnly, None | Some(FileAccessIntent::ReadOnly)) => {
                    Some(FileAccessIntent::ReadOnly)
                }
                (
                    ActionClass::ReadOnly,
                    Some(FileAccessIntent::WriteExisting | FileAccessIntent::CreateNew),
                ) => {
                    return self.fault_eval(
                        prep_started,
                        Some(bundle_ver),
                        Some(gen_num),
                        rev_epoch,
                        PolicyErrorClass::InvalidRequest,
                        cedar_action_id,
                        scope,
                    );
                }
                (_, other) => other,
            };
            if let Some(ref rec) = grant_rec_opt {
                if grant_valid {
                    match prepare_target(
                        target_path,
                        &rec.grant.allowed_paths,
                        facts.trusted_worktree_root.as_deref(),
                        requested_intent,
                    ) {
                        Ok(prepared) => {
                            path_within_allowed = true;
                            path_within_worktree = prepared.within_worktree();
                            sanitized_canonical_target =
                                Some(prepared.canonical_target_str().to_owned());
                            sanitized_worktree =
                                prepared.canonical_worktree_str().map(ToOwned::to_owned);
                            target_intent_label = prepared.intent().as_str();
                            prepared_target = Some(prepared);
                        }
                        Err(TargetError::UnsupportedPlatform) => {
                            return self.fault_eval(
                                prep_started,
                                Some(bundle_ver),
                                Some(gen_num),
                                rev_epoch,
                                PolicyErrorClass::EngineEvaluationError,
                                cedar_action_id,
                                scope,
                            );
                        }
                        Err(err) => {
                            target_deny_reason = Some(err.as_str());
                        }
                    }
                }
            }
        }

        // 10. Build sanitized Request::context (input_text_preview & input_field_hint stripped!).
        let sanitized_target_resource = if is_file_action {
            sanitized_canonical_target
                .clone()
                .unwrap_or_else(|| "unverified_target".to_owned())
        } else if let Some(ref orig) = verified_origin {
            orig.clone()
        } else {
            cedar_action_id.to_owned()
        };
        let sanitized_envelope = ActionEnvelope {
            action_id: cedar_action_id.to_owned(),
            task_id: envelope.task_id.clone(),
            action_class: effective_action_class,
            required_trust: requested_trust,
            target_resource: sanitized_target_resource,
            vault_refs: envelope.vault_refs.clone(),
            context: PolicyRequestContext {
                grant_id: grant_id_opt
                    .filter(|g| is_clean_identifier(g, MAX_REVOCATION_ID_LEN))
                    .map(ToOwned::to_owned),
                web_tainted: effective_taint != TaintLevel::CleanUserIntent,
                taint_level: effective_taint,
                egress_zone: effective_egress,
                worktree_path: sanitized_worktree,
                canonical_target_path: sanitized_canonical_target.clone(),
                peer_id: owner.peer_id.clone(),
                target_origin: verified_origin.clone(),
                sensitivity_class: effective_sensitivity,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: envelope.action_sha256.clone(),
        };

        let needs_secui = effective_trust == TrustLevel::L4
            || effective_action_class == ActionClass::CriticalBiometric;
        let mut extra_context = serde_json::Map::new();
        extra_context.insert(
            "trust_rank".to_owned(),
            serde_json::Value::from(i64::from(requested_trust as u8)),
        );
        extra_context.insert(
            "action_min_trust_rank".to_owned(),
            serde_json::Value::from(i64::from(action_floor as u8)),
        );
        extra_context.insert(
            "owner_matches".to_owned(),
            serde_json::Value::Bool(owner_matches),
        );
        extra_context.insert(
            "grant_valid".to_owned(),
            serde_json::Value::Bool(grant_valid),
        );
        extra_context.insert(
            "grant_max_trust_rank".to_owned(),
            serde_json::Value::from(grant_max_trust_rank),
        );
        extra_context.insert(
            "path_within_allowed".to_owned(),
            serde_json::Value::Bool(path_within_allowed),
        );
        extra_context.insert(
            "path_within_worktree".to_owned(),
            serde_json::Value::Bool(path_within_worktree),
        );
        extra_context.insert(
            "has_vault_refs".to_owned(),
            serde_json::Value::Bool(!envelope.vault_refs.is_empty()),
        );
        extra_context.insert(
            "bank_card_hit".to_owned(),
            serde_json::Value::Bool(bank_card_hit),
        );
        extra_context.insert(
            "sensitivity_sensitive_egress".to_owned(),
            serde_json::Value::Bool(sensitivity_sensitive_egress),
        );
        extra_context.insert(
            "domain_dispatch_present".to_owned(),
            serde_json::Value::Bool(domain_dispatch_present),
        );
        extra_context.insert(
            "domain_verified".to_owned(),
            serde_json::Value::Bool(domain_verified),
        );
        extra_context.insert(
            "requires_secui_action".to_owned(),
            serde_json::Value::Bool(needs_secui),
        );

        let principal_id = derive_entity_id(
            "p",
            &owner,
            cedar_action_id,
            &sanitized_envelope.target_resource,
        );
        let resource_id = derive_entity_id(
            "r",
            &owner,
            cedar_action_id,
            &sanitized_envelope.target_resource,
        );
        let resource_kind = if cedar_action_id == "domain.send" {
            "domain"
        } else if cedar_action_id == "browser.input" {
            "browser"
        } else {
            "file"
        };
        let entities_json = serde_json::json!([
            {
                "uid": { "type": "Guanxi::Agent", "id": principal_id },
                "attrs": {
                    "owner_user_id": owner.user_id,
                    "profile_id": owner.profile_id,
                    "has_project": owner.project_id.is_some(),
                    "project_id": owner.project_id.as_deref().unwrap_or(""),
                    "is_owner_local": owner.is_owner_local,
                },
                "parents": []
            },
            {
                "uid": { "type": "Guanxi::Resource", "id": resource_id },
                "attrs": {
                    "resource_kind": resource_kind,
                },
                "parents": []
            }
        ]);

        let eval_req = PolicyEvalRequest {
            envelope: sanitized_envelope,
            scope: scope.to_owned(),
            principal_type: "Guanxi::Agent".to_owned(),
            principal_id,
            action_type: "Guanxi::Action".to_owned(),
            action_id: cedar_action_id.to_owned(),
            resource_type: "Guanxi::Resource".to_owned(),
            resource_id,
            extra_context,
            entities_json: Some(entities_json),
            taint_fact_present: facts.taint_fact_present,
            expected_generation: Some(facts.expected_generation.unwrap_or(gen_num)),
            deadline_ms: facts.deadline_ms,
            mode: facts.mode,
            effect_state: facts.effect_state,
            human_approved: false,
            model_vote_allow: false,
        };

        let pre_authorizer_prep_ns = elapsed_ns(prep_started);
        let (mut outcome, timings) = self.authorizer.evaluate_with_hook_timed(
            &eval_req,
            || self.clock.now_ms(),
            after_cedar_hook,
        );
        let prep_ns = pre_authorizer_prep_ns.saturating_add(timings.prep_ns);
        let cedar_ns = timings.cedar_ns;
        let post_extra_started = Instant::now();

        // 11. Only clean Cedar Allow proceeds to SecUI binding and TOCTOU handle sealing.
        if outcome.code != PolicyOutcomeCode::Allow {
            drop(prepared_target);
            outcome.allow_execution = false;
            if outcome.code == PolicyOutcomeCode::ExplicitForbid {
                if bank_card_hit {
                    outcome.decision.reason_code = BANK_CARD_DENY.to_owned();
                } else if cedar_action_id == "domain.send"
                    && !domain_verified
                    && owner_matches
                    && grant_valid
                    && effective_taint == TaintLevel::CleanUserIntent
                {
                    if let Some(code) = domain_deny_reason {
                        outcome.decision.reason_code = code.to_owned();
                    }
                } else if is_file_action && !path_within_allowed && owner_matches && grant_valid {
                    if let Some(code) = target_deny_reason {
                        outcome.decision.reason_code = code.to_owned();
                    }
                }
            }
            let decision = outcome.decision.clone();
            let post_fence_ns = timings
                .post_fence_ns
                .saturating_add(elapsed_ns(post_extra_started));
            return DecisionEvaluation {
                outcome,
                decision,
                timing: DecisionTiming {
                    prep_ns,
                    cedar_ns,
                    post_fence_ns,
                },
                verified_target: None,
            };
        }

        let allowed_gen = outcome.generation.unwrap_or(gen_num);
        let allowed_rev_epoch = outcome.revocation_epoch;
        if allowed_gen != gen_num || allowed_rev_epoch != rev_epoch {
            drop(prepared_target);
            let err_class = if allowed_gen != gen_num {
                PolicyErrorClass::StaleGeneration
            } else {
                PolicyErrorClass::RevokedScope
            };
            return self.post_fault_eval(
                post_extra_started,
                bundle_ver,
                gen_num,
                allowed_rev_epoch,
                err_class,
                cedar_action_id,
                scope,
                None,
                prep_ns,
                cedar_ns,
                timings.post_fence_ns,
            );
        }

        // Re-check deadline, snapshot, identity, grant, and domain binding after `after_cedar_hook`.
        let post_hook_now_ms = self.clock.now_ms();
        if let Err(err_class) = self.recheck_freshness(
            post_hook_now_ms,
            facts.deadline_ms,
            scope,
            allowed_gen,
            &snap.generation.bundle_sha256,
            allowed_rev_epoch,
            &envelope.task_id,
            &owner,
            grant_id_opt,
            grant_rec_opt.as_ref(),
            effective_trust,
            facts.domain_dispatch.as_ref(),
            effective_taint,
        ) {
            drop(prepared_target);
            return self.post_fault_eval(
                post_extra_started,
                bundle_ver,
                allowed_gen,
                self.authorizer.current_revocation_epoch(),
                err_class,
                cedar_action_id,
                scope,
                None,
                prep_ns,
                cedar_ns,
                timings.post_fence_ns,
            );
        }

        // 12. Post-Allow SecUI approval gate (never fires on ExplicitForbid/ImplicitDeny/Fault).
        if needs_secui {
            let target_descriptor = build_target_descriptor(
                cedar_action_id,
                sanitized_canonical_target.as_deref(),
                target_intent_label,
                facts.domain_dispatch.as_ref(),
                verified_origin.as_deref(),
                &envelope.target_resource,
            );
            let vault_ref_strings: Vec<String> = envelope
                .vault_refs
                .iter()
                .map(|r| r.as_str().to_owned())
                .collect();
            let has_input_binding = cedar_action_id == "browser.input"
                || envelope.context.input_field_hint.is_some()
                || envelope.context.input_text_preview.is_some()
                || facts.trusted_input_field_hint.is_some()
                || facts.trusted_input_text_preview.is_some();
            let input_binding_sha256 = has_input_binding.then(|| {
                compute_input_binding_sha256(
                    envelope.context.input_field_hint.as_deref(),
                    envelope.context.input_text_preview.as_deref(),
                    facts.trusted_input_field_hint.as_deref(),
                    facts.trusted_input_text_preview.as_deref(),
                )
            });
            let expected_binding_sha256 = compute_secui_binding_sha256(&SecUiBindingParams {
                user_id: &owner.user_id,
                profile_id: &owner.profile_id,
                project_id: owner.project_id.as_deref(),
                membership_revision: owner.membership_revision,
                peer_id: owner.peer_id.as_deref(),
                is_owner_local: owner.is_owner_local,
                grant_id: grant_id_opt.unwrap_or(""),
                action_id: &envelope.action_id,
                action_class: effective_action_class,
                required_trust: effective_trust,
                egress_zone: effective_egress,
                effective_taint,
                target_descriptor: &target_descriptor,
                sensitivity_class: effective_sensitivity,
                vault_refs: &vault_ref_strings,
                request_budget: facts.domain_dispatch.as_ref().map(|d| d.request_budget),
                input_binding_sha256: input_binding_sha256.as_deref(),
                generation: allowed_gen,
                revocation_epoch: allowed_rev_epoch,
                policy_bundle_sha256: &snap.generation.bundle_sha256,
            });

            match facts.approval_id.as_deref() {
                None => {
                    drop(prepared_target);
                    outcome.decision = PolicyDecision {
                        effect: PolicyEffect::RequireSecUiApproval,
                        reason_code: "L4_REQUIRES_SECUI".to_owned(),
                        explanation: "Действие прошло проверку политики и требует нативного подтверждения SecUI.".to_owned(),
                        matched_rule: outcome.decision.matched_rule.clone(),
                    };
                    outcome.allow_execution = false;
                    let decision = outcome.decision.clone();
                    let post_fence_ns = timings
                        .post_fence_ns
                        .saturating_add(elapsed_ns(post_extra_started));
                    return DecisionEvaluation {
                        outcome,
                        decision,
                        timing: DecisionTiming {
                            prep_ns,
                            cedar_ns,
                            post_fence_ns,
                        },
                        verified_target: None,
                    };
                }
                Some(aid) => {
                    let maybe_rec = self.secui_provider.get_approval(aid);
                    let post_secui_now_ms = self.clock.now_ms();
                    if let Err(err_class) = self.recheck_freshness(
                        post_secui_now_ms,
                        facts.deadline_ms,
                        scope,
                        allowed_gen,
                        &snap.generation.bundle_sha256,
                        allowed_rev_epoch,
                        &envelope.task_id,
                        &owner,
                        grant_id_opt,
                        grant_rec_opt.as_ref(),
                        effective_trust,
                        facts.domain_dispatch.as_ref(),
                        effective_taint,
                    ) {
                        drop(prepared_target);
                        return self.post_fault_eval(
                            post_extra_started,
                            bundle_ver,
                            allowed_gen,
                            self.authorizer.current_revocation_epoch(),
                            err_class,
                            cedar_action_id,
                            scope,
                            None,
                            prep_ns,
                            cedar_ns,
                            timings.post_fence_ns,
                        );
                    }
                    let approved_ok = maybe_rec.is_some_and(|rec| {
                        rec.approval.approved
                            && rec.approval.approval_id == aid
                            && rec.approval.trust_level >= effective_trust
                            && rec.target_descriptor == target_descriptor
                            && rec.approval.decided_at_ms <= post_secui_now_ms
                            && rec.approval.decided_at_ms < rec.expires_at_ms
                            && rec.expires_at_ms > post_secui_now_ms
                            && rec.bound_generation == allowed_gen
                            && rec.bound_revocation_epoch == allowed_rev_epoch
                            && constant_time_eq(
                                rec.approval.action_sha256.as_bytes(),
                                expected_binding_sha256.as_bytes(),
                            )
                            && constant_time_eq(
                                rec.action_sha256.as_bytes(),
                                expected_binding_sha256.as_bytes(),
                            )
                            && constant_time_eq(
                                envelope.action_sha256.as_bytes(),
                                expected_binding_sha256.as_bytes(),
                            )
                    });
                    if !approved_ok {
                        drop(prepared_target);
                        outcome.code = PolicyOutcomeCode::ExplicitForbid;
                        outcome.decision = PolicyDecision {
                            effect: PolicyEffect::Deny,
                            reason_code: "SECUI_APPROVAL_INVALID".to_owned(),
                            explanation: "Подтверждение SecUI недействительно или не привязано к текущим параметрам и поколению политики.".to_owned(),
                            matched_rule: None,
                        };
                        outcome.allow_execution = false;
                        let decision = outcome.decision.clone();
                        let post_fence_ns = timings
                            .post_fence_ns
                            .saturating_add(elapsed_ns(post_extra_started));
                        return DecisionEvaluation {
                            outcome,
                            decision,
                            timing: DecisionTiming {
                                prep_ns,
                                cedar_ns,
                                post_fence_ns,
                            },
                            verified_target: None,
                        };
                    }
                }
            }
        }

        // 13. Seal single-use TOCTOU handle only after Allow, post-fence, and SecUI verification.
        let verified_target = match prepared_target {
            Some(prepared) => {
                match finalize_after_allow(prepared, allowed_gen, allowed_rev_epoch) {
                    Ok(vt) => Some(vt),
                    Err(_) => {
                        return self.post_fault_eval(
                            post_extra_started,
                            bundle_ver,
                            allowed_gen,
                            allowed_rev_epoch,
                            PolicyErrorClass::InvalidRequest,
                            cedar_action_id,
                            scope,
                            Some("TOCTOU_TARGET_REJECTED"),
                            prep_ns,
                            cedar_ns,
                            timings.post_fence_ns,
                        );
                    }
                }
            }
            None => None,
        };

        let decision = outcome.decision.clone();
        let post_fence_ns = timings
            .post_fence_ns
            .saturating_add(elapsed_ns(post_extra_started));
        DecisionEvaluation {
            outcome,
            decision,
            timing: DecisionTiming {
                prep_ns,
                cedar_ns,
                post_fence_ns,
            },
            verified_target,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn recheck_freshness(
        &self,
        now_ms: u64,
        deadline_ms: Option<u64>,
        scope: &str,
        gen_num: u64,
        bundle_sha256: &str,
        rev_epoch: u64,
        task_id: &TaskId,
        owner: &OwnerContext,
        grant_id_opt: Option<&str>,
        initial_grant: Option<&GrantRecord>,
        effective_trust: TrustLevel,
        domain_dispatch: Option<&DomainDispatchFacts>,
        effective_taint: TaintLevel,
    ) -> Result<(), PolicyErrorClass> {
        if deadline_ms.is_some_and(|d| now_ms >= d) {
            return Err(PolicyErrorClass::TimeoutOrLateResult);
        }
        let snap = self
            .authorizer
            .active_snapshot_for_scope(scope, now_ms)
            .map_err(snapshot_error_class)?;
        if snap.generation.generation != gen_num {
            return Err(PolicyErrorClass::StaleGeneration);
        }
        if snap.revocations.revocation_epoch != rev_epoch {
            return Err(PolicyErrorClass::RevokedScope);
        }
        if self.identity_provider.resolve_identity(task_id).as_ref() != Some(owner) {
            return Err(PolicyErrorClass::RevokedScope);
        }
        let Some(grant_id) = grant_id_opt else {
            return Err(PolicyErrorClass::RevokedScope);
        };
        let Some(grant_rec) = self.grant_provider.get_grant(grant_id) else {
            return Err(PolicyErrorClass::RevokedScope);
        };
        if initial_grant.is_some_and(|init| init != &grant_rec)
            || grant_rec.revoked
            || grant_rec.owner_user_id != owner.user_id
            || grant_rec.profile_id != owner.profile_id
            || grant_rec.project_id != owner.project_id
            || grant_rec.grant.grant_id != grant_id
            || grant_rec.grant.max_trust < effective_trust
        {
            return Err(PolicyErrorClass::RevokedScope);
        }
        if grant_rec
            .grant
            .expires_at_ms
            .is_some_and(|exp| now_ms >= exp)
        {
            return Err(PolicyErrorClass::PolicyExpired);
        }
        if let Some(dispatch) = domain_dispatch {
            let binding_rec = self.domain_provider.find_binding(
                &dispatch.target_origin,
                &owner.user_id,
                &owner.profile_id,
            );
            match verify_domain_dispatch(
                dispatch,
                binding_rec.as_ref(),
                owner,
                effective_taint,
                bundle_sha256,
                now_ms,
            ) {
                Ok(()) => {}
                Err(DomainDenyCode::TtlDenied) => return Err(PolicyErrorClass::PolicyExpired),
                Err(_) => return Err(PolicyErrorClass::RevokedScope),
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn post_fault_eval(
        &self,
        post_started: Instant,
        bundle_version: &str,
        generation: u64,
        revocation_epoch: u64,
        error_class: PolicyErrorClass,
        action_label: &str,
        scope_label: &str,
        reason_override: Option<&str>,
        prep_ns: u64,
        cedar_ns: u64,
        base_post_fence_ns: u64,
    ) -> DecisionEvaluation {
        let mut outcome = self.authorizer.record_external_fault(
            post_started,
            Some(bundle_version),
            Some(generation),
            revocation_epoch,
            error_class,
            action_label,
            scope_label,
        );
        if let Some(code) = reason_override {
            outcome.decision.reason_code = code.to_owned();
        }
        let decision = outcome.decision.clone();
        let post_fence_ns = base_post_fence_ns.saturating_add(elapsed_ns(post_started));
        DecisionEvaluation {
            outcome,
            decision,
            timing: DecisionTiming {
                prep_ns,
                cedar_ns,
                post_fence_ns,
            },
            verified_target: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fault_eval(
        &self,
        prep_started: Instant,
        bundle_version: Option<&str>,
        generation: Option<u64>,
        revocation_epoch: u64,
        error_class: PolicyErrorClass,
        action_label: &str,
        scope_label: &str,
    ) -> DecisionEvaluation {
        let outcome = self.authorizer.record_external_fault(
            prep_started,
            bundle_version,
            generation,
            revocation_epoch,
            error_class,
            action_label,
            scope_label,
        );
        let decision = outcome.decision.clone();
        DecisionEvaluation {
            outcome,
            decision,
            timing: DecisionTiming {
                prep_ns: elapsed_ns(prep_started),
                cedar_ns: 0,
                post_fence_ns: 0,
            },
            verified_target: None,
        }
    }
}

impl PolicyPort for DecisionPolicyEvaluator {
    fn evaluate(&self, envelope: &ActionEnvelope) -> Result<PolicyDecision, PortError> {
        let eval = self.evaluate_action(envelope);
        if let Some(err) = eval.outcome.port_error {
            return Err(err);
        }
        Ok(eval.decision)
    }

    fn mint_subgrant(&self, _params: &MintSubgrantParams) -> Result<GrantToken, PortError> {
        Err(PortError::new(
            RpcErrorCode::POLICY_DENIED,
            "mint_subgrant is out of scope for single-action policy evaluation (#86)",
        ))
    }
}

fn map_action_and_scope(
    action_class: ActionClass,
    has_domain_context: bool,
) -> (&'static str, &'static str) {
    if has_domain_context {
        return ("domain.send", "egress");
    }
    match action_class {
        ActionClass::ReadOnly => ("file.read", "files"),
        ActionClass::DraftLocal => ("draft.write", "files"),
        ActionClass::ReversibleWorktree => ("worktree.edit", "files"),
        ActionClass::BrowserInput => ("browser.input", "browser"),
        ActionClass::ExternalWrite => ("external.write", "egress"),
        ActionClass::CriticalBiometric => ("critical.op", "critical"),
    }
}

fn derive_entity_id(
    prefix: &str,
    owner: &OwnerContext,
    cedar_action_id: &str,
    target: &str,
) -> String {
    let mut w = CanonicalWriter::new(b"guanxi.policy.entity_id.v1\0");
    w.write_str(prefix);
    w.write_str(&owner.user_id);
    w.write_str(&owner.profile_id);
    match owner.project_id.as_deref() {
        Some(p) => {
            w.write_bool(true);
            w.write_str(p);
        }
        None => w.write_bool(false),
    }
    w.write_bool(owner.is_owner_local);
    w.write_str(cedar_action_id);
    w.write_str(target);
    let hex = to_lower_hex(&w.finish_sha256());
    format!("{prefix}-{}", &hex[..16])
}

fn build_target_descriptor(
    cedar_action_id: &str,
    canonical_target_path: Option<&str>,
    target_intent_label: &str,
    domain_dispatch: Option<&DomainDispatchFacts>,
    verified_origin: Option<&str>,
    fallback_target: &str,
) -> String {
    if let Some(d) = domain_dispatch {
        return format!("domain:{}:{}:{}", d.target_origin, d.method, d.path);
    }
    if let Some(p) = canonical_target_path {
        return format!("file:{target_intent_label}:{p}");
    }
    if let Some(orig) = verified_origin {
        return format!("origin:{cedar_action_id}:{orig}:{fallback_target}");
    }
    format!("action:{cedar_action_id}:{fallback_target}")
}
