//! `PolicyPort` implementation enforcing peer revocation, `BANK_CARD_DENY`, governor pause,
//! grant attenuation, fail-closed web taint, and L4 / `CriticalBiometric` SecUI approval.

use guanxi_contract::agui::AgUiEvent;
use guanxi_contract::policy::{
    is_non_root_posix_path, is_path_within_allowed, is_safe_posix_path, mint_subgrant, ActionClass,
    ActionEnvelope, EgressZone, GrantToken, PolicyDecision, PolicyEffect, TaintLevel, TrustLevel,
};
use guanxi_contract::ports::{PolicyPort, PortError};
use guanxi_contract::rpc::{MintSubgrantParams, RpcErrorCode};
use guanxi_contract::vault_ipc::{
    contains_bank_card_input, is_sensitive_card_field, DataSensitivityClass,
};
use guanxi_contract::BANK_CARD_DENY;

use super::state::{
    check_result_budget_fits, checked_next_seq, governor_paused_error, now_unix_ms,
    safe_approval_reason, text_triggers_bank_card, validate_identifier, MAX_IDENTIFIER_LEN,
    MAX_TARGET_RESOURCE_LEN,
};
use super::MockEngine;

impl MockEngine {
    pub(crate) fn evaluate_with_budget(
        &self,
        envelope: &ActionEnvelope,
        result_budget: Option<usize>,
    ) -> Result<PolicyDecision, PortError> {
        let mut state = self.lock_state()?;

        // 1. Unconditional peer revocation (even during governor pause and with padded peer_id).
        if let Some(peer_id) = envelope.context.peer_id.as_deref() {
            if state.is_peer_revoked(peer_id) {
                return Ok(deny(
                    "PEER_REVOKED",
                    "Peer has been revoked by mesh.revoke_peer",
                    Some("PEER_REVOKED"),
                ));
            }
        }

        // 2. Unconditional BANK_CARD_DENY (before governor pause and identifier checks).
        //    Note: `target_resource` and `action_id` use ONLY `contains_bank_card_input` (never
        //    `is_sensitive_card_field`) so paths like `/workspace/src/pan.rs` are not false-banned.
        let bank_card_by_class =
            envelope.context.sensitivity_class == Some(DataSensitivityClass::BankCard);
        let bank_card_in_input = envelope
            .context
            .input_text_preview
            .as_deref()
            .is_some_and(contains_bank_card_input)
            || envelope
                .context
                .input_field_hint
                .as_deref()
                .is_some_and(is_sensitive_card_field);
        let bank_card_in_refs_or_origin = envelope
            .vault_refs
            .iter()
            .any(|vref| text_triggers_bank_card(vref.as_str()))
            || envelope
                .context
                .target_origin
                .as_deref()
                .is_some_and(text_triggers_bank_card);
        let bank_card_in_action_or_target = contains_bank_card_input(&envelope.target_resource)
            || contains_bank_card_input(&envelope.action_id);
        if bank_card_by_class
            || bank_card_in_input
            || bank_card_in_refs_or_origin
            || bank_card_in_action_or_target
        {
            return Ok(deny(
                BANK_CARD_DENY,
                "Unconditional BANK_CARD_DENY blocks bank card data in LLM/CDP context",
                Some(BANK_CARD_DENY),
            ));
        }

        // 3. Identifier hygiene (after revocation & BANK_CARD_DENY so deny invariants win).
        if let Some(peer_id) = envelope.context.peer_id.as_deref() {
            validate_identifier("peer_id", peer_id, MAX_IDENTIFIER_LEN)?;
        }
        validate_identifier("task_id", envelope.task_id.as_str(), MAX_IDENTIFIER_LEN)?;
        validate_identifier("action_id", &envelope.action_id, MAX_IDENTIFIER_LEN)?;
        validate_identifier(
            "target_resource",
            &envelope.target_resource,
            MAX_TARGET_RESOURCE_LEN,
        )?;
        validate_identifier("action_sha256", &envelope.action_sha256, MAX_IDENTIFIER_LEN)?;
        if let Some(grant_id) = envelope.context.grant_id.as_deref() {
            validate_identifier("grant_id", grant_id, MAX_IDENTIFIER_LEN)?;
        }

        // 4. Resource Governor pause gate (ReadOnly with required_trust <= L1 remains allowed).
        if state.governor_paused
            && (envelope.action_class != ActionClass::ReadOnly
                || envelope.required_trust > TrustLevel::L1)
        {
            return Err(governor_paused_error());
        }

        // 5. Grant scope verification (when grant_id is provided).
        let now_ms = now_unix_ms();
        if let Some(grant_id) = envelope.context.grant_id.as_deref() {
            let Some(grant) = state.grants.get(grant_id) else {
                return Ok(deny(
                    "UNKNOWN_GRANT",
                    "Referenced grant_id does not exist",
                    Some("UNKNOWN_GRANT"),
                ));
            };
            if grant.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                return Ok(deny(
                    "GRANT_EXPIRED",
                    "Referenced grant has expired",
                    Some("GRANT_EXPIRED"),
                ));
            }
            if !grant.max_trust.can_delegate_to(envelope.required_trust) {
                return Ok(deny(
                    "TRUST_EXCEEDS_GRANT",
                    "Action required_trust exceeds grant max_trust",
                    Some("TRUST_EXCEEDS_GRANT"),
                ));
            }
            if let Some(target) = envelope.context.canonical_target_path.as_deref() {
                if !grant
                    .allowed_paths
                    .iter()
                    .any(|allowed| is_path_within_allowed(target, allowed))
                {
                    return Ok(deny(
                        "PATH_OUTSIDE_GRANT",
                        "canonical_target_path is outside grant allowed_paths",
                        Some("PATH_OUTSIDE_GRANT"),
                    ));
                }
            }
            if let Some(wt) = envelope.context.worktree_path.as_deref() {
                if !grant
                    .allowed_paths
                    .iter()
                    .any(|allowed| is_path_within_allowed(wt, allowed))
                {
                    return Ok(deny(
                        "PATH_OUTSIDE_GRANT",
                        "worktree_path is outside grant allowed_paths",
                        Some("PATH_OUTSIDE_GRANT"),
                    ));
                }
            }
            if envelope.context.canonical_target_path.is_none() {
                if !is_traversal_free_target(&envelope.target_resource) {
                    let code = if envelope.target_resource.starts_with('/') {
                        "PATH_OUTSIDE_GRANT"
                    } else {
                        "INVALID_PATH"
                    };
                    return Ok(deny(
                        code,
                        "target_resource contains unsafe path traversal",
                        Some(code),
                    ));
                }
                if envelope.target_resource.starts_with('/')
                    && !grant
                        .allowed_paths
                        .iter()
                        .any(|allowed| is_path_within_allowed(&envelope.target_resource, allowed))
                {
                    return Ok(deny(
                        "PATH_OUTSIDE_GRANT",
                        "target_resource path is outside grant allowed_paths",
                        Some("PATH_OUTSIDE_GRANT"),
                    ));
                }
            }
        }

        // 6. Fail-closed web/external taint enforcement via context.effective_taint().
        if envelope.context.effective_taint() != TaintLevel::CleanUserIntent {
            if !envelope.vault_refs.is_empty() {
                return Ok(deny(
                    "WEB_TAINT_DENIED",
                    "Fail-closed taint policy denied vault_refs access under tainted context",
                    Some("WEB_TAINT_DENIED"),
                ));
            }

            if envelope.required_trust <= TrustLevel::L1
                && envelope.context.egress_zone == EgressZone::ZeroEgress
            {
                if envelope.action_class == ActionClass::ReadOnly
                    && envelope
                        .context
                        .canonical_target_path
                        .as_deref()
                        .map_or_else(
                            || is_traversal_free_target(&envelope.target_resource),
                            is_safe_posix_path,
                        )
                    && envelope
                        .context
                        .worktree_path
                        .as_deref()
                        .is_none_or(is_non_root_posix_path)
                {
                    return Ok(allow(
                        "WEB_TAINT_READ_ONLY_ALLOW",
                        "Tainted context allowed for zero-egress L0/L1 read-only action",
                        Some("WEB_TAINT_READ_ONLY_ALLOW"),
                    ));
                }

                if envelope.action_class == ActionClass::DraftLocal {
                    if let Some(wt) = envelope.context.worktree_path.as_deref() {
                        let wt_ok = is_non_root_posix_path(wt);
                        let target_ok = target_within_worktree(envelope, wt);
                        if wt_ok && target_ok {
                            return Ok(allow(
                                "WEB_TAINT_READ_ONLY_ALLOW",
                                "Tainted context allowed for zero-egress L0/L1 local draft",
                                Some("WEB_TAINT_READ_ONLY_ALLOW"),
                            ));
                        }
                    }
                }
            }

            if envelope.required_trust == TrustLevel::L2
                && envelope.action_class == ActionClass::ReversibleWorktree
                && envelope.context.egress_zone == EgressZone::ZeroEgress
            {
                if let Some(wt) = envelope.context.worktree_path.as_deref() {
                    let wt_ok = is_non_root_posix_path(wt);
                    let target_ok = target_within_worktree(envelope, wt);
                    if wt_ok && target_ok {
                        return Ok(allow(
                            "WEB_TAINT_L2_WORKTREE_ALLOW",
                            "Tainted context allowed for zero-egress L2 reversible worktree",
                            Some("WEB_TAINT_L2_WORKTREE_ALLOW"),
                        ));
                    }
                }
            }

            return Ok(deny(
                "WEB_TAINT_DENIED",
                "Fail-closed taint policy denied action outside zero-egress L0/L1 or L2 worktree",
                Some("WEB_TAINT_DENIED"),
            ));
        }

        // 7. Unconditional POSIX path hygiene for grant_id: None + CleanUserIntent.
        if envelope.context.grant_id.is_none()
            && (envelope
                .context
                .canonical_target_path
                .as_deref()
                .map_or_else(
                    || !is_traversal_free_target(&envelope.target_resource),
                    |p| !is_safe_posix_path(p),
                )
                || envelope
                    .context
                    .worktree_path
                    .as_deref()
                    .is_some_and(|p| !is_non_root_posix_path(p)))
        {
            return Ok(deny(
                "INVALID_PATH",
                "Unsafe POSIX path rejected (must be absolute without '.', '..', '\\', or NUL)",
                Some("INVALID_PATH"),
            ));
        }

        // 8. L4 or CriticalBiometric actions require native SecUI biometric/PIN approval.
        if envelope.required_trust == TrustLevel::L4
            || envelope.action_class == ActionClass::CriticalBiometric
        {
            let decision = PolicyDecision {
                effect: PolicyEffect::RequireSecUiApproval,
                reason_code: "L4_REQUIRES_SECUI".to_owned(),
                explanation: "L4 action requires native SecUI biometric or PIN approval".to_owned(),
                matched_rule: Some("L4_REQUIRES_SECUI".to_owned()),
            };
            check_result_budget_fits(
                result_budget,
                |w| serde_json::to_writer(w, &decision),
                "policy.evaluate response exceeds MAX_FRAME_BYTES",
            )?;
            let approval_seq = state.next_approval_seq;
            let event_seq = state.peek_checked_event_seq(0)?;
            let approval_id = format!("mock-approval-{approval_seq}");
            let event = AgUiEvent::ApprovalRequested {
                approval_id,
                task_id: envelope.task_id.clone(),
                action_sha256: envelope.action_sha256.clone(),
                localized_reason: safe_approval_reason(
                    &envelope.action_id,
                    &envelope.target_resource,
                ),
                trust_level: TrustLevel::L4,
            };
            let prepared = state.prepare_checked_agui_event(event, event_seq)?;
            let _ = checked_next_seq(&mut state.next_approval_seq, "approval sequence counter")?;
            if let Some(stored) = prepared {
                state.push_prepared_agui_event(stored);
            }
            return Ok(decision);
        }

        // 9. Default allow for clean in-scope actions in mock mode.
        Ok(allow(
            "MOCK_ALLOW",
            "Allowed by guanxid in-memory mock policy engine",
            Some("MOCK_ALLOW"),
        ))
    }

    pub(crate) fn mint_subgrant_with_budget(
        &self,
        params: &MintSubgrantParams,
        result_budget: Option<usize>,
    ) -> Result<GrantToken, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        validate_identifier(
            "parent_grant_id",
            &params.parent_grant_id,
            MAX_IDENTIFIER_LEN,
        )?;
        validate_identifier(
            "requested_grant_id",
            &params.request.requested_grant_id,
            MAX_IDENTIFIER_LEN,
        )?;

        let parent = state
            .grants
            .get(&params.parent_grant_id)
            .ok_or_else(|| PortError::new(RpcErrorCode::NOT_FOUND, "parent grant not found"))?;
        // Reject delegation from an expired parent (do NOT reject expired child when parent has no expiry).
        if parent.expires_at_ms.is_some_and(|exp| now_unix_ms() >= exp) {
            return Err(PortError::new(
                RpcErrorCode::POLICY_DENIED,
                "parent grant has expired",
            ));
        }

        // Run attenuation checks BEFORE checking grant_id existence so escalation / self-delegation
        // targeting an existing ID (e.g. "root") returns POLICY_DENIED (-32001), not INVALID_PARAMS.
        let child = mint_subgrant(parent, &params.request)?;

        if state.grants.contains_key(&child.grant_id) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "requested grant_id already exists",
            ));
        }
        if state.grants.len() >= self.config.max_grants {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "grant capacity limit exceeded",
            ));
        }
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &child),
            "mint_subgrant response exceeds MAX_FRAME_BYTES",
        )?;

        state.grants.insert(child.grant_id.clone(), child.clone());
        Ok(child)
    }
}

impl PolicyPort for MockEngine {
    fn evaluate(&self, envelope: &ActionEnvelope) -> Result<PolicyDecision, PortError> {
        self.evaluate_with_budget(envelope, crate::rpc::default_ok_result_byte_budget())
    }

    fn mint_subgrant(&self, params: &MintSubgrantParams) -> Result<GrantToken, PortError> {
        self.mint_subgrant_with_budget(params, crate::rpc::default_ok_result_byte_budget())
    }
}

fn is_traversal_free_target(target: &str) -> bool {
    if target.starts_with('/') {
        is_safe_posix_path(target)
    } else {
        !target.contains('\\') && target.split('/').all(|seg| seg != "." && seg != "..")
    }
}

fn target_within_worktree(envelope: &ActionEnvelope, wt: &str) -> bool {
    match envelope.context.canonical_target_path.as_deref() {
        Some(target) => is_path_within_allowed(target, wt),
        None if envelope.target_resource.starts_with('/') => {
            is_path_within_allowed(&envelope.target_resource, wt)
        }
        None => is_traversal_free_target(&envelope.target_resource),
    }
}

fn allow(reason_code: &str, explanation: &str, matched_rule: Option<&str>) -> PolicyDecision {
    PolicyDecision {
        effect: PolicyEffect::Allow,
        reason_code: reason_code.to_owned(),
        explanation: explanation.to_owned(),
        matched_rule: matched_rule.map(str::to_owned),
    }
}

fn deny(reason_code: &str, explanation: &str, matched_rule: Option<&str>) -> PolicyDecision {
    PolicyDecision {
        effect: PolicyEffect::Deny,
        reason_code: reason_code.to_owned(),
        explanation: explanation.to_owned(),
        matched_rule: matched_rule.map(str::to_owned),
    }
}
