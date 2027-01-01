//! Unit tests for `MockEngine` covering all 8 ports and Wave 3 security/atomicity regressions.

use std::collections::BTreeMap;

use guanxi_contract::agui::{AgUiEvent, PanelActionCallback};
use guanxi_contract::capability::CapabilityInvocation;
use guanxi_contract::governor::PauseCommand;
use guanxi_contract::memory_otel::{MemoryDecayClass, MemoryEntry, MemoryTier};
use guanxi_contract::mesh_ops::{
    FencingEpoch, LeaseScope, PeerRevokeCommand, QuotaEntryState, TaskLocality,
};
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, PolicyEffect, PolicyRequestContext,
    SubgrantRequest, TaintLevel, TrustLevel,
};
use guanxi_contract::ports::{
    AgUiPort, CapabilityPort, GovernorPort, MemoryPort, MeshOpsPort, PolicyPort, TaskHandoffPort,
    VaultPort,
};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, ConfirmT2Request, MemoryQueryRequest, MintSubgrantParams,
    PollEventsRequest, RpcErrorCode, MAX_FRAME_BYTES,
};
use guanxi_contract::task_handoff::{
    ActorRole, TaskId, TaskJournalEntry, TaskSpec, TaskState, VerifierOutcome, VerifierVerdict,
};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultMode, VaultRef, VaultResolveRequest};
use guanxi_contract::{BANK_CARD_DENY, CONTRACT_VERSION, MAX_SAFE_JS_INT};

use super::*;

fn base_context() -> PolicyRequestContext {
    PolicyRequestContext {
        grant_id: None,
        web_tainted: false,
        taint_level: TaintLevel::CleanUserIntent,
        egress_zone: EgressZone::ZeroEgress,
        worktree_path: None,
        canonical_target_path: None,
        peer_id: None,
        target_origin: None,
        sensitivity_class: None,
        input_field_hint: None,
        input_text_preview: None,
    }
}

fn base_envelope(
    action_class: ActionClass,
    required_trust: TrustLevel,
    context: PolicyRequestContext,
) -> ActionEnvelope {
    ActionEnvelope {
        action_id: "act-1".to_owned(),
        task_id: TaskId::new("task-1").unwrap(),
        action_class,
        required_trust,
        target_resource: "/workspace/file.rs".to_owned(),
        vault_refs: vec![],
        context,
        action_sha256: "0123456789abcdef".to_owned(),
    }
}

fn pause_cmd() -> PauseCommand {
    PauseCommand {
        reason: "test pause".to_owned(),
        requested_by: "unit-test".to_owned(),
        unload_vram: false,
        issued_at_ms: 1_734_437_200_000,
    }
}

fn sample_task_spec(id: &str) -> TaskSpec {
    TaskSpec {
        task_id: TaskId::new(id).unwrap(),
        parent_task_id: None,
        goal: "Verify task lifecycle".to_owned(),
        acceptance_criteria: vec!["step-a".to_owned(), "step-b".to_owned()],
        budget: BudgetEnvelope {
            max_usd_micros: 100_000,
            max_tokens: 10_000,
            max_wall_time_ms: 60_000,
            max_steps: 10,
        },
        locality: TaskLocality::Migratable,
        lease_scope: LeaseScope::LocalSingleNode,
        constraints: vec![],
    }
}

fn sample_memory(id: &str, tier: MemoryTier, content: &str) -> MemoryEntry {
    MemoryEntry {
        memory_id: id.to_owned(),
        tier,
        decay_class: MemoryDecayClass::Semantic,
        content: content.to_owned(),
        source_task_id: Some(TaskId::new("task-1").unwrap()),
        confidence: 0.9,
        created_at_ms: 1_734_437_200_000,
        confirmed_by: None,
    }
}

#[test]
fn fail_closed_web_taint_covers_all_critical_edge_cases() {
    let engine = MockEngine::new(MockServerConfig::default());

    // 1. L2 + web_tainted + worktree_path = "/" MUST be denied.
    let mut ctx = base_context();
    ctx.web_tainted = true;
    ctx.worktree_path = Some("/".to_owned());
    let dec = engine
        .evaluate(&base_envelope(
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            ctx,
        ))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

    // 2. L2 + web_tainted + grant_id: None + traversal canonical_target_path MUST be denied.
    let mut ctx = base_context();
    ctx.web_tainted = true;
    ctx.worktree_path = Some("/tmp/wt".to_owned());
    ctx.canonical_target_path = Some("/tmp/wt/../etc/passwd".to_owned());
    let dec = engine
        .evaluate(&base_envelope(
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            ctx,
        ))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

    // 3. Valid L2 + web_tainted + non-root worktree + target inside worktree MUST allow.
    let mut ctx = base_context();
    ctx.web_tainted = true;
    ctx.worktree_path = Some("/tmp/wt".to_owned());
    ctx.canonical_target_path = Some("/tmp/wt/src/lib.rs".to_owned());
    let dec = engine
        .evaluate(&base_envelope(
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            ctx,
        ))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Allow);
    assert_eq!(dec.reason_code, "WEB_TAINT_L2_WORKTREE_ALLOW");

    // 4. L1 + web_tainted + grant_id: None + traversal path MUST be denied.
    let mut ctx = base_context();
    ctx.web_tainted = true;
    ctx.canonical_target_path = Some("/workspace/../etc/passwd".to_owned());
    let dec = engine
        .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L1, ctx))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

    // 5. L1 + web_tainted + ExternalWrite MUST be denied.
    let mut ctx = base_context();
    ctx.web_tainted = true;
    let dec = engine
        .evaluate(&base_envelope(
            ActionClass::ExternalWrite,
            TrustLevel::L1,
            ctx,
        ))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

    // 6. CleanUserIntent + grant_id: None + traversal path MUST be denied (INVALID_PATH).
    let mut ctx = base_context();
    ctx.canonical_target_path = Some("/tmp/wt/../etc/passwd".to_owned());
    let dec = engine
        .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "INVALID_PATH");

    // 7. Contradictory taint_level = UntrustedExternal with web_tainted = false stays tainted.
    let mut ctx = base_context();
    ctx.taint_level = TaintLevel::UntrustedExternal;
    ctx.egress_zone = EgressZone::PublicWeb;
    let dec = engine
        .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

    // 8. L1 + DraftLocal + web_tainted + worktree_path = "/" MUST be denied.
    let mut ctx = base_context();
    ctx.web_tainted = true;
    ctx.worktree_path = Some("/".to_owned());
    let dec = engine
        .evaluate(&base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

    // 9. CleanUserIntent + grant_id: None + worktree_path = "/" MUST be denied (INVALID_PATH).
    let mut ctx = base_context();
    ctx.worktree_path = Some("/".to_owned());
    let dec = engine
        .evaluate(&base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "INVALID_PATH");

    // 10. F-25d: L1 + DraftLocal + web_tainted requires worktree_path containment.
    let mut ctx_no_wt = base_context();
    ctx_no_wt.web_tainted = true;
    ctx_no_wt.canonical_target_path = Some("/etc/passwd".to_owned());
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::DraftLocal,
                TrustLevel::L1,
                ctx_no_wt
            ))
            .unwrap()
            .reason_code,
        "WEB_TAINT_DENIED"
    );
    let mut ctx_outside_wt = base_context();
    ctx_outside_wt.web_tainted = true;
    ctx_outside_wt.worktree_path = Some("/tmp/wt".to_owned());
    ctx_outside_wt.canonical_target_path = Some("/etc/passwd".to_owned());
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::DraftLocal,
                TrustLevel::L1,
                ctx_outside_wt
            ))
            .unwrap()
            .reason_code,
        "WEB_TAINT_DENIED"
    );
    let mut ctx_inside_wt = base_context();
    ctx_inside_wt.web_tainted = true;
    ctx_inside_wt.worktree_path = Some("/tmp/wt".to_owned());
    ctx_inside_wt.canonical_target_path = Some("/tmp/wt/draft.md".to_owned());
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::DraftLocal,
                TrustLevel::L1,
                ctx_inside_wt
            ))
            .unwrap()
            .effect,
        PolicyEffect::Allow
    );

    // 11. F-25b: Tainted context with vault_refs MUST be denied even for ReadOnly L0.
    let mut env_vault = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, {
        let mut c = base_context();
        c.taint_level = TaintLevel::UntrustedWeb;
        c
    });
    env_vault.vault_refs = vec![VaultRef::parse("vault://github/pat").unwrap()];
    let dec_v = engine.evaluate(&env_vault).unwrap();
    assert_eq!(dec_v.effect, PolicyEffect::Deny);
    assert_eq!(dec_v.reason_code, "WEB_TAINT_DENIED");
}

#[test]
fn bank_card_input_and_hint_denied_across_all_action_classes_even_when_paused() {
    let engine = MockEngine::new(MockServerConfig::default());
    engine.pause_all(&pause_cmd()).unwrap();

    for class in [
        ActionClass::ReadOnly,
        ActionClass::DraftLocal,
        ActionClass::ReversibleWorktree,
        ActionClass::ExternalWrite,
        ActionClass::CriticalBiometric,
        ActionClass::BrowserInput,
    ] {
        let mut ctx_pan = base_context();
        ctx_pan.input_text_preview = Some("4111-1111-1111-1111".to_owned());
        let dec = engine
            .evaluate(&base_envelope(class, TrustLevel::L3, ctx_pan))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, BANK_CARD_DENY);

        let mut ctx_hint = base_context();
        ctx_hint.input_field_hint = Some("cc-number".to_owned());
        let dec_h = engine
            .evaluate(&base_envelope(class, TrustLevel::L2, ctx_hint))
            .unwrap();
        assert_eq!(dec_h.effect, PolicyEffect::Deny);
        assert_eq!(dec_h.reason_code, BANK_CARD_DENY);
    }
}

#[test]
fn policy_evaluate_f25_biometric_refs_target_resource_fp_and_grant_path() {
    let engine = MockEngine::new(MockServerConfig::default());

    // F-25a: CriticalBiometric with required_trust < L4 MUST require SecUI approval.
    let dec_bio = engine
        .evaluate(&base_envelope(
            ActionClass::CriticalBiometric,
            TrustLevel::L2,
            base_context(),
        ))
        .unwrap();
    assert_eq!(dec_bio.effect, PolicyEffect::RequireSecUiApproval);
    assert_eq!(dec_bio.reason_code, "L4_REQUIRES_SECUI");

    // F-25c: BANK_CARD_DENY on vault_refs, target_origin, target_resource PAN, action_id PAN.
    let mut env_ref = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, base_context());
    env_ref.vault_refs = vec![VaultRef::parse("vault://pay/card_number").unwrap()];
    assert_eq!(
        engine.evaluate(&env_ref).unwrap().reason_code,
        BANK_CARD_DENY
    );

    let mut ctx_origin = base_context();
    ctx_origin.target_origin = Some("https://pay.example.com/cvv".to_owned());
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::ReadOnly,
                TrustLevel::L0,
                ctx_origin
            ))
            .unwrap()
            .reason_code,
        BANK_CARD_DENY
    );

    let mut env_pan_target = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, base_context());
    env_pan_target.target_resource = "4111-1111-1111-1111".to_owned();
    assert_eq!(
        engine.evaluate(&env_pan_target).unwrap().reason_code,
        BANK_CARD_DENY
    );

    // FP invariant: `/workspace/src/pan.rs` MUST NOT false-trigger BANK_CARD_DENY.
    let mut env_fp = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, base_context());
    env_fp.target_resource = "/workspace/src/pan.rs".to_owned();
    env_fp.action_id = "edit_pan_module".to_owned();
    assert_eq!(
        engine.evaluate(&env_fp).unwrap().effect,
        PolicyEffect::Allow
    );

    // F-25d: With grant_id and omitted path fields, target_resource starting with '/' is checked
    // against grant.allowed_paths, while non-absolute URIs/labels remain allowed.
    let mut ctx_grant = base_context();
    ctx_grant.grant_id = Some("root".to_owned());
    let mut env_outside = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_grant.clone());
    env_outside.target_resource = "/etc/shadow".to_owned();
    assert_eq!(
        engine.evaluate(&env_outside).unwrap().reason_code,
        "PATH_OUTSIDE_GRANT"
    );
    for non_posix in [
        "policy/update",
        "https://checkout.example.com",
        "vault://prod/signing",
    ] {
        let mut env_ok = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_grant.clone());
        env_ok.target_resource = non_posix.to_owned();
        assert_eq!(
            engine.evaluate(&env_ok).unwrap().effect,
            PolicyEffect::Allow,
            "non-absolute target_resource {non_posix:?} must stay allowed"
        );
    }

    // F-04 / F-25c: ApprovalRequested localized_reason is bounded and PAN-free.
    let mut env_l4 = base_envelope(
        ActionClass::CriticalBiometric,
        TrustLevel::L4,
        base_context(),
    );
    env_l4.target_resource = "a".repeat(2_000);
    assert_eq!(
        engine.evaluate(&env_l4).unwrap().effect,
        PolicyEffect::RequireSecUiApproval
    );
    let polled = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(50),
        })
        .unwrap();
    let appr = polled
        .events
        .iter()
        .find_map(|e| match &e.event {
            AgUiEvent::ApprovalRequested {
                localized_reason, ..
            } => Some(localized_reason),
            _ => None,
        })
        .expect("ApprovalRequested emitted");
    assert!(appr.len() <= 200);
}

#[test]
fn governor_paused_matrix_covers_all_allowed_and_blocked_port_methods() {
    let engine = MockEngine::new(MockServerConfig::default());
    let tid = TaskId::new("task-paused-matrix").unwrap();
    engine
        .create_task(sample_task_spec("task-paused-matrix"))
        .unwrap();
    engine
        .put(sample_memory(
            "mem-paused-1",
            MemoryTier::T2Proposed,
            "draft",
        ))
        .unwrap();
    engine.pause_all(&pause_cmd()).unwrap();

    // Always allowed while paused:
    assert!(engine.system_health().unwrap().governor_paused);
    assert_eq!(engine.system_version().contract_version, CONTRACT_VERSION);
    assert!(engine.snapshot().unwrap().governor_paused);
    assert!(engine.list().is_ok());
    assert!(engine.get_handoff(&tid).is_ok());
    assert!(engine
        .query_prompt(&MemoryQueryRequest {
            query: "".to_owned(),
            limit: Some(10),
        })
        .is_ok());
    assert!(engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(10),
        })
        .is_ok());
    assert!(engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "peer-paused-ok".to_owned(),
            reason: "revoke during pause".to_owned(),
            issued_at_ms: 1_734_437_200_000,
            sla_ms: 500,
        })
        .is_ok());
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::ReadOnly,
                TrustLevel::L1,
                base_context()
            ))
            .unwrap()
            .effect,
        PolicyEffect::Allow
    );

    // Blocked with -32002 GOVERNOR_PAUSED while paused:
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::DraftLocal,
                TrustLevel::L1,
                base_context()
            ))
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::ReadOnly,
                TrustLevel::L2,
                base_context()
            ))
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .mint_subgrant(&MintSubgrantParams {
                parent_grant_id: "root".to_owned(),
                request: SubgrantRequest {
                    requested_grant_id: "sub-paused".to_owned(),
                    max_trust: TrustLevel::L1,
                    allowed_paths: vec!["/workspace".to_owned()],
                    budget: BudgetEnvelope {
                        max_usd_micros: 1_000,
                        max_tokens: 1_000,
                        max_wall_time_ms: 1_000,
                        max_steps: 2,
                    },
                    expires_at_ms: None,
                },
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://github/ok").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: None,
                target_origin: None,
                sensitivity_class: None,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .create_task(sample_task_spec("task-blocked"))
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .acquire_lease(&AcquireLeaseRequest {
                task_id: tid.clone(),
                scope: LeaseScope::LocalSingleNode,
                expected_epoch: None,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .append_journal(TaskJournalEntry {
                entry_id: "e-p".to_owned(),
                task_id: tid,
                step_index: 0,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Executor,
                summary: "blocked".to_owned(),
                artifacts: vec![],
                verdict: None,
                timestamp_ms: 1_734_437_200_000,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .put(sample_memory("mem-paused-2", MemoryTier::T1, "blocked"))
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .confirm_t2(&ConfirmT2Request {
                memory_id: "mem-paused-1".to_owned(),
                confirmed_by: "owner".to_owned(),
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .invoke(&CapabilityInvocation::TypedInvoke {
                capability_id: "mock.echo".to_owned(),
                payload: serde_json::json!({"ok": true}),
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );
    assert_eq!(
        engine
            .submit_panel_action(&PanelActionCallback {
                panel_id: "panel-mock-welcome".to_owned(),
                action_id: "pause_all".to_owned(),
                form_values: BTreeMap::new(),
                submitted_at_ms: 1_734_437_200_000,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::GOVERNOR_PAUSED
    );

    // F-53: Resume emits symmetric ResourceSnapshotUpdated event.
    let pre_resume = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .unwrap();
    assert!(!engine.resume().unwrap().paused);
    let post_resume = engine
        .poll_events(&PollEventsRequest {
            since_seq: pre_resume.next_seq,
            limit: Some(100),
        })
        .unwrap();
    assert!(post_resume.events.iter().any(|e| matches!(
        &e.event,
        AgUiEvent::ResourceSnapshotUpdated { snapshot } if !snapshot.governor_paused
    )));
}

#[test]
fn bank_card_and_peer_revoked_precede_governor_pause_and_cover_all_classes() {
    let engine = MockEngine::new(MockServerConfig::default());

    engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "peer-bad".to_owned(),
            reason: "compromised".to_owned(),
            issued_at_ms: 1_734_437_200_000,
            sla_ms: 500,
        })
        .unwrap();
    engine.pause_all(&pause_cmd()).unwrap();

    // Revoked peer denied even when paused, even with trailing whitespace (F-28).
    for candidate in ["peer-bad", "peer-bad "] {
        let mut ctx = base_context();
        ctx.peer_id = Some(candidate.to_owned());
        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ExternalWrite,
                TrustLevel::L4,
                ctx,
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "PEER_REVOKED");
    }

    for class in [
        ActionClass::ReadOnly,
        ActionClass::DraftLocal,
        ActionClass::ReversibleWorktree,
        ActionClass::ExternalWrite,
        ActionClass::CriticalBiometric,
        ActionClass::BrowserInput,
    ] {
        let mut ctx = base_context();
        ctx.sensitivity_class = Some(DataSensitivityClass::BankCard);
        let dec = engine
            .evaluate(&base_envelope(class, TrustLevel::L3, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, BANK_CARD_DENY);
        assert_eq!(dec.matched_rule.as_deref(), Some(BANK_CARD_DENY));
    }

    let err = engine
        .evaluate(&base_envelope(
            ActionClass::ReadOnly,
            TrustLevel::L4,
            base_context(),
        ))
        .unwrap_err();
    assert_eq!(err.code, RpcErrorCode::GOVERNOR_PAUSED);

    let dec = engine
        .evaluate(&base_envelope(
            ActionClass::ReadOnly,
            TrustLevel::L1,
            base_context(),
        ))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Allow);

    // Vault resolve_ref: BANK_CARD_DENY via sensitivity_class and target_origin BEFORE pause & origin check.
    let err_class = engine
        .resolve_ref(&VaultResolveRequest {
            vault_ref: VaultRef::parse("vault://billing/primary").unwrap(),
            requested_mode: VaultMode::ReverseProxyOAuth2,
            target_host: Some("api.example.com".to_owned()),
            target_origin: Some("https://api.example.com".to_owned()),
            sensitivity_class: Some(DataSensitivityClass::BankCard),
        })
        .unwrap_err();
    assert_eq!(err_class.code, RpcErrorCode::BANK_CARD_DENY);

    let err_origin = engine
        .resolve_ref(&VaultResolveRequest {
            vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
            requested_mode: VaultMode::ReverseProxyOAuth2,
            target_host: None,
            target_origin: Some("https://pay.example.com/card-number".to_owned()),
            sensitivity_class: None,
        })
        .unwrap_err();
    assert_eq!(err_origin.code, RpcErrorCode::BANK_CARD_DENY);

    // F-27: Invalid origins / CRLF host / host mismatch -> INVALID_PARAMS (-32602).
    for (host, origin) in [
        (None, Some("http://169.254.169.254/latest")),
        (Some("api.github.com\r\nX-Inject: 1"), None),
        (Some("127.0.0.1"), None),
        (Some("evil.example.com"), Some("https://api.github.com")),
    ] {
        let err = engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: host.map(str::to_owned),
                target_origin: origin.map(str::to_owned),
                sensitivity_class: None,
            })
            .unwrap_err();
        assert_eq!(
            err.code,
            RpcErrorCode::INVALID_PARAMS,
            "expected INVALID_PARAMS for host={host:?}, origin={origin:?}"
        );
    }

    let err_paused = engine
        .resolve_ref(&VaultResolveRequest {
            vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
            requested_mode: VaultMode::ReverseProxyOAuth2,
            target_host: Some("api.github.com".to_owned()),
            target_origin: Some("https://api.github.com".to_owned()),
            sensitivity_class: None,
        })
        .unwrap_err();
    assert_eq!(err_paused.code, RpcErrorCode::GOVERNOR_PAUSED);

    // F-27: Valid host + origin keep separate entries (case-insensitive host match).
    engine.resume().unwrap();
    let res = engine
        .resolve_ref(&VaultResolveRequest {
            vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
            requested_mode: VaultMode::ReverseProxyOAuth2,
            target_host: Some("api.github.com".to_owned()),
            target_origin: Some("https://api.github.com".to_owned()),
            sensitivity_class: None,
        })
        .unwrap();
    assert_eq!(
        res.egress_allowlist,
        vec![
            "api.github.com".to_owned(),
            "https://api.github.com".to_owned(),
        ]
    );

    // F-29: memory.put BANK_CARD_DENY precedes governor pause; benign pan.rs/company pass.
    engine.pause_all(&pause_cmd()).unwrap();
    let mem_card_err = engine
        .put(sample_memory(
            "mem-card",
            MemoryTier::T2Proposed,
            "card 4111-1111-1111-1111",
        ))
        .unwrap_err();
    assert_eq!(mem_card_err.code, RpcErrorCode::BANK_CARD_DENY);
    assert!(!mem_card_err.message.contains("4111"));

    // Capability mock.browser.input: BANK_CARD_DENY + F-05 fail-closed parse BEFORE pause.
    let err_num = engine
        .invoke(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.browser.input".to_owned(),
            payload: serde_json::json!({ "nested": [4111_1111_1111_1111u64] }),
        })
        .unwrap_err();
    assert_eq!(err_num.code, RpcErrorCode::BANK_CARD_DENY);

    let err_cli = engine
        .invoke(&CapabilityInvocation::CapCliRun {
            capability_id: "mock.browser.input".to_owned(),
            args_json: r#"{"field":"cc-csc","val":"123"}"#.to_owned(),
        })
        .unwrap_err();
    assert_eq!(err_cli.code, RpcErrorCode::BANK_CARD_DENY);

    let err_escaped = engine
        .invoke(&CapabilityInvocation::CapCliRun {
            capability_id: "mock.browser.input".to_owned(),
            args_json: r#"{"field":"\u0063c-number","val":"\u0034111111111111111"}"#.to_owned(),
        })
        .unwrap_err();
    assert_eq!(
        err_escaped.code,
        RpcErrorCode::BANK_CARD_DENY,
        "valid JSON with unicode escapes must still trigger BANK_CARD_DENY"
    );
    let err_broken = engine
        .invoke(&CapabilityInvocation::CapCliRun {
            capability_id: "mock.browser.input".to_owned(),
            args_json: r#"{"field":"\u0063c-number","val":"\u0034111111111111111"#.to_owned(),
        })
        .unwrap_err();
    assert_eq!(err_broken.code, RpcErrorCode::INVALID_PARAMS);

    let deep = format!(
        "{}{}{}",
        "[".repeat(130),
        r#"{"\u0063vv":"123"}"#,
        "]".repeat(130)
    );
    let err_deep = engine
        .invoke(&CapabilityInvocation::CapCliRun {
            capability_id: "mock.browser.input".to_owned(),
            args_json: deep,
        })
        .unwrap_err();
    assert_eq!(err_deep.code, RpcErrorCode::INVALID_PARAMS);

    engine.resume().unwrap();
    engine
        .put(sample_memory(
            "mem-fp",
            MemoryTier::T1,
            "edited /workspace/src/pan.rs for our company",
        ))
        .unwrap();
}

#[test]
fn task_state_transitions_fencing_cas_and_f30_regression_reopen() {
    let engine = MockEngine::new(MockServerConfig::default());

    let rec = engine.create_task(sample_task_spec("task-life")).unwrap();
    assert_eq!(rec.state, TaskState::Pending);
    assert_eq!(rec.fencing_epoch, FencingEpoch::new(1));

    // 0-entry handoff has zeroed compaction counters.
    let h0 = engine
        .get_handoff(&TaskId::new("task-life").unwrap())
        .unwrap();
    assert_eq!(h0.from_cycle, 0);
    assert_eq!(h0.to_cycle, 1);
    assert!(h0.confirmed_progress.is_empty());
    assert_eq!(h0.open_requirements, vec!["step-a", "step-b"]);
    assert_eq!(h0.compaction.original_tokens, 0);
    assert_eq!(h0.compaction.compacted_tokens, 0);
    assert_eq!(h0.compaction.preserved_requirements_count, 0);

    // Acquire LocalSingleNode lease -> Pending -> Running.
    let lease = engine
        .acquire_lease(&AcquireLeaseRequest {
            task_id: TaskId::new("task-life").unwrap(),
            scope: LeaseScope::LocalSingleNode,
            expected_epoch: None,
        })
        .unwrap();
    assert_eq!(lease.fencing_epoch, FencingEpoch::new(1));
    assert_eq!(engine.snapshot().unwrap().active_workers, 1);

    // Pause -> Running -> PausedByGovernor.
    let pack = engine.pause_all(&pause_cmd()).unwrap();
    assert_eq!(pack.active_leases_parked, 1);
    assert_eq!(engine.snapshot().unwrap().active_workers, 0);

    // Resume -> PausedByGovernor -> Running.
    engine.resume().unwrap();
    assert_eq!(engine.snapshot().unwrap().active_workers, 1);

    // FleetLinearizable CAS mismatch -> FENCING_CONFLICT.
    let err = engine
        .acquire_lease(&AcquireLeaseRequest {
            task_id: TaskId::new("task-life").unwrap(),
            scope: LeaseScope::FleetLinearizable,
            expected_epoch: Some(FencingEpoch::new(99)),
        })
        .unwrap_err();
    assert_eq!(err.code, RpcErrorCode::FENCING_CONFLICT);
    assert_eq!(err.data, Some(serde_json::json!({ "current_epoch": 1 })));

    let lease2 = engine
        .acquire_lease(&AcquireLeaseRequest {
            task_id: TaskId::new("task-life").unwrap(),
            scope: LeaseScope::FleetLinearizable,
            expected_epoch: Some(FencingEpoch::new(1)),
        })
        .unwrap();
    assert_eq!(lease2.fencing_epoch, FencingEpoch::new(2));

    let entry0 = TaskJournalEntry {
        entry_id: "e-0".to_owned(),
        task_id: TaskId::new("task-life").unwrap(),
        step_index: 0,
        fencing_epoch: FencingEpoch::new(2),
        actor_role: ActorRole::Executor,
        summary: "Completed step A".to_owned(),
        artifacts: vec!["art://a".to_owned()],
        verdict: Some(VerifierVerdict {
            outcome: VerifierOutcome::Pass,
            reason: "ok".to_owned(),
            checks_passed: vec!["step-a".to_owned()],
            checks_failed: vec![],
            evidence_refs: vec!["ev://a".to_owned()],
        }),
        timestamp_ms: 1_734_437_201_000,
    };
    engine.append_journal(entry0.clone()).unwrap();

    // Duplicate entry_id and non-monotonic step_index rejected (F-28).
    let dup_id = engine
        .append_journal(TaskJournalEntry {
            step_index: 1,
            ..entry0.clone()
        })
        .unwrap_err();
    assert_eq!(dup_id.code, RpcErrorCode::INVALID_PARAMS);

    let dup_step = engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-dup-step".to_owned(),
            ..entry0
        })
        .unwrap_err();
    assert_eq!(dup_step.code, RpcErrorCode::INVALID_PARAMS);

    // F-43: Reject step_index == u64::MAX and unsafe JS timestamps/budgets.
    let err_max_step = engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-max".to_owned(),
            task_id: TaskId::new("task-life").unwrap(),
            step_index: u64::MAX,
            fencing_epoch: FencingEpoch::new(2),
            actor_role: ActorRole::Verifier,
            summary: "max step".to_owned(),
            artifacts: vec![],
            verdict: None,
            timestamp_ms: 1_734_437_202_000,
        })
        .unwrap_err();
    assert_eq!(err_max_step.code, RpcErrorCode::INVALID_PARAMS);

    let h1 = engine
        .get_handoff(&TaskId::new("task-life").unwrap())
        .unwrap();
    assert_eq!(h1.from_cycle, 1);
    assert_eq!(h1.to_cycle, 2);
    assert_eq!(h1.confirmed_progress, vec!["Completed step A"]);
    assert_eq!(h1.open_requirements, vec!["step-b"]);
    assert_eq!(h1.artifact_refs, vec!["ev://a", "art://a"]);
    // F-30: original_tokens includes summary + artifacts + evidence_refs (no artificial *4).
    assert_eq!(
        h1.compaction.original_tokens,
        ("Completed step A".len() + "ev://a".len() + "art://a".len()) as u64
    );

    // F-30: Subsequent Retry failing "step-a" reopens it in open_requirements!
    engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-regress".to_owned(),
            task_id: TaskId::new("task-life").unwrap(),
            step_index: 1,
            fencing_epoch: FencingEpoch::new(2),
            actor_role: ActorRole::Verifier,
            summary: "Regression in step A".to_owned(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Retry,
                reason: "regressed".to_owned(),
                checks_passed: vec![],
                checks_failed: vec!["step-a".to_owned()],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_202_000,
        })
        .unwrap();
    let h2 = engine
        .get_handoff(&TaskId::new("task-life").unwrap())
        .unwrap();
    assert_eq!(h2.open_requirements, vec!["step-a", "step-b"]);

    // Subsequent Pass re-closes both.
    engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-repass".to_owned(),
            task_id: TaskId::new("task-life").unwrap(),
            step_index: 2,
            fencing_epoch: FencingEpoch::new(2),
            actor_role: ActorRole::Verifier,
            summary: "Fixed".to_owned(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: "green".to_owned(),
                checks_passed: vec!["step-a".to_owned(), "step-b".to_owned()],
                checks_failed: vec![],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_203_000,
        })
        .unwrap();
    let h3 = engine
        .get_handoff(&TaskId::new("task-life").unwrap())
        .unwrap();
    assert!(h3.open_requirements.is_empty());

    // F-43: Task budget exceeding MAX_SAFE_JS_INT rejected.
    let mut bad_spec = sample_task_spec("task-bad-budget");
    bad_spec.budget.max_tokens = MAX_SAFE_JS_INT + 1;
    assert_eq!(
        engine.create_task(bad_spec).unwrap_err().code,
        RpcErrorCode::INVALID_PARAMS
    );
}

#[test]
fn get_handoff_includes_only_explicit_verifier_pass_in_confirmed_progress() {
    let engine = MockEngine::new(MockServerConfig::default());
    let tid = TaskId::new("task-verdicts").unwrap();
    let mut spec = sample_task_spec("task-verdicts");
    spec.acceptance_criteria = vec![
        "crit-none".to_owned(),
        "crit-retry".to_owned(),
        "crit-escalate".to_owned(),
        "crit-pass".to_owned(),
        "crit-open".to_owned(),
    ];
    engine.create_task(spec).unwrap();

    engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-none".to_owned(),
            task_id: tid.clone(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: "unverified executor draft".to_owned(),
            artifacts: vec![],
            verdict: None,
            timestamp_ms: 1_734_437_201_000,
        })
        .unwrap();
    engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-retry".to_owned(),
            task_id: tid.clone(),
            step_index: 1,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: "retry attempt summary".to_owned(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Retry,
                reason: "needs retry".to_owned(),
                checks_passed: vec!["crit-retry".to_owned()],
                checks_failed: vec!["crit-pass".to_owned()],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_202_000,
        })
        .unwrap();
    engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-escalate".to_owned(),
            task_id: tid.clone(),
            step_index: 2,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: "escalated summary".to_owned(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Escalate,
                reason: "escalate to planner".to_owned(),
                checks_passed: vec!["crit-escalate".to_owned()],
                checks_failed: vec!["crit-pass".to_owned()],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_203_000,
        })
        .unwrap();

    let before_pass = engine.get_handoff(&tid).unwrap();
    assert!(before_pass.confirmed_progress.is_empty());
    assert_eq!(before_pass.compaction.compacted_tokens, 0);
    assert_eq!(before_pass.open_requirements.len(), 5);

    let pass_summary = "verified pass summary";
    engine
        .append_journal(TaskJournalEntry {
            entry_id: "e-pass".to_owned(),
            task_id: tid.clone(),
            step_index: 3,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: pass_summary.to_owned(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: "verified".to_owned(),
                checks_passed: vec!["crit-pass".to_owned()],
                checks_failed: vec![],
                evidence_refs: vec!["ev://pass".to_owned()],
            }),
            timestamp_ms: 1_734_437_204_000,
        })
        .unwrap();

    let handoff = engine.get_handoff(&tid).unwrap();
    assert_eq!(handoff.from_cycle, 4);
    assert_eq!(handoff.to_cycle, 5);
    assert_eq!(handoff.confirmed_progress, vec![pass_summary]);
    assert_eq!(
        handoff.compaction.compacted_tokens,
        pass_summary.len() as u64
    );
    assert_eq!(
        handoff.open_requirements,
        vec!["crit-none", "crit-retry", "crit-escalate", "crit-open"]
    );
}

#[test]
fn memory_quarantine_query_filtering_f56_and_capacity_limit() {
    let cfg = MockServerConfig {
        max_active_vectors: 2,
        ..Default::default()
    };
    let engine = MockEngine::new(cfg);

    // F-56: spoofed confirmed_by on memory.put MUST be rejected.
    let mut spoofed = sample_memory("m-spoof", MemoryTier::T2Proposed, "spoofed");
    spoofed.confirmed_by = Some("attacker".to_owned());
    assert_eq!(
        engine.put(spoofed).unwrap_err().code,
        RpcErrorCode::INVALID_PARAMS
    );

    let err = engine
        .put(sample_memory("m-bad", MemoryTier::T2Confirmed, "direct"))
        .unwrap_err();
    assert_eq!(err.code, RpcErrorCode::POLICY_DENIED);

    let ack1 = engine
        .put(sample_memory("m-1", MemoryTier::T1, "Rust Async Runtime"))
        .unwrap();
    assert!(!ack1.quarantined);
    let ack2 = engine
        .put(sample_memory(
            "m-2",
            MemoryTier::T2Proposed,
            "Secret Hypothesis",
        ))
        .unwrap();
    assert!(ack2.quarantined);

    let cap_err = engine
        .put(sample_memory("m-3", MemoryTier::T0, "overflow"))
        .unwrap_err();
    assert_eq!(cap_err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);

    let all = engine
        .query_prompt(&MemoryQueryRequest {
            query: "   ".to_owned(),
            limit: None,
        })
        .unwrap();
    assert_eq!(all.entries.len(), 1);
    assert_eq!(all.entries[0].memory_id, "m-1");

    let zero = engine
        .query_prompt(&MemoryQueryRequest {
            query: "".to_owned(),
            limit: Some(0),
        })
        .unwrap();
    assert!(zero.entries.is_empty());

    let matched = engine
        .query_prompt(&MemoryQueryRequest {
            query: "async".to_owned(),
            limit: Some(10),
        })
        .unwrap();
    assert_eq!(matched.entries.len(), 1);

    let missed = engine
        .query_prompt(&MemoryQueryRequest {
            query: "hypothesis".to_owned(),
            limit: Some(10),
        })
        .unwrap();
    assert!(missed.entries.is_empty());

    let confirmed = engine
        .confirm_t2(&ConfirmT2Request {
            memory_id: "m-2".to_owned(),
            confirmed_by: "owner".to_owned(),
        })
        .unwrap();
    assert_eq!(confirmed.tier, MemoryTier::T2Confirmed);
    assert_eq!(confirmed.confirmed_by.as_deref(), Some("owner"));

    let err_t1 = engine
        .confirm_t2(&ConfirmT2Request {
            memory_id: "m-1".to_owned(),
            confirmed_by: "owner".to_owned(),
        })
        .unwrap_err();
    assert_eq!(err_t1.code, RpcErrorCode::INVALID_PARAMS);

    let after = engine
        .query_prompt(&MemoryQueryRequest {
            query: "HYPOTHESIS".to_owned(),
            limit: Some(10),
        })
        .unwrap();
    assert_eq!(after.entries.len(), 1);
    assert_eq!(after.entries[0].memory_id, "m-2");
}

#[test]
fn f04_f06_f23_atomic_precommit_size_guards_and_revocation_idempotency() {
    let engine = MockEngine::new(MockServerConfig::default());

    // F-06: oversized task.create rejects atomically with -32007 and allows retry with same id.
    let mut big_spec = sample_task_spec("t-big");
    big_spec.goal = "g".repeat(MAX_FRAME_BYTES - 250);
    let err_create = engine.create_task(big_spec).unwrap_err();
    assert_eq!(err_create.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
    assert!(engine.create_task(sample_task_spec("t-big")).is_ok());

    // F-04: oversized task.append_journal rejects BEFORE mutating journal or seq counters.
    let pre = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .unwrap();
    let tid = TaskId::new("t-big").unwrap();
    let err_journal = engine
        .append_journal(TaskJournalEntry {
            entry_id: "j-big".to_owned(),
            task_id: tid.clone(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: "s".repeat(MAX_FRAME_BYTES - 200),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: "ok".to_owned(),
                checks_passed: vec![],
                checks_failed: vec![],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_202_000,
        })
        .unwrap_err();
    assert_eq!(err_journal.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
    let post = engine
        .poll_events(&PollEventsRequest {
            since_seq: pre.next_seq,
            limit: Some(100),
        })
        .unwrap();
    assert!(post.events.is_empty());
    // Retry with same entry_id and step_index succeeds.
    assert!(engine
        .append_journal(TaskJournalEntry {
            entry_id: "j-big".to_owned(),
            task_id: tid,
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: "ok".to_owned(),
            artifacts: vec![],
            verdict: None,
            timestamp_ms: 1_734_437_202_000,
        })
        .is_ok());

    // F-06 + CR1-B-07 + CR2-B-02: memory.put reserves worst-case JSON-escaped MAX_IDENTIFIER_LEN
    // confirmed_by (512 wire bytes) so any accepted T2_PROPOSED succeeds on confirm_t2 AND
    // query_prompt even with 256 quote characters, while +1 byte is rejected atomically by put.
    let eng_mem = MockEngine::new(MockServerConfig::default());
    let base_entry = sample_memory("t2-atom", MemoryTier::T2Proposed, "");
    let worst_confirmed_by = "\"".repeat(crate::engine::state::MAX_IDENTIFIER_LEN);
    let mut probe_confirmed = base_entry.clone();
    probe_confirmed.tier = MemoryTier::T2Confirmed;
    probe_confirmed.confirmed_by = Some(worst_confirmed_by.clone());
    let query_prefix_len = format!(
        r#"{{"jsonrpc":"2.0","id":{},"result":{{"entries":["#,
        u64::MAX
    )
    .len();
    let query_overhead =
        query_prefix_len + serde_json::to_vec(&probe_confirmed).unwrap().len() + "]}}\n".len();

    let mut over_by_one = base_entry.clone();
    over_by_one.content = "z".repeat(MAX_FRAME_BYTES - query_overhead + 1);
    assert_eq!(
        eng_mem.put(over_by_one).unwrap_err().code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    assert!(!eng_mem
        .lock_state()
        .unwrap()
        .memories
        .contains_key("t2-atom"));

    let mut borderline = base_entry;
    borderline.content = "z".repeat(MAX_FRAME_BYTES - query_overhead);
    eng_mem.put(borderline).unwrap();

    // Confirming with worst-case 256 quotes (512 wire bytes) AND querying back both succeed.
    let ok_confirm = eng_mem
        .confirm_t2(&ConfirmT2Request {
            memory_id: "t2-atom".to_owned(),
            confirmed_by: worst_confirmed_by.clone(),
        })
        .unwrap();
    assert_eq!(ok_confirm.tier, MemoryTier::T2Confirmed);
    assert_eq!(
        ok_confirm.confirmed_by.as_deref(),
        Some(worst_confirmed_by.as_str())
    );
    assert_eq!(
        eng_mem
            .query_prompt(&MemoryQueryRequest {
                query: "".to_owned(),
                limit: Some(10),
            })
            .unwrap()
            .entries
            .len(),
        1
    );

    // Confirm_t2 -32007 atomicity (budget path): exact max_memory_bytes leaves 0 headroom for
    // confirmed_by, so confirm_t2 fails atomically leaving the entry quarantined.
    let tight_entry = sample_memory("t2-tight", MemoryTier::T2Proposed, "tight");
    let exact_bytes =
        crate::engine::state::StoredMemoryEntry::from_entry(tight_entry.clone()).accounted_bytes;
    let eng_tight = MockEngine::new(MockServerConfig {
        max_memory_bytes: exact_bytes,
        ..Default::default()
    });
    eng_tight.put(tight_entry).unwrap();
    assert_eq!(
        eng_tight
            .confirm_t2(&ConfirmT2Request {
                memory_id: "t2-tight".to_owned(),
                confirmed_by: "reviewer".to_owned(),
            })
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    assert!(eng_tight
        .query_prompt(&MemoryQueryRequest {
            query: "".to_owned(),
            limit: Some(10),
        })
        .unwrap()
        .entries
        .is_empty());
    {
        let st = eng_tight.lock_state().unwrap();
        let stored = st.memories.get("t2-tight").unwrap();
        assert_eq!(stored.entry.tier, MemoryTier::T2Proposed);
        assert_eq!(stored.entry.confirmed_by, None);
    }

    // Confirm_t2 -32007 atomicity (wire-size path): directly inserted oversized T2_PROPOSED
    // fails confirm_t2 with -32007 without flipping tier to T2_CONFIRMED.
    let eng_wire = MockEngine::new(MockServerConfig::default());
    let oversized_t2 = sample_memory(
        "t2-wire-over",
        MemoryTier::T2Proposed,
        &"w".repeat(MAX_FRAME_BYTES - 100),
    );
    {
        let mut st = eng_wire.lock_state().unwrap();
        let stored = crate::engine::state::StoredMemoryEntry::from_entry(oversized_t2);
        st.memory_bytes = st.memory_bytes.saturating_add(stored.accounted_bytes);
        st.memories.insert("t2-wire-over".to_owned(), stored);
    }
    assert_eq!(
        eng_wire
            .confirm_t2(&ConfirmT2Request {
                memory_id: "t2-wire-over".to_owned(),
                confirmed_by: "ok".to_owned(),
            })
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    assert!(eng_wire
        .query_prompt(&MemoryQueryRequest {
            query: "".to_owned(),
            limit: Some(10),
        })
        .unwrap()
        .entries
        .is_empty());
    {
        let st = eng_wire.lock_state().unwrap();
        let stored = st.memories.get("t2-wire-over").unwrap();
        assert_eq!(stored.entry.tier, MemoryTier::T2Proposed);
        assert_eq!(stored.entry.confirmed_by, None);
    }

    // F-04 + F-23: Oversized peer_endpoint_id STILL revokes peer (fail-closed!), emits bounded
    // PeerQuotaUpdated ID, and repeating revoke_peer is idempotent (exactly 1 event).
    let huge_peer = "p".repeat(MAX_FRAME_BYTES - 150);
    let pre_rev = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .unwrap();
    let ack1 = engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: huge_peer.clone(),
            reason: "flood".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .unwrap();
    assert!(ack1.revoked);
    let ack2 = engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: huge_peer.clone(),
            reason: "flood again".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .unwrap();
    assert!(ack2.revoked);
    let post_rev = engine
        .poll_events(&PollEventsRequest {
            since_seq: pre_rev.next_seq,
            limit: Some(100),
        })
        .unwrap();
    assert_eq!(post_rev.events.len(), 1);
    match &post_rev.events[0].event {
        AgUiEvent::PeerQuotaUpdated { entry } => {
            assert_eq!(entry.state, QuotaEntryState::Revoked);
            assert!(entry.peer_endpoint_id.len() <= 128);
        }
        other => panic!("expected PeerQuotaUpdated, got {other:?}"),
    }
    let mut ctx_rev = base_context();
    ctx_rev.peer_id = Some(huge_peer);
    assert_eq!(
        engine
            .evaluate(&base_envelope(
                ActionClass::ReadOnly,
                TrustLevel::L0,
                ctx_rev
            ))
            .unwrap()
            .reason_code,
        "PEER_REVOKED"
    );

    // F-06: capability.invoke(mock.echo) > MAX_FRAME_BYTES returns -32007.
    let err_echo = engine
        .invoke(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.echo".to_owned(),
            payload: serde_json::json!({ "blob": "e".repeat(MAX_FRAME_BYTES) }),
        })
        .unwrap_err();
    assert_eq!(err_echo.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
}

#[test]
fn f23_state_caps_and_agui_byte_eviction() {
    let cfg = MockServerConfig {
        max_grants: 2,
        max_revoked_peers: 1,
        max_tasks: 1,
        max_journal_entries_per_task: 1,
        max_memory_bytes: 300,
        max_agui_event_bytes: 2_000,
        ..Default::default()
    };
    let engine = MockEngine::new(cfg);

    // max_grants (root + 1 subgrant = 2)
    engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "g1".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: BudgetEnvelope {
                    max_usd_micros: 1_000,
                    max_tokens: 1_000,
                    max_wall_time_ms: 1_000,
                    max_steps: 2,
                },
                expires_at_ms: None,
            },
        })
        .unwrap();
    assert_eq!(
        engine
            .mint_subgrant(&MintSubgrantParams {
                parent_grant_id: "root".to_owned(),
                request: SubgrantRequest {
                    requested_grant_id: "g2".to_owned(),
                    max_trust: TrustLevel::L1,
                    allowed_paths: vec!["/workspace".to_owned()],
                    budget: BudgetEnvelope {
                        max_usd_micros: 1_000,
                        max_tokens: 1_000,
                        max_wall_time_ms: 1_000,
                        max_steps: 2,
                    },
                    expires_at_ms: None,
                },
            })
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );

    // max_revoked_peers = 1 (re-revoke succeeds idempotently, 2nd distinct fails)
    engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "p1".to_owned(),
            reason: "r".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .unwrap();
    assert!(engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "p1".to_owned(),
            reason: "r".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .is_ok());
    assert_eq!(
        engine
            .revoke_peer(&PeerRevokeCommand {
                peer_endpoint_id: "p2".to_owned(),
                reason: "r".to_owned(),
                issued_at_ms: 1_734_437_202_000,
                sla_ms: 500,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );

    // max_tasks = 1 and max_journal_entries_per_task = 1
    engine.create_task(sample_task_spec("only-task")).unwrap();
    assert_eq!(
        engine
            .create_task(sample_task_spec("second-task"))
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    engine
        .append_journal(TaskJournalEntry {
            entry_id: "j1".to_owned(),
            task_id: TaskId::new("only-task").unwrap(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: "ok".to_owned(),
            artifacts: vec![],
            verdict: None,
            timestamp_ms: 1_734_437_202_000,
        })
        .unwrap();
    assert_eq!(
        engine
            .append_journal(TaskJournalEntry {
                entry_id: "j2".to_owned(),
                task_id: TaskId::new("only-task").unwrap(),
                step_index: 1,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Executor,
                summary: "overflow".to_owned(),
                artifacts: vec![],
                verdict: None,
                timestamp_ms: 1_734_437_202_000,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );

    // max_memory_bytes = 300
    assert_eq!(
        engine
            .put(sample_memory("m-big", MemoryTier::T1, &"x".repeat(200)))
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );

    // agui_event_bytes eviction keeps ring <= 2000 bytes
    for i in 0..10 {
        let _ = engine.pause_all(&pause_cmd());
        let _ = engine.resume();
        let _ = i;
    }
    let state = engine.lock_state().unwrap();
    assert!(state.agui_event_bytes <= 2_000);
}

#[test]
fn agui_ring_eviction_and_limit_zero_next_seq() {
    let cfg = MockServerConfig {
        max_agui_events: 3,
        ..Default::default()
    };
    let engine = MockEngine::new(cfg);

    let init = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(10),
        })
        .unwrap();
    assert_eq!(init.events.len(), 1);
    assert_eq!(init.events[0].seq, 1);
    assert_eq!(init.next_seq, 1);
    match &init.events[0].event {
        AgUiEvent::StructuredPanelRendered { panel } => assert!(panel.validate().is_ok()),
        other => panic!("expected StructuredPanelRendered, got {other:?}"),
    }

    let zero = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(0),
        })
        .unwrap();
    assert!(zero.events.is_empty());
    assert_eq!(zero.next_seq, 0);

    for i in 1..=4 {
        engine
            .create_task(sample_task_spec(&format!("t-{i}")))
            .unwrap();
    }
    let polled = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(2),
        })
        .unwrap();
    let seqs: Vec<u64> = polled.events.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![3, 4]);
    assert_eq!(polled.next_seq, 4);

    let tail = engine
        .poll_events(&PollEventsRequest {
            since_seq: polled.next_seq,
            limit: Some(10),
        })
        .unwrap();
    let tail_seqs: Vec<u64> = tail.events.iter().map(|e| e.seq).collect();
    assert_eq!(tail_seqs, vec![5]);
    assert_eq!(tail.next_seq, 5);
}

#[test]
fn mint_subgrant_enforces_expiry_parent_expiry_and_error_precedence() {
    let engine = MockEngine::new(MockServerConfig::default());
    let child = engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "expired-child".to_owned(),
                max_trust: TrustLevel::L2,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: BudgetEnvelope {
                    max_usd_micros: 10_000,
                    max_tokens: 1_000,
                    max_wall_time_ms: 10_000,
                    max_steps: 5,
                },
                expires_at_ms: Some(1),
            },
        })
        .unwrap();
    assert_eq!(child.grant_id, "expired-child");

    // F-26: Delegating from an expired parent MUST fail with POLICY_DENIED (-32001).
    let from_expired = engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "expired-child".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grandchild".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: child.budget,
                expires_at_ms: Some(1),
            },
        })
        .unwrap_err();
    assert_eq!(from_expired.code, RpcErrorCode::POLICY_DENIED);

    // F-26: Self-delegation ("root" -> "root") and escalation targeting existing "root" MUST
    // return POLICY_DENIED (-32001), NOT INVALID_PARAMS (-32602).
    let self_del = engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "root".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: child.budget,
                expires_at_ms: None,
            },
        })
        .unwrap_err();
    assert_eq!(self_del.code, RpcErrorCode::POLICY_DENIED);

    engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "child-l1".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: child.budget,
                expires_at_ms: None,
            },
        })
        .unwrap();
    let esc_to_root = engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "child-l1".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "root".to_owned(),
                max_trust: TrustLevel::L4,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: child.budget,
                expires_at_ms: None,
            },
        })
        .unwrap_err();
    assert_eq!(esc_to_root.code, RpcErrorCode::POLICY_DENIED);

    // Valid attenuation targeting an already-existing grant_id returns INVALID_PARAMS (-32602).
    let dup = engine
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "expired-child".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace".to_owned()],
                budget: child.budget,
                expires_at_ms: None,
            },
        })
        .unwrap_err();
    assert_eq!(dup.code, RpcErrorCode::INVALID_PARAMS);

    // Evaluating against expired grant returns GRANT_EXPIRED.
    let mut ctx = base_context();
    ctx.grant_id = Some("expired-child".to_owned());
    let dec = engine
        .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L1, ctx))
        .unwrap();
    assert_eq!(dec.effect, PolicyEffect::Deny);
    assert_eq!(dec.reason_code, "GRANT_EXPIRED");
}

#[test]
fn cr1_b04_sha256_vectors_oversized_revoked_peer_hashes_and_max_task_bytes() {
    fn to_hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    // Standard FIPS 180-4 SHA-256 vectors.
    assert_eq!(
        to_hex(&crate::engine::state::sha256_bytes(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&crate::engine::state::sha256_bytes(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&crate::engine::state::sha256_bytes(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Oversized peer_endpoint_id (100 KB) must be hashed (NOT stored raw in revoked_peers),
    // idempotent on retry, block policy.evaluate with PEER_REVOKED (even with trailing space),
    // and share max_revoked_peers cap with short IDs.
    let cfg = MockServerConfig {
        max_revoked_peers: 2,
        ..Default::default()
    };
    let engine = MockEngine::new(cfg);
    let oversized_peer = "q".repeat(100_000);
    let pre = engine
        .poll_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .unwrap();
    let ack1 = engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: oversized_peer.clone(),
            reason: "ram-amp".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .unwrap();
    assert!(ack1.revoked);
    let ack2 = engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: oversized_peer.clone(),
            reason: "ram-amp-retry".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .unwrap();
    assert!(ack2.revoked);
    let post = engine
        .poll_events(&PollEventsRequest {
            since_seq: pre.next_seq,
            limit: Some(100),
        })
        .unwrap();
    assert_eq!(post.events.len(), 1);
    // CR2-B-06: bounded_peer_display_id uses the first 8 bytes (16 hex chars) of SHA-256.
    let expected_hash_hex = to_hex(&crate::engine::state::sha256_bytes(
        oversized_peer.as_bytes(),
    ));
    assert!(
        crate::engine::state::bounded_peer_display_id(&oversized_peer)
            .ends_with(&format!("#h:{}", &expected_hash_hex[..16]))
    );
    match &post.events[0].event {
        AgUiEvent::PeerQuotaUpdated { entry } => {
            assert!(entry
                .peer_endpoint_id
                .ends_with(&format!("#h:{}", &expected_hash_hex[..16])));
        }
        other => panic!("expected PeerQuotaUpdated, got {other:?}"),
    }
    {
        let st = engine.lock_state().unwrap();
        assert!(
            st.revoked_peers.is_empty(),
            "100 KB peer ID must NOT be stored raw in revoked_peers"
        );
        assert_eq!(st.revoked_peer_hashes.len(), 1);
    }
    for candidate in [oversized_peer.clone(), format!("{oversized_peer} ")] {
        let mut ctx = base_context();
        ctx.peer_id = Some(candidate);
        let dec = engine
            .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "PEER_REVOKED");
    }
    // Second slot used by short peer ID; third distinct ID hits capacity limit.
    assert!(engine
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "short-peer".to_owned(),
            reason: "ok".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        })
        .is_ok());
    assert_eq!(
        engine
            .revoke_peer(&PeerRevokeCommand {
                peer_endpoint_id: "third-peer".to_owned(),
                reason: "cap".to_owned(),
                issued_at_ms: 1_734_437_202_000,
                sla_ms: 500,
            })
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );

    // Explicit max_task_bytes cap on create_task and append_journal (atomic rollback).
    let task_cap_engine = MockEngine::new(MockServerConfig {
        max_task_bytes: 350,
        ..Default::default()
    });
    let mut big_task = sample_task_spec("t-cap");
    big_task.goal = "g".repeat(300);
    assert_eq!(
        task_cap_engine.create_task(big_task).unwrap_err().code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    let small_task = sample_task_spec("t-cap");
    assert!(task_cap_engine.create_task(small_task).is_ok());

    let tid = TaskId::new("t-cap").unwrap();
    let big_journal = TaskJournalEntry {
        entry_id: "j-cap".to_owned(),
        task_id: tid.clone(),
        step_index: 0,
        fencing_epoch: FencingEpoch::new(1),
        actor_role: ActorRole::Executor,
        summary: "s".repeat(300),
        artifacts: vec![],
        verdict: None,
        timestamp_ms: 1_734_437_202_000,
    };
    assert_eq!(
        task_cap_engine
            .append_journal(big_journal)
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    let small_journal = TaskJournalEntry {
        entry_id: "j-cap".to_owned(),
        task_id: tid,
        step_index: 0,
        fencing_epoch: FencingEpoch::new(1),
        actor_role: ActorRole::Executor,
        summary: "ok".to_owned(),
        artifacts: vec![],
        verdict: None,
        timestamp_ms: 1_734_437_202_000,
    };
    assert!(task_cap_engine.append_journal(small_journal).is_ok());

    // CR2-B-03: Empty-string Vec<String> elements count `size_of::<String>()` overhead across
    // all 6 fields, and entry_id counts its BTreeSet<String> clone overhead.
    let slot = std::mem::size_of::<String>();
    let vec_cap_engine = MockEngine::new(MockServerConfig {
        max_task_bytes: 512,
        ..Default::default()
    });
    let mut spec_crit = sample_task_spec("t-vec");
    spec_crit.acceptance_criteria = vec![String::new(); 30];
    assert_eq!(
        vec_cap_engine.create_task(spec_crit).unwrap_err().code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    let mut spec_cons = sample_task_spec("t-vec");
    spec_cons.acceptance_criteria = vec![];
    spec_cons.constraints = vec![String::new(); 30];
    assert_eq!(
        vec_cap_engine.create_task(spec_cons).unwrap_err().code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
    let mut ok_spec = sample_task_spec("t-vec");
    ok_spec.acceptance_criteria = vec![];
    vec_cap_engine.create_task(ok_spec).unwrap();
    let tid_vec = TaskId::new("t-vec").unwrap();
    let empty_vec_entries = [
        TaskJournalEntry {
            entry_id: "j-art".to_owned(),
            task_id: tid_vec.clone(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: String::new(),
            artifacts: vec![String::new(); 30],
            verdict: None,
            timestamp_ms: 1_734_437_202_000,
        },
        TaskJournalEntry {
            entry_id: "j-pass".to_owned(),
            task_id: tid_vec.clone(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: String::new(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: String::new(),
                checks_passed: vec![String::new(); 30],
                checks_failed: vec![],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_202_000,
        },
        TaskJournalEntry {
            entry_id: "j-fail".to_owned(),
            task_id: tid_vec.clone(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: String::new(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Retry,
                reason: String::new(),
                checks_passed: vec![],
                checks_failed: vec![String::new(); 30],
                evidence_refs: vec![],
            }),
            timestamp_ms: 1_734_437_202_000,
        },
        TaskJournalEntry {
            entry_id: "j-ev".to_owned(),
            task_id: tid_vec.clone(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Verifier,
            summary: String::new(),
            artifacts: vec![],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: String::new(),
                checks_passed: vec![],
                checks_failed: vec![],
                evidence_refs: vec![String::new(); 30],
            }),
            timestamp_ms: 1_734_437_202_000,
        },
    ];
    for entry in empty_vec_entries {
        assert_eq!(
            vec_cap_engine.append_journal(entry).unwrap_err().code,
            RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
        );
    }
    let long_id_entry = TaskJournalEntry {
        entry_id: "e".repeat(200),
        task_id: tid_vec,
        step_index: 0,
        fencing_epoch: FencingEpoch::new(1),
        actor_role: ActorRole::Executor,
        summary: String::new(),
        artifacts: vec![],
        verdict: None,
        timestamp_ms: 1_734_437_202_000,
    };
    let expected_entry_bytes = 200 + (200 + slot) + "t-vec".len() + 64;
    assert_eq!(
        crate::engine::state::estimate_journal_entry_bytes(&long_id_entry),
        expected_entry_bytes
    );
    assert_eq!(
        vec_cap_engine
            .append_journal(long_id_entry)
            .unwrap_err()
            .code,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
    );
}

#[test]
fn cr2_b04_target_resource_traversal_rejected_when_canonical_path_absent() {
    let engine = MockEngine::new(MockServerConfig::default());
    let traversals = [
        "../../etc/passwd",
        "sub/../../etc/passwd",
        r"sub\..\..\etc\passwd",
        "/workspace/../etc/passwd",
    ];
    let benign_labels = [
        "policy/update",
        "https://checkout.example.com",
        "vault://prod/signing",
    ];

    for bad in traversals {
        // 1. DraftLocal & ReversibleWorktree web-tainted worktree containment.
        let mut ctx_wt = base_context();
        ctx_wt.web_tainted = true;
        ctx_wt.worktree_path = Some("/tmp/wt".to_owned());
        for (class, trust) in [
            (ActionClass::DraftLocal, TrustLevel::L1),
            (ActionClass::ReversibleWorktree, TrustLevel::L2),
        ] {
            let mut env = base_envelope(class, trust, ctx_wt.clone());
            env.target_resource = bad.to_owned();
            assert_eq!(
                engine.evaluate(&env).unwrap().reason_code,
                "WEB_TAINT_DENIED",
                "worktree target_resource {bad:?} must be denied for {class:?}"
            );
        }

        // 2. Grant containment (grant_id: Some("root")).
        let mut ctx_grant = base_context();
        ctx_grant.grant_id = Some("root".to_owned());
        let mut env_grant = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_grant);
        env_grant.target_resource = bad.to_owned();
        let expected_grant_code = if bad.starts_with('/') {
            "PATH_OUTSIDE_GRANT"
        } else {
            "INVALID_PATH"
        };
        assert_eq!(
            engine.evaluate(&env_grant).unwrap().reason_code,
            expected_grant_code,
            "grant target_resource {bad:?} must be denied"
        );

        // 3. ReadOnly web-tainted allow.
        let mut ctx_ro = base_context();
        ctx_ro.web_tainted = true;
        let mut env_ro = base_envelope(ActionClass::ReadOnly, TrustLevel::L1, ctx_ro);
        env_ro.target_resource = bad.to_owned();
        assert_eq!(
            engine.evaluate(&env_ro).unwrap().reason_code,
            "WEB_TAINT_DENIED",
            "web-tainted ReadOnly target_resource {bad:?} must be denied"
        );

        // 4. Clean allow (grant_id: None).
        let mut env_clean = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, base_context());
        env_clean.target_resource = bad.to_owned();
        assert_eq!(
            engine.evaluate(&env_clean).unwrap().reason_code,
            "INVALID_PATH",
            "clean target_resource {bad:?} must be denied"
        );
    }

    // Benign non-path labels remain allowed in all 4 sites.
    for label in benign_labels {
        let mut env_clean = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, base_context());
        env_clean.target_resource = label.to_owned();
        assert_eq!(
            engine.evaluate(&env_clean).unwrap().effect,
            PolicyEffect::Allow
        );

        let mut ctx_grant = base_context();
        ctx_grant.grant_id = Some("root".to_owned());
        let mut env_grant = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_grant);
        env_grant.target_resource = label.to_owned();
        assert_eq!(
            engine.evaluate(&env_grant).unwrap().effect,
            PolicyEffect::Allow
        );

        let mut ctx_ro = base_context();
        ctx_ro.web_tainted = true;
        let mut env_ro = base_envelope(ActionClass::ReadOnly, TrustLevel::L1, ctx_ro);
        env_ro.target_resource = label.to_owned();
        assert_eq!(
            engine.evaluate(&env_ro).unwrap().effect,
            PolicyEffect::Allow
        );

        let mut ctx_wt = base_context();
        ctx_wt.web_tainted = true;
        ctx_wt.worktree_path = Some("/tmp/wt".to_owned());
        let mut env_draft = base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx_wt);
        env_draft.target_resource = label.to_owned();
        assert_eq!(
            engine.evaluate(&env_draft).unwrap().effect,
            PolicyEffect::Allow
        );
    }

    // When canonical_target_path is Some(...), target_resource traversal is NOT rejected
    // (preserving symlink test semantics).
    let mut ctx_sym = base_context();
    ctx_sym.canonical_target_path = Some("/tmp/wt/safe.rs".to_owned());
    let mut env_sym = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_sym);
    env_sym.target_resource = "link/../safe.rs".to_owned();
    assert_eq!(
        engine.evaluate(&env_sym).unwrap().effect,
        PolicyEffect::Allow
    );
}

#[test]
fn cr1_b05_target_resource_posix_containment_enforced_with_worktree_path() {
    let engine = MockEngine::new(MockServerConfig::default());

    // 1. DraftLocal (L1) + web_tainted + worktree_path + canonical_target_path: None + /etc/passwd.
    let mut ctx_draft = base_context();
    ctx_draft.web_tainted = true;
    ctx_draft.worktree_path = Some("/tmp/wt".to_owned());
    let mut env_draft = base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx_draft.clone());
    env_draft.target_resource = "/etc/passwd".to_owned();
    assert_eq!(
        engine.evaluate(&env_draft).unwrap().reason_code,
        "WEB_TAINT_DENIED"
    );

    // 2. ReversibleWorktree (L2) + web_tainted + worktree_path + canonical_target_path: None + /etc/passwd.
    let mut env_wt = base_envelope(
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        ctx_draft.clone(),
    );
    env_wt.target_resource = "/etc/passwd".to_owned();
    assert_eq!(
        engine.evaluate(&env_wt).unwrap().reason_code,
        "WEB_TAINT_DENIED"
    );

    // 3. grant_id: "root" + worktree_path: Some("/workspace") + canonical_target_path: None + /etc/passwd.
    let mut ctx_grant = base_context();
    ctx_grant.grant_id = Some("root".to_owned());
    ctx_grant.worktree_path = Some("/workspace".to_owned());
    let mut env_grant = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_grant.clone());
    env_grant.target_resource = "/etc/passwd".to_owned();
    assert_eq!(
        engine.evaluate(&env_grant).unwrap().reason_code,
        "PATH_OUTSIDE_GRANT"
    );

    // Positive controls: in-worktree POSIX path and non-absolute labels stay allowed.
    let mut env_draft_ok = base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx_draft);
    env_draft_ok.target_resource = "/tmp/wt/notes.md".to_owned();
    assert_eq!(
        engine.evaluate(&env_draft_ok).unwrap().effect,
        PolicyEffect::Allow
    );

    for label in [
        "policy/update",
        "https://example.com/api",
        "vault://github/pat",
    ] {
        let mut env_label = base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx_grant.clone());
        env_label.target_resource = label.to_owned();
        assert_eq!(
            engine.evaluate(&env_label).unwrap().effect,
            PolicyEffect::Allow,
            "non-absolute target_resource {label:?} must stay allowed"
        );
    }
}

#[test]
fn cr1_b06_vault_target_host_rejects_port_suffix() {
    let engine = MockEngine::new(MockServerConfig::default());

    for (host, origin) in [
        ("api.github.com:8443", None),
        ("api.github.com:8443", Some("https://api.github.com:8443")),
    ] {
        let err = engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: Some(host.to_owned()),
                target_origin: origin.map(str::to_owned),
                sensitivity_class: None,
            })
            .unwrap_err();
        assert_eq!(
            err.code,
            RpcErrorCode::INVALID_PARAMS,
            "target_host={host:?}, target_origin={origin:?} must fail with INVALID_PARAMS"
        );
    }
}
