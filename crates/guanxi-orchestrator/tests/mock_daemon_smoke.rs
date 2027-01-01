//! End-to-end black-box smoke tests: `guanxi-orchestrator` (`GuanxidRpcClient`) -> `guanxid --mock`.
//!
//! Split into focused per-port smoke tests sharing `tests/common/mod.rs`, covering all 21/21
//! `RpcMethod` variants, TCP loopback smoke, `memory.query_prompt` and `task.get_handoff`
//! oversize recovery, and non-blocking `T2_PROPOSED` oversize rejection.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use guanxi_contract::agui::{AgUiEvent, PanelActionCallback};
use guanxi_contract::capability::CapabilityInvocation;
use guanxi_contract::governor::{GovernorPhase, PauseCommand};
use guanxi_contract::memory_otel::{MemoryDecayClass, MemoryEntry, MemoryTier};
use guanxi_contract::mesh_ops::{FencingEpoch, LeaseScope, PeerRevokeCommand, TaskLocality};
use guanxi_contract::policy::{ActionClass, EgressZone, PolicyEffect, SubgrantRequest, TrustLevel};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, ConfirmT2Request, MemoryQueryRequest, MintSubgrantParams,
    PollEventsRequest, RpcErrorCode, RpcMethod, MAX_FRAME_BYTES,
};
use guanxi_contract::task_handoff::{
    ActorRole, TaskId, TaskJournalEntry, TaskSpec, TaskState, VerifierOutcome, VerifierVerdict,
};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultMode, VaultRef, VaultResolveRequest};
use guanxi_contract::{BANK_CARD_DENY, CONTRACT_PORTS, CONTRACT_VERSION, SCHEMA_NAMESPACE};
use guanxi_orchestrator::ClientError;

use common::{make_action, sample_budget, sample_policy_ctx, SpawnedDaemon};

#[test]
fn smoke_system_and_policy_ports() {
    let (mut daemon, mut client, sock_path) = SpawnedDaemon::spawn_default();
    let task_id = TaskId::new("task-smoke-policy").expect("valid task id");

    // 1. system.health
    let health = client.health().expect("system.health");
    assert!(health.ok);
    assert!(health.mock_mode);
    assert_eq!(health.contract_version, CONTRACT_VERSION);
    assert_eq!(health.schema_namespace, SCHEMA_NAMESPACE);
    assert!(!health.governor_paused);

    // 2. system.version
    let version = client.version().expect("system.version");
    assert_eq!(version.contract_version, CONTRACT_VERSION);
    assert_eq!(version.schema_namespace, SCHEMA_NAMESPACE);
    assert_eq!(version.ports.len(), CONTRACT_PORTS.len());

    // 3. policy.mint_subgrant (valid attenuation + L1 -> L4 escalation rejected)
    let grant_l2 = client
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grant-smoke-l2".to_owned(),
                max_trust: TrustLevel::L2,
                allowed_paths: vec!["/workspace/app".to_owned()],
                budget: sample_budget(1_000_000, 100_000, 60_000, 50),
                expires_at_ms: None,
            },
        })
        .expect("mint valid L2 subgrant");
    assert_eq!(grant_l2.parent_grant_id.as_deref(), Some("root"));
    assert_eq!(grant_l2.max_trust, TrustLevel::L2);

    let grant_l1 = client
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "grant-smoke-l2".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grant-smoke-l1".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace/app".to_owned()],
                budget: sample_budget(500_000, 50_000, 30_000, 20),
                expires_at_ms: None,
            },
        })
        .expect("mint valid L1 subgrant");
    assert_eq!(grant_l1.max_trust, TrustLevel::L1);

    let esc_err = client
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "grant-smoke-l1".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grant-smoke-escalated-l4".to_owned(),
                max_trust: TrustLevel::L4,
                allowed_paths: vec!["/workspace/app".to_owned()],
                budget: sample_budget(100_000, 10_000, 10_000, 5),
                expires_at_ms: None,
            },
        })
        .expect_err("L1 -> L4 escalation must be denied");
    assert!(
        matches!(esc_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::POLICY_DENIED),
        "expected POLICY_DENIED (-32001), got {esc_err:?}"
    );
    assert!(client.is_open());

    // 4. policy.evaluate (grant_id + web_tainted L2 allow / unknown / outside / L3 deny / BANK_CARD_DENY / L4 SecUI)
    let mut ctx_l2 = sample_policy_ctx();
    ctx_l2.grant_id = Some("grant-smoke-l2".to_owned());
    ctx_l2.web_tainted = true;
    ctx_l2.worktree_path = Some("/workspace/app".to_owned());
    ctx_l2.canonical_target_path = Some("/workspace/app/src/lib.rs".to_owned());
    let dec_l2 = client
        .evaluate_policy(&make_action(
            "act-tainted-l2",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            ctx_l2,
        ))
        .expect("policy.evaluate tainted L2");
    assert_eq!(dec_l2.effect, PolicyEffect::Allow);

    let mut ctx_unknown_grant = sample_policy_ctx();
    ctx_unknown_grant.grant_id = Some("grant-unknown-smoke".to_owned());
    ctx_unknown_grant.web_tainted = true;
    ctx_unknown_grant.worktree_path = Some("/workspace/app".to_owned());
    ctx_unknown_grant.canonical_target_path = Some("/workspace/app/src/lib.rs".to_owned());
    let dec_unknown_grant = client
        .evaluate_policy(&make_action(
            "act-unknown-grant-l2",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            ctx_unknown_grant,
        ))
        .expect("policy.evaluate unknown grant L2");
    assert_eq!(dec_unknown_grant.effect, PolicyEffect::Deny);
    assert_eq!(dec_unknown_grant.reason_code, "UNKNOWN_GRANT");

    let mut ctx_outside_grant = sample_policy_ctx();
    ctx_outside_grant.grant_id = Some("grant-smoke-l2".to_owned());
    ctx_outside_grant.web_tainted = true;
    ctx_outside_grant.worktree_path = Some("/workspace/outside".to_owned());
    ctx_outside_grant.canonical_target_path = Some("/workspace/outside/file.rs".to_owned());
    let dec_outside_grant = client
        .evaluate_policy(&make_action(
            "act-outside-grant-l2",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/outside/file.rs",
            ctx_outside_grant,
        ))
        .expect("policy.evaluate outside grant L2");
    assert_eq!(dec_outside_grant.effect, PolicyEffect::Deny);
    assert_eq!(dec_outside_grant.reason_code, "PATH_OUTSIDE_GRANT");

    let mut ctx_l3 = sample_policy_ctx();
    ctx_l3.web_tainted = true;
    ctx_l3.egress_zone = EgressZone::PublicWeb;
    let dec_l3 = client
        .evaluate_policy(&make_action(
            "act-tainted-l3",
            &task_id,
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            "https://example.com/api",
            ctx_l3,
        ))
        .expect("policy.evaluate tainted L3");
    assert_eq!(dec_l3.effect, PolicyEffect::Deny);

    let mut ctx_card = sample_policy_ctx();
    ctx_card.sensitivity_class = Some(DataSensitivityClass::BankCard);
    ctx_card.input_field_hint = Some("cc-number".to_owned());
    let dec_card = client
        .evaluate_policy(&make_action(
            "act-bank-card",
            &task_id,
            ActionClass::BrowserInput,
            TrustLevel::L2,
            "browser://checkout",
            ctx_card,
        ))
        .expect("policy.evaluate BANK_CARD_DENY");
    assert_eq!(dec_card.effect, PolicyEffect::Deny);
    assert_eq!(dec_card.reason_code, BANK_CARD_DENY);

    let dec_l4 = client
        .evaluate_policy(&make_action(
            "act-l4",
            &task_id,
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            "vault://prod/signing",
            sample_policy_ctx(),
        ))
        .expect("policy.evaluate L4");
    assert_eq!(dec_l4.effect, PolicyEffect::RequireSecUiApproval);

    daemon.shutdown_and_verify(client, "system/policy smoke complete", sock_path.as_deref());
}

#[test]
fn smoke_vault_and_memory_ports() {
    let (mut daemon, mut client, sock_path) = SpawnedDaemon::spawn_default();
    let task_id = TaskId::new("task-smoke-mem").expect("valid task id");

    // vault.resolve_ref (valid opaque handle with 0 raw secrets + invalid ref -> -32004 via call_raw)
    let vault_req = VaultResolveRequest {
        vault_ref: VaultRef::parse("vault://github/smoke_pat").expect("valid VaultRef"),
        requested_mode: VaultMode::ReverseProxyOAuth2,
        target_host: Some("api.github.com".to_owned()),
        target_origin: Some("https://api.github.com".to_owned()),
        sensitivity_class: Some(DataSensitivityClass::SecretCredential),
    };
    let vault_res = client
        .resolve_vault_ref(&vault_req)
        .expect("vault.resolve_ref");
    assert!(vault_res.handle_id.starts_with("mock_handle_"));
    assert_eq!(vault_res.vault_ref.as_str(), "vault://github/smoke_pat");
    assert_eq!(vault_res.mode, VaultMode::ReverseProxyOAuth2);
    assert_eq!(
        vault_res.egress_allowlist,
        vec![
            "api.github.com".to_owned(),
            "https://api.github.com".to_owned(),
        ]
    );
    assert_eq!(vault_res.redacted_hint, "vault-mock:***");

    let raw_vault_res = client
        .call_raw(
            RpcMethod::VaultResolveRef.as_str(),
            Some(serde_json::to_value(&vault_req).expect("serialize vault_req")),
        )
        .expect("raw vault.resolve_ref");
    let raw_vault_obj = raw_vault_res
        .as_object()
        .expect("vault.resolve_ref result must be JSON object");
    let raw_keys: BTreeSet<&str> = raw_vault_obj.keys().map(String::as_str).collect();
    let expected_keys: BTreeSet<&str> = BTreeSet::from([
        "handle_id",
        "vault_ref",
        "mode",
        "egress_allowlist",
        "redacted_hint",
    ]);
    assert_eq!(
        raw_keys, expected_keys,
        "vault.resolve_ref must expose only opaque handle fields"
    );
    assert_eq!(raw_vault_obj["redacted_hint"], "vault-mock:***");

    let bad_vault_err = client
        .call_raw(
            RpcMethod::VaultResolveRef.as_str(),
            Some(serde_json::json!({
                "vault_ref": "http://evil.example/not-vault",
                "requested_mode": "reverse_proxy_oauth2"
            })),
        )
        .expect_err("invalid vault_ref must fail with -32004");
    assert!(
        matches!(bad_vault_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::INVALID_VAULT_REF),
        "expected INVALID_VAULT_REF (-32004), got {bad_vault_err:?}"
    );
    assert!(client.is_open());

    // memory.put(T2_PROPOSED) -> 0 leaks in memory.query_prompt -> memory.confirm_t2 -> visible
    let put_ack = client
        .put_memory(&MemoryEntry {
            memory_id: "mem-smoke-t2".to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Semantic,
            content: "smoke-quarantine-needle".to_owned(),
            source_task_id: Some(task_id),
            confidence: 0.9,
            created_at_ms: 1_765_900_000_000,
            confirmed_by: None,
        })
        .expect("memory.put");
    assert!(put_ack.quarantined);
    assert_eq!(put_ack.tier, MemoryTier::T2Proposed);

    let query_before = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: "smoke-quarantine-needle".to_owned(),
            limit: Some(10),
        })
        .expect("memory.query_prompt before confirm");
    assert!(
        query_before.entries.is_empty(),
        "T2_PROPOSED must never leak into memory.query_prompt"
    );

    let confirmed = client
        .confirm_t2_memory(&ConfirmT2Request {
            memory_id: "mem-smoke-t2".to_owned(),
            confirmed_by: "human-reviewer".to_owned(),
        })
        .expect("memory.confirm_t2");
    assert_eq!(confirmed.memory_id, "mem-smoke-t2");
    assert_eq!(confirmed.tier, MemoryTier::T2Confirmed);

    let query_after = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: "smoke-quarantine-needle".to_owned(),
            limit: Some(10),
        })
        .expect("memory.query_prompt after confirm");
    assert_eq!(query_after.entries.len(), 1);
    assert_eq!(query_after.entries[0].tier, MemoryTier::T2Confirmed);

    daemon.shutdown_and_verify(client, "vault/memory smoke complete", sock_path.as_deref());
}

#[test]
fn smoke_task_and_handoff_ports() {
    let (mut daemon, mut client, sock_path) = SpawnedDaemon::spawn_default();
    let task_id = TaskId::new("task-smoke-1").expect("valid task id");

    let task_rec = client
        .create_task(&TaskSpec {
            task_id: task_id.clone(),
            parent_task_id: None,
            goal: "Verify Gate 1 smoke workflow".to_owned(),
            acceptance_criteria: vec!["step-1-verified".to_owned(), "step-2-remaining".to_owned()],
            budget: sample_budget(500_000, 50_000, 30_000, 10),
            locality: TaskLocality::Migratable,
            lease_scope: LeaseScope::LocalSingleNode,
            constraints: vec!["zero-secrets".to_owned()],
        })
        .expect("task.create");
    assert_eq!(task_rec.state, TaskState::Pending);
    assert_eq!(task_rec.fencing_epoch, FencingEpoch::new(1));

    let local_lease = client
        .acquire_lease(&AcquireLeaseRequest {
            task_id: task_id.clone(),
            scope: LeaseScope::LocalSingleNode,
            expected_epoch: None,
        })
        .expect("task.acquire_lease LocalSingleNode");
    assert_eq!(local_lease.fencing_epoch, FencingEpoch::new(1));

    let fleet_lease = client
        .acquire_lease(&AcquireLeaseRequest {
            task_id: task_id.clone(),
            scope: LeaseScope::FleetLinearizable,
            expected_epoch: Some(FencingEpoch::new(1)),
        })
        .expect("task.acquire_lease FleetLinearizable CAS");
    assert_eq!(fleet_lease.fencing_epoch, FencingEpoch::new(2));

    let stale_cas = client
        .acquire_lease(&AcquireLeaseRequest {
            task_id: task_id.clone(),
            scope: LeaseScope::FleetLinearizable,
            expected_epoch: Some(FencingEpoch::new(1)),
        })
        .expect_err("stale CAS epoch must fail with -32003");
    assert!(
        matches!(stale_cas, ClientError::Rpc(ref e) if e.code == RpcErrorCode::FENCING_CONFLICT),
        "expected FENCING_CONFLICT (-32003), got {stale_cas:?}"
    );
    assert!(client.is_open());

    let journal_ack = client
        .append_journal(&TaskJournalEntry {
            entry_id: "entry-smoke-1".to_owned(),
            task_id: task_id.clone(),
            step_index: 1,
            fencing_epoch: FencingEpoch::new(2),
            actor_role: ActorRole::Verifier,
            summary: "Completed step 1 smoke check".to_owned(),
            artifacts: vec!["artifact://smoke-step-1".to_owned()],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: "All checks passed".to_owned(),
                checks_passed: vec!["step-1-verified".to_owned()],
                checks_failed: vec![],
                evidence_refs: vec!["evidence://smoke-1".to_owned()],
            }),
            timestamp_ms: 1_765_900_001_000,
        })
        .expect("task.append_journal");
    assert_eq!(journal_ack.step_index, 1);
    assert_eq!(journal_ack.fencing_epoch, FencingEpoch::new(2));

    let handoff = client.get_handoff(&task_id).expect("task.get_handoff");
    assert_eq!(
        handoff.confirmed_progress,
        vec!["Completed step 1 smoke check"]
    );
    assert_eq!(handoff.open_requirements, vec!["step-2-remaining"]);
    assert_eq!(handoff.fencing_epoch, FencingEpoch::new(2));

    daemon.shutdown_and_verify(client, "task/handoff smoke complete", sock_path.as_deref());
}

#[test]
fn smoke_governor_capability_mesh_and_agui_ports() {
    let (mut daemon, mut client, sock_path) = SpawnedDaemon::spawn_default();
    let task_id = TaskId::new("task-smoke-gov").expect("valid task id");

    // governor.pause_all -> -32002 -> governor.snapshot -> governor.resume -> Allow again
    let pause_ack = client
        .pause_all(&PauseCommand {
            reason: "smoke pause test".to_owned(),
            requested_by: "orchestrator-smoke".to_owned(),
            unload_vram: true,
            issued_at_ms: 1_765_900_002_000,
        })
        .expect("governor.pause_all");
    assert!(pause_ack.paused);
    assert_eq!(pause_ack.phase_reached, GovernorPhase::DrainAndUnload);

    let paused_err = client
        .evaluate_policy(&make_action(
            "act-while-paused",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            sample_policy_ctx(),
        ))
        .expect_err("non-read-only action must fail with -32002 while governor paused");
    assert!(
        matches!(paused_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::GOVERNOR_PAUSED),
        "expected GOVERNOR_PAUSED (-32002), got {paused_err:?}"
    );
    assert!(client.is_open());

    let snap = client.resource_snapshot().expect("governor.snapshot");
    assert!(snap.governor_paused);
    assert_eq!(snap.vram_used_mb, 0);

    let resume_ack = client.resume().expect("governor.resume");
    assert!(!resume_ack.paused);

    let post_resume_dec = client
        .evaluate_policy(&make_action(
            "act-after-resume",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            sample_policy_ctx(),
        ))
        .expect("policy.evaluate after resume");
    assert_eq!(post_resume_dec.effect, PolicyEffect::Allow);

    // capability.list / capability.invoke (mock.echo + mock.browser.input -> -32005)
    let caps = client.list_capabilities().expect("capability.list");
    let cap_ids: BTreeSet<&str> = caps
        .capabilities
        .iter()
        .map(|c| c.capability_id.as_str())
        .collect();
    assert!(cap_ids.contains("mock.echo"));
    assert!(cap_ids.contains("mock.browser.input"));

    let echo_res = client
        .invoke_capability(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.echo".to_owned(),
            payload: serde_json::json!({"hello": "guanxi"}),
        })
        .expect("capability.invoke mock.echo");
    assert!(echo_res.ok);
    assert_eq!(echo_res.output["echo"]["hello"], "guanxi");

    let card_cap_err = client
        .invoke_capability(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.browser.input".to_owned(),
            payload: serde_json::json!({"cc_number": "synthetic-placeholder"}),
        })
        .expect_err("mock.browser.input with sensitive card field must return -32005");
    assert!(
        matches!(card_cap_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::BANK_CARD_DENY),
        "expected BANK_CARD_DENY (-32005), got {card_cap_err:?}"
    );
    assert!(client.is_open());

    // mesh.revoke_peer
    let revoke_ack = client
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "peer-smoke-1".to_owned(),
            reason: "smoke revocation test".to_owned(),
            issued_at_ms: 1_765_900_003_000,
            sla_ms: 500,
        })
        .expect("mesh.revoke_peer");
    assert!(revoke_ack.revoked);
    assert!(revoke_ack.elapsed_ms < 500);

    let mut ctx_revoked = sample_policy_ctx();
    ctx_revoked.peer_id = Some("peer-smoke-1".to_owned());
    let dec_revoked = client
        .evaluate_policy(&make_action(
            "act-revoked-peer",
            &task_id,
            ActionClass::ReadOnly,
            TrustLevel::L0,
            "/workspace/app/README.md",
            ctx_revoked,
        ))
        .expect("policy.evaluate revoked peer");
    assert_eq!(dec_revoked.effect, PolicyEffect::Deny);

    // agui.poll_events / agui.submit_panel_action
    let polled = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(50),
        })
        .expect("agui.poll_events");
    assert!(!polled.events.is_empty());
    assert!(polled.next_seq >= 1);
    assert!(matches!(
        polled.events[0].event,
        AgUiEvent::StructuredPanelRendered { .. }
    ));

    let panel_ack = client
        .submit_panel_action(&PanelActionCallback {
            panel_id: "mock-welcome-panel".to_owned(),
            action_id: "confirm-smoke".to_owned(),
            form_values: BTreeMap::from([("note".to_owned(), "ok".to_owned())]),
            submitted_at_ms: 1_765_900_004_000,
        })
        .expect("agui.submit_panel_action");
    assert!(panel_ack.accepted);

    daemon.shutdown_and_verify(
        client,
        "governor/capability/mesh/agui smoke complete",
        sock_path.as_deref(),
    );
}

#[test]
fn smoke_tcp_loopback() {
    let (mut daemon, mut client) = SpawnedDaemon::spawn_tcp();
    let health = client.health().expect("TCP system.health");
    assert!(health.ok);
    assert!(health.mock_mode);
    assert_eq!(health.contract_version, CONTRACT_VERSION);
    daemon.shutdown_and_verify(client, "tcp smoke complete", None);
}

#[test]
fn smoke_memory_oversize_recovery_and_agui_byte_pagination() {
    let (mut daemon, mut client) = SpawnedDaemon::spawn_tcp();
    let big_content = "a".repeat(550_000);

    for (idx, mem_id) in ["big-t1-a", "big-t1-b"].into_iter().enumerate() {
        let ack = client
            .put_memory(&MemoryEntry {
                memory_id: mem_id.to_owned(),
                tier: MemoryTier::T1,
                decay_class: MemoryDecayClass::Semantic,
                content: big_content.clone(),
                source_task_id: None,
                confidence: 0.9,
                created_at_ms: 1_734_437_200_000 + idx as u64,
                confirmed_by: None,
            })
            .expect("memory.put 550 KB T1 must succeed");
        assert_eq!(ack.memory_id, mem_id);
    }

    let err = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(2),
        })
        .expect_err("2 x 550 KB memory.query_prompt must return controlled RPC error");
    assert!(
        matches!(err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::CAPACITY_LIMIT_EXCEEDED),
        "expected CAPACITY_LIMIT_EXCEEDED, got {err:?}"
    );
    assert!(client.is_open());

    let health = client
        .health()
        .expect("system.health must succeed on same connection after controlled error");
    assert!(health.ok);

    let single = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(1),
        })
        .expect("memory.query_prompt(limit: 1) must succeed on same connection");
    assert_eq!(single.entries.len(), 1);
    assert_eq!(single.entries[0].content.len(), 550_000);

    let baseline = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .expect("baseline agui.poll_events");
    for (idx, mem_id) in ["big-t2-a", "big-t2-b"].into_iter().enumerate() {
        let ack = client
            .put_memory(&MemoryEntry {
                memory_id: mem_id.to_owned(),
                tier: MemoryTier::T2Proposed,
                decay_class: MemoryDecayClass::Episodic,
                content: big_content.clone(),
                source_task_id: None,
                confidence: 0.85,
                created_at_ms: 1_734_437_300_000 + idx as u64,
                confirmed_by: None,
            })
            .expect("memory.put 550 KB T2_PROPOSED must succeed");
        assert_eq!(ack.memory_id, mem_id);
    }

    let page1 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: baseline.next_seq,
            limit: Some(10),
        })
        .expect("agui.poll_events page 1");
    assert_eq!(page1.events.len(), 1);
    assert_eq!(page1.next_seq, page1.events[0].seq);

    let page2 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: page1.next_seq,
            limit: Some(10),
        })
        .expect("agui.poll_events page 2");
    assert_eq!(page2.events.len(), 1);
    assert!(page2.next_seq > page1.next_seq);

    let page3 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: page2.next_seq,
            limit: Some(10),
        })
        .expect("agui.poll_events page 3");
    assert!(page3.events.is_empty());
    assert_eq!(page3.next_seq, page2.next_seq);

    daemon.shutdown_and_verify(client, "oversize recovery smoke complete", None);
}

#[test]
fn smoke_task_get_handoff_oversize_recovery() {
    let (mut daemon, mut client) = SpawnedDaemon::spawn_tcp();
    let big_task = TaskId::new("task-ho-big").expect("task id");
    let small_task = TaskId::new("task-ho-small").expect("task id");

    for tid in [&big_task, &small_task] {
        client
            .create_task(&TaskSpec {
                task_id: tid.clone(),
                parent_task_id: None,
                goal: "Verify task.get_handoff oversize recovery".to_owned(),
                acceptance_criteria: vec!["done".to_owned()],
                budget: sample_budget(500_000, 50_000, 30_000, 10),
                locality: TaskLocality::LocalBound,
                lease_scope: LeaseScope::LocalSingleNode,
                constraints: vec![],
            })
            .expect("task.create");
    }

    let big_summary = "s".repeat(550_000);
    for (idx, entry_id) in ["ho-big-1", "ho-big-2"].into_iter().enumerate() {
        client
            .append_journal(&TaskJournalEntry {
                entry_id: entry_id.to_owned(),
                task_id: big_task.clone(),
                step_index: (idx as u64) + 1,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Verifier,
                summary: big_summary.clone(),
                artifacts: vec![],
                verdict: Some(VerifierVerdict {
                    outcome: VerifierOutcome::Pass,
                    reason: "ok".to_owned(),
                    checks_passed: vec![],
                    checks_failed: vec![],
                    evidence_refs: vec![],
                }),
                timestamp_ms: 1_765_900_010_000 + idx as u64,
            })
            .expect("task.append_journal 550 KB Pass entry");
    }

    let err = client
        .get_handoff(&big_task)
        .expect_err("2 x 550 KB confirmed_progress handoff must return controlled RPC error");
    assert!(
        matches!(err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::CAPACITY_LIMIT_EXCEEDED),
        "expected CAPACITY_LIMIT_EXCEEDED, got {err:?}"
    );
    assert!(client.is_open());

    let health = client
        .health()
        .expect("system.health must succeed after task.get_handoff oversize error");
    assert!(health.ok);

    let small_handoff = client
        .get_handoff(&small_task)
        .expect("small task.get_handoff must succeed on the same connection");
    assert_eq!(small_handoff.task_id, small_task);
    assert_eq!(small_handoff.open_requirements, vec!["done"]);

    daemon.shutdown_and_verify(client, "task.get_handoff oversize recovery complete", None);
}

#[test]
fn smoke_oversized_t2_proposal_rejected_without_blocking_agui_queue() {
    let (mut daemon, mut client) = SpawnedDaemon::spawn_tcp();
    let baseline = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .expect("baseline agui.poll_events");

    let oversized_entry = MemoryEntry {
        memory_id: "t2-oversize-retry".to_owned(),
        tier: MemoryTier::T2Proposed,
        decay_class: MemoryDecayClass::Episodic,
        content: "x".repeat(MAX_FRAME_BYTES - 250),
        source_task_id: None,
        confidence: 0.9,
        created_at_ms: 1_734_437_400_000,
        confirmed_by: None,
    };
    let err = client
        .put_memory(&oversized_entry)
        .expect_err("oversized T2_PROPOSED must be rejected before AG-UI enqueue");
    assert!(
        matches!(err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::CAPACITY_LIMIT_EXCEEDED),
        "expected CAPACITY_LIMIT_EXCEEDED, got {err:?}"
    );
    assert!(client.is_open());

    client
        .put_memory(&MemoryEntry {
            memory_id: "t2-small-second".to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Episodic,
            content: "small-valid-proposal".to_owned(),
            source_task_id: None,
            confidence: 0.9,
            created_at_ms: 1_734_437_400_001,
            confirmed_by: None,
        })
        .expect("small valid T2_PROPOSED must succeed");

    client
        .put_memory(&MemoryEntry {
            memory_id: "t2-oversize-retry".to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Episodic,
            content: "smaller-retry-content".to_owned(),
            source_task_id: None,
            confidence: 0.9,
            created_at_ms: 1_734_437_400_002,
            confirmed_by: None,
        })
        .expect("retry with same memory_id and smaller content must succeed");

    let p1 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: baseline.next_seq,
            limit: Some(1),
        })
        .expect("poll event 1");
    assert_eq!(p1.events.len(), 1);
    assert_eq!(p1.events[0].seq, baseline.next_seq + 1);
    match &p1.events[0].event {
        AgUiEvent::T2ProposalQueued { entry } => assert_eq!(entry.memory_id, "t2-small-second"),
        other => panic!("expected T2ProposalQueued(t2-small-second), got {other:?}"),
    }

    let p2 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: p1.next_seq,
            limit: Some(1),
        })
        .expect("poll event 2");
    assert_eq!(p2.events.len(), 1);
    assert_eq!(p2.events[0].seq, baseline.next_seq + 2);
    match &p2.events[0].event {
        AgUiEvent::T2ProposalQueued { entry } => {
            assert_eq!(entry.memory_id, "t2-oversize-retry");
            assert_eq!(entry.content, "smaller-retry-content");
        }
        other => panic!("expected T2ProposalQueued(t2-oversize-retry), got {other:?}"),
    }

    let p3 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: p2.next_seq,
            limit: Some(1),
        })
        .expect("poll empty tail");
    assert!(p3.events.is_empty());
    assert_eq!(p3.next_seq, p2.next_seq);

    daemon.shutdown_and_verify(client, "t2 oversize non-blocking smoke complete", None);
}
