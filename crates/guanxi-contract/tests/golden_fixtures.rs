//! Rust-side golden fixture verification (`#56`):
//! - exact round-trip deserialization/serialization for all 10 canonical `v0_9_*.json` files;
//! - domain `.validate()` checks and 100% `$defs` coverage;
//! - `N-1` forward/backward compatibility checks for `v0_9_n_minus_1_compat.json`;
//! - preservation of `fixtures/golden/contract_v0_1_smoke.json`;
//! - mechanical `BANK_CARD_DENY` scan ensuring zero PAN/CVV digit sequences in any fixture.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use guanxi_contract::{
    agui, capability, governor, intake, memory_otel, mesh_ops, policy, rpc, task_handoff,
    vault_ipc, CONTRACT_PORTS, CONTRACT_VERSION, SCHEMA_NAMESPACE,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const CANONICAL_FILES: [&str; 10] = [
    "v0_9_task_handoff.json",
    "v0_9_policy.json",
    "v0_9_vault_ipc.json",
    "v0_9_governor.json",
    "v0_9_capability.json",
    "v0_9_intake.json",
    "v0_9_mesh_ops.json",
    "v0_9_memory_otel.json",
    "v0_9_agui.json",
    "v0_9_rpc.json",
];

const COMPAT_FILE: &str = "v0_9_n_minus_1_compat.json";

#[derive(Debug, Deserialize)]
struct GoldenEnvelope {
    contract_version: String,
    cases: Vec<GoldenCase>,
}

#[derive(Debug, Deserialize)]
struct GoldenCase {
    name: String,
    def: String,
    payload: Value,
}

#[derive(Deserialize)]
struct V01SmokeFixture {
    contract_version: String,
    schema_namespace: String,
    ports: Vec<String>,
    trust_levels: Vec<policy::TrustLevel>,
    lease_scopes: Vec<mesh_ops::LeaseScope>,
    memory_tiers: Vec<memory_otel::MemoryTier>,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn round_trip_typed<T>(case: &GoldenCase) -> T
where
    T: DeserializeOwned + Serialize,
{
    let parsed: T = serde_json::from_value(case.payload.clone()).unwrap_or_else(|e| {
        panic!(
            "failed to deserialize golden case `{}` as `{}`: {e}",
            case.name, case.def
        )
    });
    let reserialized = serde_json::to_value(&parsed).unwrap_or_else(|e| {
        panic!(
            "failed to re-serialize golden case `{}` as `{}`: {e}",
            case.name, case.def
        )
    });
    assert_eq!(
        reserialized, case.payload,
        "round-trip mismatch for golden case `{}` (`{}`)",
        case.name, case.def
    );
    parsed
}

fn verify_canonical_case(case: &GoldenCase) {
    match case.def.as_str() {
        // 1. task_handoff
        "TaskId" => {
            let _ = round_trip_typed::<task_handoff::TaskId>(case);
        }
        "ActorRole" => {
            let _ = round_trip_typed::<task_handoff::ActorRole>(case);
        }
        "TaskState" => {
            let _ = round_trip_typed::<task_handoff::TaskState>(case);
        }
        "TaskSpec" => {
            let _ = round_trip_typed::<task_handoff::TaskSpec>(case);
        }
        "VerifierOutcome" => {
            let _ = round_trip_typed::<task_handoff::VerifierOutcome>(case);
        }
        "VerifierVerdict" => {
            let _ = round_trip_typed::<task_handoff::VerifierVerdict>(case);
        }
        "CompactionSummary" => {
            let _ = round_trip_typed::<task_handoff::CompactionSummary>(case);
        }
        "TaskJournalEntry" => {
            let _ = round_trip_typed::<task_handoff::TaskJournalEntry>(case);
        }
        "HandoffEnvelope" => {
            let _ = round_trip_typed::<task_handoff::HandoffEnvelope>(case);
        }

        // 2. policy
        "TrustLevel" => {
            let _ = round_trip_typed::<policy::TrustLevel>(case);
        }
        "ActionClass" => {
            let _ = round_trip_typed::<policy::ActionClass>(case);
        }
        "EgressZone" => {
            let _ = round_trip_typed::<policy::EgressZone>(case);
        }
        "BudgetEnvelope" => {
            let b = round_trip_typed::<policy::BudgetEnvelope>(case);
            assert!(b.is_js_safe(), "budget in `{}` must be JS-safe", case.name);
        }
        "TaintLevel" => {
            let _ = round_trip_typed::<policy::TaintLevel>(case);
        }
        "PolicyRequestContext" => {
            let _ = round_trip_typed::<policy::PolicyRequestContext>(case);
        }
        "ActionEnvelope" => {
            let _ = round_trip_typed::<policy::ActionEnvelope>(case);
        }
        "GrantToken" => {
            let _ = round_trip_typed::<policy::GrantToken>(case);
        }
        "SubgrantRequest" => {
            let _ = round_trip_typed::<policy::SubgrantRequest>(case);
        }
        "PolicyEffect" => {
            let _ = round_trip_typed::<policy::PolicyEffect>(case);
        }
        "PolicyDecision" => {
            let _ = round_trip_typed::<policy::PolicyDecision>(case);
        }

        // 3. vault_ipc
        "VaultRef" => {
            let _ = round_trip_typed::<vault_ipc::VaultRef>(case);
        }
        "VaultMode" => {
            let _ = round_trip_typed::<vault_ipc::VaultMode>(case);
        }
        "DataSensitivityClass" => {
            let _ = round_trip_typed::<vault_ipc::DataSensitivityClass>(case);
        }
        "DlpAction" => {
            let _ = round_trip_typed::<vault_ipc::DlpAction>(case);
        }
        "DlpVerdict" => {
            let _ = round_trip_typed::<vault_ipc::DlpVerdict>(case);
        }
        "PeerTrustScope" => {
            let _ = round_trip_typed::<vault_ipc::PeerTrustScope>(case);
        }
        "VaultResolveRequest" => {
            let _ = round_trip_typed::<vault_ipc::VaultResolveRequest>(case);
        }
        "VaultResolveResult" => {
            let _ = round_trip_typed::<vault_ipc::VaultResolveResult>(case);
        }
        "DomainTrustBinding" => {
            let b = round_trip_typed::<vault_ipc::DomainTrustBinding>(case);
            b.validate()
                .unwrap_or_else(|e| panic!("DomainTrustBinding `{}` failed validate: {e}", case.name));
        }
        "IpcPeerIdentity" => {
            let _ = round_trip_typed::<vault_ipc::IpcPeerIdentity>(case);
        }
        "SecUiApproval" => {
            let _ = round_trip_typed::<vault_ipc::SecUiApproval>(case);
        }

        // 4. governor
        "GovernorPhase" => {
            let _ = round_trip_typed::<governor::GovernorPhase>(case);
        }
        "ProcessSignal" => {
            let _ = round_trip_typed::<governor::ProcessSignal>(case);
        }
        "PauseCommand" => {
            let _ = round_trip_typed::<governor::PauseCommand>(case);
        }
        "PauseAck" => {
            let _ = round_trip_typed::<governor::PauseAck>(case);
        }
        "ResumeAck" => {
            let _ = round_trip_typed::<governor::ResumeAck>(case);
        }
        "SidecarStopPolicy" => {
            let _ = round_trip_typed::<governor::SidecarStopPolicy>(case);
        }
        "ResourceSnapshot" => {
            let snap = round_trip_typed::<governor::ResourceSnapshot>(case);
            snap.validate()
                .unwrap_or_else(|e| panic!("ResourceSnapshot `{}` failed validate: {e}", case.name));
        }

        // 5. capability
        "InstallScope" => {
            let _ = round_trip_typed::<capability::InstallScope>(case);
        }
        "ResourceRequirements" => {
            let _ = round_trip_typed::<capability::ResourceRequirements>(case);
        }
        "CapabilitySelector" => {
            let _ = round_trip_typed::<capability::CapabilitySelector>(case);
        }
        "CapabilityManifest" => {
            let _ = round_trip_typed::<capability::CapabilityManifest>(case);
        }
        "CapabilityInvocation" => {
            let _ = round_trip_typed::<capability::CapabilityInvocation>(case);
        }
        "CapabilityInvocationResult" => {
            let _ = round_trip_typed::<capability::CapabilityInvocationResult>(case);
        }
        "CapabilityDiff" => {
            let _ = round_trip_typed::<capability::CapabilityDiff>(case);
        }
        "SkillCheckReport" => {
            let _ = round_trip_typed::<capability::SkillCheckReport>(case);
        }

        // 6. intake
        "TriggerKind" => {
            let _ = round_trip_typed::<intake::TriggerKind>(case);
        }
        "TriggerSpec" => {
            let _ = round_trip_typed::<intake::TriggerSpec>(case);
        }
        "ConnectorManifest" => {
            let m = round_trip_typed::<intake::ConnectorManifest>(case);
            m.validate()
                .unwrap_or_else(|e| panic!("ConnectorManifest `{}` failed validate: {e}", case.name));
        }

        // 7. mesh_ops
        "FencingEpoch" => {
            let _ = round_trip_typed::<mesh_ops::FencingEpoch>(case);
        }
        "LeaseScope" => {
            let _ = round_trip_typed::<mesh_ops::LeaseScope>(case);
        }
        "TaskLocality" => {
            let _ = round_trip_typed::<mesh_ops::TaskLocality>(case);
        }
        "SleepHandoffBudget" => {
            let b = round_trip_typed::<mesh_ops::SleepHandoffBudget>(case);
            assert!(b.fits_budget(b.max_payload_bytes));
        }
        "QuotaEntryState" => {
            let _ = round_trip_typed::<mesh_ops::QuotaEntryState>(case);
        }
        "PeerQuotaLedgerEntry" => {
            let _ = round_trip_typed::<mesh_ops::PeerQuotaLedgerEntry>(case);
        }
        "PeerRevokeCommand" => {
            let _ = round_trip_typed::<mesh_ops::PeerRevokeCommand>(case);
        }
        "PeerRevokeAck" => {
            let _ = round_trip_typed::<mesh_ops::PeerRevokeAck>(case);
        }
        "BackupPreHook" => {
            let _ = round_trip_typed::<mesh_ops::BackupPreHook>(case);
        }
        "CustomProbe" => {
            let _ = round_trip_typed::<mesh_ops::CustomProbe>(case);
        }

        // 8. memory_otel
        "MemoryTier" => {
            let _ = round_trip_typed::<memory_otel::MemoryTier>(case);
        }
        "ActrDecayParams" => {
            let _ = round_trip_typed::<memory_otel::ActrDecayParams>(case);
        }
        "MemoryDecayClass" => {
            let _ = round_trip_typed::<memory_otel::MemoryDecayClass>(case);
        }
        "MemoryEntry" => {
            let entry = round_trip_typed::<memory_otel::MemoryEntry>(case);
            entry
                .validate()
                .unwrap_or_else(|e| panic!("MemoryEntry `{}` failed validate: {e}", case.name));
        }
        "ColdArchiveIndexEntry" => {
            let _ = round_trip_typed::<memory_otel::ColdArchiveIndexEntry>(case);
        }
        "OtelRecordV1" => {
            let rec = round_trip_typed::<memory_otel::OtelRecordV1>(case);
            rec.validate()
                .unwrap_or_else(|e| panic!("OtelRecordV1 `{}` failed validate: {e}", case.name));
        }

        // 9. agui
        "KeyValueItem" => {
            let _ = round_trip_typed::<agui::KeyValueItem>(case);
        }
        "FormFieldType" => {
            let _ = round_trip_typed::<agui::FormFieldType>(case);
        }
        "FormField" => {
            let _ = round_trip_typed::<agui::FormField>(case);
        }
        "ActionButtonStyle" => {
            let _ = round_trip_typed::<agui::ActionButtonStyle>(case);
        }
        "StructuredPanelNode" => {
            let node = round_trip_typed::<agui::StructuredPanelNode>(case);
            let wrapper = agui::StructuredPanel {
                panel_id: "wrap-check".into(),
                title: "Wrap Check".into(),
                nodes: vec![node],
            };
            wrapper
                .validate()
                .unwrap_or_else(|e| panic!("StructuredPanelNode `{}` failed validate: {e}", case.name));
        }
        "StructuredPanel" => {
            let panel = round_trip_typed::<agui::StructuredPanel>(case);
            panel
                .validate()
                .unwrap_or_else(|e| panic!("StructuredPanel `{}` failed validate: {e}", case.name));
        }
        "PanelActionCallback" => {
            let _ = round_trip_typed::<agui::PanelActionCallback>(case);
        }
        "PanelActionAck" => {
            let _ = round_trip_typed::<agui::PanelActionAck>(case);
        }
        "AgUiEvent" => {
            let _ = round_trip_typed::<agui::AgUiEvent>(case);
        }
        "AgUiEnvelope" => {
            let _ = round_trip_typed::<agui::AgUiEnvelope>(case);
        }

        // 10. rpc
        "RpcId" => {
            let _ = round_trip_typed::<rpc::RpcId>(case);
        }
        "RpcErrorCode" => {
            let _ = round_trip_typed::<rpc::RpcErrorCode>(case);
        }
        "RpcErrorObject" => {
            let _ = round_trip_typed::<rpc::RpcErrorObject>(case);
        }
        "RpcRequest" => {
            let req = round_trip_typed::<rpc::RpcRequest>(case);
            req.validate()
                .unwrap_or_else(|e| panic!("RpcRequest `{}` failed validate: {e}", case.name));
        }
        "RpcSuccessResponse" => {
            let _ = round_trip_typed::<rpc::RpcSuccessResponse>(case);
        }
        "RpcErrorResponse" => {
            let _ = round_trip_typed::<rpc::RpcErrorResponse>(case);
        }
        "RpcResponse" => {
            let _ = round_trip_typed::<rpc::RpcResponse>(case);
        }
        "RpcMethod" => {
            let _ = round_trip_typed::<rpc::RpcMethod>(case);
        }
        "HealthResponse" => {
            let _ = round_trip_typed::<rpc::HealthResponse>(case);
        }
        "VersionResponse" => {
            let _ = round_trip_typed::<rpc::VersionResponse>(case);
        }
        "ShutdownRequest" => {
            let _ = round_trip_typed::<rpc::ShutdownRequest>(case);
        }
        "ShutdownAck" => {
            let _ = round_trip_typed::<rpc::ShutdownAck>(case);
        }
        "MintSubgrantParams" => {
            let _ = round_trip_typed::<rpc::MintSubgrantParams>(case);
        }
        "TaskRecord" => {
            let _ = round_trip_typed::<rpc::TaskRecord>(case);
        }
        "AppendJournalAck" => {
            let _ = round_trip_typed::<rpc::AppendJournalAck>(case);
        }
        "TaskIdParams" => {
            let _ = round_trip_typed::<rpc::TaskIdParams>(case);
        }
        "AcquireLeaseRequest" => {
            let _ = round_trip_typed::<rpc::AcquireLeaseRequest>(case);
        }
        "LeaseGrant" => {
            let _ = round_trip_typed::<rpc::LeaseGrant>(case);
        }
        "MemoryPutAck" => {
            let _ = round_trip_typed::<rpc::MemoryPutAck>(case);
        }
        "MemoryQueryRequest" => {
            let _ = round_trip_typed::<rpc::MemoryQueryRequest>(case);
        }
        "MemoryQueryResponse" => {
            let _ = round_trip_typed::<rpc::MemoryQueryResponse>(case);
        }
        "ConfirmT2Request" => {
            let _ = round_trip_typed::<rpc::ConfirmT2Request>(case);
        }
        "CapabilityListResponse" => {
            let _ = round_trip_typed::<rpc::CapabilityListResponse>(case);
        }
        "PollEventsRequest" => {
            let _ = round_trip_typed::<rpc::PollEventsRequest>(case);
        }
        "PollEventsResponse" => {
            let _ = round_trip_typed::<rpc::PollEventsResponse>(case);
        }

        other => panic!("unhandled def `{other}` in golden case `{}`", case.name),
    }
}

fn assert_no_bank_card_digits_recursive(file: &str, path: &str, val: &Value) {
    match val {
        Value::String(s) => {
            assert!(
                !vault_ipc::contains_bank_card_input(s),
                "DLP violation (NFT-7): golden fixture `{file}` at `{path}` triggered contains_bank_card_input"
            );
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                assert_no_bank_card_digits_recursive(file, &format!("{path}[{idx}]"), item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_no_bank_card_digits_recursive(file, &format!("{path}.{k}"), v);
            }
        }
        _ => {}
    }
}

#[test]
fn canonical_v0_9_golden_fixtures_round_trip_and_cover_all_defs() {
    let golden_dir = repo_root().join("fixtures/golden");
    let schema_raw = fs::read_to_string(
        repo_root().join("fixtures/schema/guanxi-contract-v0.9.schema.json"),
    )
    .expect("read schema");
    let schema: Value = serde_json::from_str(&schema_raw).expect("parse schema");
    let expected_defs: BTreeSet<String> = schema["$defs"]
        .as_object()
        .expect("$defs object")
        .keys()
        .cloned()
        .collect();

    // Verify exact set of v0_9_*.json files on disk.
    let mut disk_v09_files = BTreeSet::new();
    for entry in fs::read_dir(&golden_dir).expect("read fixtures/golden") {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if name.starts_with("v0_9_") && name.ends_with(".json") {
            disk_v09_files.insert(name);
        }
    }
    let mut expected_files: BTreeSet<String> =
        CANONICAL_FILES.iter().map(|s| (*s).to_owned()).collect();
    expected_files.insert(COMPAT_FILE.to_owned());
    assert_eq!(
        disk_v09_files, expected_files,
        "fixtures/golden/v0_9_*.json set mismatch"
    );

    let mut covered_defs = BTreeSet::new();
    for fname in CANONICAL_FILES {
        let raw = fs::read_to_string(golden_dir.join(fname))
            .unwrap_or_else(|e| panic!("failed to read {fname}: {e}"));
        let env: GoldenEnvelope =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid envelope in {fname}: {e}"));
        assert_eq!(env.contract_version, CONTRACT_VERSION, "{fname}");
        assert!(!env.cases.is_empty(), "{fname} must have >= 1 case");

        let mut seen_names = BTreeSet::new();
        for case in &env.cases {
            assert!(
                seen_names.insert(case.name.clone()),
                "duplicate case name `{}` in {fname}",
                case.name
            );
            assert!(
                expected_defs.contains(&case.def),
                "case `{}` in {fname} references unknown def `{}`",
                case.name,
                case.def
            );
            assert_no_bank_card_digits_recursive(fname, &case.name, &case.payload);
            verify_canonical_case(case);
            covered_defs.insert(case.def.clone());
        }
    }

    assert_eq!(
        covered_defs, expected_defs,
        "every $defs entry in ContractSchemaRoot should be covered by a canonical golden case"
    );
}

#[test]
fn n_minus_1_compat_fixture_ignores_unknown_fields_and_fills_defaults() {
    let path = repo_root().join("fixtures/golden").join(COMPAT_FILE);
    let raw = fs::read_to_string(&path).expect("read v0_9_n_minus_1_compat.json");
    let env: GoldenEnvelope = serde_json::from_str(&raw).expect("parse compat envelope");
    assert_eq!(env.contract_version, CONTRACT_VERSION);
    assert!(!env.cases.is_empty());

    for case in &env.cases {
        assert_no_bank_card_digits_recursive(COMPAT_FILE, &case.name, &case.payload);
        match case.def.as_str() {
            "TaskSpec" => {
                let parsed: task_handoff::TaskSpec =
                    serde_json::from_value(case.payload.clone()).expect("N-1 TaskSpec");
                assert_eq!(parsed.task_id.as_str(), "task-compat-001");
                assert_eq!(parsed.parent_task_id, None);
                assert!(parsed.acceptance_criteria.is_empty());
                assert!(parsed.constraints.is_empty());
            }
            "PolicyRequestContext" => {
                let parsed: policy::PolicyRequestContext =
                    serde_json::from_value(case.payload.clone()).expect("N-1 PolicyRequestContext");
                assert!(parsed.web_tainted);
                assert_eq!(parsed.taint_level, policy::TaintLevel::CleanUserIntent);
                assert_eq!(parsed.effective_taint(), policy::TaintLevel::UntrustedWeb);
                assert_eq!(parsed.target_origin, None);
                assert_eq!(parsed.sensitivity_class, None);
            }
            "VaultResolveRequest" => {
                let parsed: vault_ipc::VaultResolveRequest =
                    serde_json::from_value(case.payload.clone()).expect("N-1 VaultResolveRequest");
                assert_eq!(parsed.vault_ref.as_str(), "vault://demo/legacy_key");
                assert_eq!(parsed.requested_mode, vault_ipc::VaultMode::SandboxMcpEnv);
                assert_eq!(parsed.target_host, None);
                assert_eq!(parsed.target_origin, None);
                assert_eq!(parsed.sensitivity_class, None);
            }
            "PeerRevokeCommand" => {
                let parsed: mesh_ops::PeerRevokeCommand =
                    serde_json::from_value(case.payload.clone()).expect("N-1 PeerRevokeCommand");
                assert_eq!(parsed.peer_endpoint_id, "iroh-peer-compat");
                assert_eq!(parsed.sla_ms, mesh_ops::DEFAULT_PEER_REVOKE_SLA_MS);
            }
            "StructuredPanelNode" => {
                let parsed: agui::StructuredPanelNode =
                    serde_json::from_value(case.payload.clone()).expect("N-1 StructuredPanelNode");
                match case.name.as_str() {
                    "n_minus_1_structured_panel_node_card_defaults" => {
                        assert_eq!(
                            parsed,
                            agui::StructuredPanelNode::Card {
                                title: "Compat Card".into(),
                                children: vec![],
                            }
                        );
                    }
                    "n_minus_1_structured_panel_node_action_button_default_style" => {
                        assert_eq!(
                            parsed,
                            agui::StructuredPanelNode::ActionButton {
                                action_id: "compat_confirm".into(),
                                label: "Continue".into(),
                                style: agui::ActionButtonStyle::Primary,
                            }
                        );
                    }
                    other => panic!("unexpected StructuredPanelNode compat case `{other}`"),
                }
            }
            "RpcResponse" => {
                let parsed: rpc::RpcResponse =
                    serde_json::from_value(case.payload.clone()).expect("N-1 RpcResponse");
                match parsed {
                    rpc::RpcResponse::Ok(ok) => {
                        assert_eq!(ok.jsonrpc, "2.0");
                        assert_eq!(ok.id, Some(rpc::RpcId::Number(99)));
                        assert_eq!(ok.result, serde_json::json!({"ok": true}));
                    }
                    rpc::RpcResponse::Err(_) => panic!("expected Ok variant"),
                }
            }
            "DomainTrustBinding" => {
                let parsed: vault_ipc::DomainTrustBinding =
                    serde_json::from_value(case.payload.clone()).expect("N-1 DomainTrustBinding");
                assert_eq!(parsed.binding_id, "tofu-compat-001");
                assert_eq!(parsed.peer_scope, vault_ipc::PeerTrustScope::OwnerLocalOnly);
                assert!(parsed.allowed_methods.is_empty());
                assert!(parsed.path_prefixes.is_empty());
                assert!(!parsed.revoked);
                assert!(parsed.validate().is_ok());
            }
            other => panic!("unexpected compat def `{other}` in case `{}`", case.name),
        }
    }
}

#[test]
fn historical_v0_1_smoke_fixture_remains_unchanged_and_compatible() {
    let raw = fs::read_to_string(repo_root().join("fixtures/golden/contract_v0_1_smoke.json"))
        .expect("read contract_v0_1_smoke.json");
    let parsed: V01SmokeFixture =
        serde_json::from_str(&raw).expect("v0.1 smoke fixture must remain N-1 compatible");
    assert_eq!(parsed.contract_version, "0.1.0-alpha");
    assert_eq!(parsed.schema_namespace, SCHEMA_NAMESPACE);
    assert_eq!(
        parsed.ports,
        CONTRACT_PORTS.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()
    );
    assert_eq!(parsed.trust_levels.len(), 5);
    assert_eq!(parsed.lease_scopes.len(), 2);
    assert_eq!(parsed.memory_tiers.len(), 4);
}
