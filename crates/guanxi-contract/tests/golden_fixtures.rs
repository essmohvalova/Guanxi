//! Rust-side golden fixture verification (`#56`):
//! - exact round-trip deserialization/serialization for all 10 canonical `v0_9_*.json` files;
//! - domain `.validate()` checks and 100% `$defs` coverage;
//! - `N-1` forward/backward compatibility checks for `v0_9_n_minus_1_compat.json`;
//! - preservation of `fixtures/golden/contract_v0_1_smoke.json`;
//! - best-effort detection of recognizable card data across full golden JSON documents
//!   (does not replace full secret/PII scanning).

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

fn validate_event(event: &agui::AgUiEvent) -> Result<(), String> {
    event
        .validate()
        .map_err(|e| format!("invalid AG-UI event: {e}"))
}

fn validate_envelope(envelope: &agui::AgUiEnvelope) -> Result<(), String> {
    envelope
        .validate()
        .map_err(|e| format!("invalid AG-UI envelope: {e}"))
}

fn validate_poll_events_response(resp: &rpc::PollEventsResponse) -> Result<(), String> {
    for envelope in &resp.events {
        validate_envelope(envelope)?;
    }
    Ok(())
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
            b.validate().unwrap_or_else(|e| {
                panic!("DomainTrustBinding `{}` failed validate: {e}", case.name)
            });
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
            snap.validate().unwrap_or_else(|e| {
                panic!("ResourceSnapshot `{}` failed validate: {e}", case.name)
            });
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
            m.validate().unwrap_or_else(|e| {
                panic!("ConnectorManifest `{}` failed validate: {e}", case.name)
            });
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
            wrapper.validate().unwrap_or_else(|e| {
                panic!("StructuredPanelNode `{}` failed validate: {e}", case.name)
            });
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
            let ev = round_trip_typed::<agui::AgUiEvent>(case);
            validate_event(&ev)
                .unwrap_or_else(|e| panic!("AgUiEvent `{}` failed validation: {e}", case.name));
        }
        "AgUiEnvelope" => {
            let env = round_trip_typed::<agui::AgUiEnvelope>(case);
            validate_envelope(&env)
                .unwrap_or_else(|e| panic!("AgUiEnvelope `{}` failed validation: {e}", case.name));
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
            let response = round_trip_typed::<rpc::RpcSuccessResponse>(case);
            if case.name == "rpc_success_response_health" {
                let health: rpc::HealthResponse = serde_json::from_value(response.result).expect(
                    "rpc_success_response_health result must deserialize as HealthResponse",
                );
                assert_eq!(health.contract_version, CONTRACT_VERSION);
                assert_eq!(health.schema_namespace, SCHEMA_NAMESPACE);
            }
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
            let resp = round_trip_typed::<rpc::MemoryQueryResponse>(case);
            for entry in &resp.entries {
                entry.validate().unwrap_or_else(|e| {
                    panic!(
                        "MemoryQueryResponse `{}` contained invalid MemoryEntry: {e}",
                        case.name
                    )
                });
            }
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
            let resp = round_trip_typed::<rpc::PollEventsResponse>(case);
            validate_poll_events_response(&resp).unwrap_or_else(|e| {
                panic!("PollEventsResponse `{}` failed validation: {e}", case.name)
            });
        }

        other => panic!("unhandled def `{other}` in golden case `{}`", case.name),
    }
}

fn contains_card_signal(value: &Value) -> bool {
    match value {
        Value::String(s) => vault_ipc::contains_bank_card_input(s),
        Value::Number(n) => vault_ipc::contains_bank_card_input(&n.to_string()),
        Value::Array(items) => items.iter().any(contains_card_signal),
        Value::Object(map) => map.iter().any(|(key, value)| {
            if vault_ipc::contains_bank_card_input(key) || contains_card_signal(value) {
                return true;
            }
            if !vault_ipc::is_sensitive_card_field(key) {
                return false;
            }
            let digits = match value {
                Value::String(s) => s.trim().to_owned(),
                Value::Number(n) => n.to_string(),
                _ => return false,
            };
            matches!(digits.len(), 3 | 4) && digits.bytes().all(|b| b.is_ascii_digit())
        }),
        _ => false,
    }
}

fn check_fixture_for_card_signals(raw: &str, file: &str) {
    let doc: Value = serde_json::from_str(raw).expect("golden JSON");
    // Neither field names nor candidate values belong in this diagnostic.
    assert!(
        !contains_card_signal(&doc),
        "possible card data detected in golden fixture `{file}`"
    );
}

#[test]
fn card_scan_handles_keys_numbers_and_ordinary_counters() {
    // Synthetic test data constructed only in memory.
    let sample = format!("4{}", "1".repeat(15));
    let numeric: Value = serde_json::from_str(&sample).unwrap();
    assert!(contains_card_signal(&numeric));
    assert!(contains_card_signal(&serde_json::json!({ (sample): true })));
    assert!(contains_card_signal(&serde_json::json!({ "cvv": 123 })));
    assert!(contains_card_signal(&serde_json::json!({ "cvc": "1234" })));
    assert!(!contains_card_signal(&serde_json::json!({
        "max_steps": 123,
        "timestamp_ms": 1734437205000_u64,
        "input_field_hint": "cc-number"
    })));
}

#[test]
fn nested_panel_limit_512_passes_and_513_fails_across_event_envelope_and_poll_response() {
    let make_panel = |node_count: usize| agui::StructuredPanel {
        panel_id: "panel-limit-test".into(),
        title: "Limit Test".into(),
        nodes: (0..node_count)
            .map(|i| agui::StructuredPanelNode::ActionButton {
                action_id: format!("act-{i}"),
                label: "Ok".into(),
                style: agui::ActionButtonStyle::Primary,
            })
            .collect(),
    };

    for (count, expect_ok) in [
        (agui::MAX_PANEL_NODES, true),
        (agui::MAX_PANEL_NODES + 1, false),
    ] {
        let event = agui::AgUiEvent::StructuredPanelRendered {
            panel: make_panel(count),
        };
        assert_eq!(
            validate_event(&event).is_ok(),
            expect_ok,
            "AgUiEvent panel validation mismatch for {count} nodes"
        );

        let envelope = agui::AgUiEnvelope {
            seq: 1,
            timestamp_ms: 1_734_437_209_000,
            event,
        };
        assert_eq!(
            validate_envelope(&envelope).is_ok(),
            expect_ok,
            "AgUiEnvelope panel validation mismatch for {count} nodes"
        );

        let poll = rpc::PollEventsResponse {
            events: vec![envelope],
            next_seq: 2,
        };
        assert_eq!(
            validate_poll_events_response(&poll).is_ok(),
            expect_ok,
            "PollEventsResponse panel validation mismatch for {count} nodes"
        );
    }
}

#[test]
fn canonical_v0_9_golden_fixtures_round_trip_and_cover_all_defs() {
    let golden_dir = repo_root().join("fixtures/golden");
    let schema_raw =
        fs::read_to_string(repo_root().join("fixtures/schema/guanxi-contract-v0.9.schema.json"))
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
        check_fixture_for_card_signals(&raw, fname);
        let env: GoldenEnvelope = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid envelope in {fname}: {e}"));
        assert_eq!(env.contract_version, CONTRACT_VERSION, "{fname}");
        assert!(!env.cases.is_empty(), "{fname} must have >= 1 case");
        if fname == "v0_9_rpc.json" {
            assert!(
                env.cases.iter().any(|case| {
                    case.name == "rpc_success_response_health" && case.def == "RpcSuccessResponse"
                }),
                "v0_9_rpc.json missing required system.health response example"
            );
        }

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
            verify_canonical_case(case);
            covered_defs.insert(case.def.clone());
        }
    }

    assert_eq!(
        covered_defs, expected_defs,
        "every $defs entry in ContractSchemaRoot should be covered by a canonical golden case"
    );
}

fn assert_compat_value_recursive(case_name: &str, path: &str, input: &Value, output: &Value) {
    match input {
        Value::Object(in_map) => {
            let out_map = output.as_object().unwrap_or_else(|| {
                panic!("expected JSON object at `{path}` after re-serialization in `{case_name}`")
            });
            for (field, value) in in_map {
                let child_path = format!("{path}.{field}");
                if field.starts_with("future_") {
                    assert!(
                        out_map.get(field).is_none(),
                        "unknown extension field `{child_path}` was not ignored in `{case_name}`"
                    );
                } else {
                    let serialized = out_map.get(field).unwrap_or_else(|| {
                        panic!(
                            "known legacy field `{child_path}` disappeared after re-serialization in `{case_name}`"
                        )
                    });
                    assert_compat_value_recursive(case_name, &child_path, value, serialized);
                }
            }
        }
        Value::Array(in_items) => {
            let out_items = output.as_array().unwrap_or_else(|| {
                panic!("expected JSON array at `{path}` after re-serialization in `{case_name}`")
            });
            assert_eq!(
                out_items.len(),
                in_items.len(),
                "array length mismatch at `{path}` in `{case_name}`"
            );
            for (idx, (in_el, out_el)) in in_items.iter().zip(out_items.iter()).enumerate() {
                assert_compat_value_recursive(case_name, &format!("{path}[{idx}]"), in_el, out_el);
            }
        }
        _ => assert_eq!(
            output, input,
            "known legacy value at `{path}` changed after round-trip in `{case_name}`"
        ),
    }
}

fn read_compat<T: DeserializeOwned + Serialize>(case: &GoldenCase) -> T {
    let parsed: T = serde_json::from_value(case.payload.clone())
        .unwrap_or_else(|e| panic!("failed to parse N-1 case `{}`: {e}", case.name));
    let output = serde_json::to_value(&parsed)
        .unwrap_or_else(|e| panic!("failed to re-serialize N-1 case `{}`: {e}", case.name));
    assert_compat_value_recursive(&case.name, "$", &case.payload, &output);
    parsed
}

#[test]
fn n_minus_1_compat_fixture_ignores_unknown_fields_and_fills_defaults() {
    let path = repo_root().join("fixtures/golden").join(COMPAT_FILE);
    let raw = fs::read_to_string(&path).expect("read v0_9_n_minus_1_compat.json");
    check_fixture_for_card_signals(&raw, COMPAT_FILE);
    let env: GoldenEnvelope = serde_json::from_str(&raw).expect("parse compat envelope");
    assert_eq!(env.contract_version, CONTRACT_VERSION);

    // Minimum floor of 8 N-1 scenarios: each must exercise its omitted optional fields AND an
    // unknown `future_*` extension (additional future compat cases remain allowed).
    let required_scenarios: &[(&str, Option<&str>, &[&str])] = &[
        (
            "TaskSpec",
            None,
            &["parent_task_id", "constraints", "acceptance_criteria"],
        ),
        (
            "PolicyRequestContext",
            None,
            &["taint_level", "target_origin", "sensitivity_class"],
        ),
        (
            "VaultResolveRequest",
            None,
            &["target_host", "target_origin", "sensitivity_class"],
        ),
        ("PeerRevokeCommand", None, &["sla_ms"]),
        ("StructuredPanelNode", Some("card"), &["children"]),
        ("StructuredPanelNode", Some("action_button"), &["style"]),
        ("RpcResponse", None, &[]),
        (
            "DomainTrustBinding",
            None,
            &["peer_scope", "revoked", "allowed_methods", "path_prefixes"],
        ),
    ];
    for &(def, node_type, omitted_fields) in required_scenarios {
        assert!(
            env.cases.iter().any(|case| {
                case.def == def
                    && node_type.is_none_or(|tag| case.payload["node_type"] == tag)
                    && case.payload.as_object().is_some_and(|fields| {
                        fields.keys().any(|key| key.starts_with("future_"))
                    })
                    && omitted_fields
                        .iter()
                        .all(|key| case.payload.get(*key).is_none())
            }),
            "missing required N-1 scenario for `{def}` (node_type={node_type:?}, omitted={omitted_fields:?})"
        );
    }

    for case in &env.cases {
        match case.name.as_str() {
            "n_minus_1_task_spec_omitted_optionals_and_extra_field" => {
                let parsed: task_handoff::TaskSpec = read_compat(case);
                assert_eq!(parsed.task_id.as_str(), "task-compat-001");
                assert_eq!(parsed.parent_task_id, None);
                assert!(parsed.acceptance_criteria.is_empty());
                assert!(parsed.constraints.is_empty());
            }
            "n_minus_1_policy_context_legacy_web_tainted_without_taint_level"
            | "n_minus_1_policy_context_contradictory_taint_fields" => {
                let parsed: policy::PolicyRequestContext = read_compat(case);
                assert!(parsed.web_tainted);
                assert_eq!(parsed.taint_level, policy::TaintLevel::CleanUserIntent);
                assert_eq!(parsed.effective_taint(), policy::TaintLevel::UntrustedWeb);
                assert_eq!(parsed.target_origin, None);
                assert_eq!(parsed.sensitivity_class, None);
            }
            "n_minus_1_vault_resolve_request_omitted_origin_and_class" => {
                let parsed: vault_ipc::VaultResolveRequest = read_compat(case);
                assert_eq!(parsed.vault_ref.as_str(), "vault://demo/legacy_key");
                assert_eq!(parsed.requested_mode, vault_ipc::VaultMode::SandboxMcpEnv);
                assert_eq!(parsed.target_host, None);
                assert_eq!(parsed.target_origin, None);
                assert_eq!(parsed.sensitivity_class, None);
            }
            "n_minus_1_peer_revoke_command_default_sla_500ms" => {
                let parsed: mesh_ops::PeerRevokeCommand = read_compat(case);
                assert_eq!(parsed.peer_endpoint_id, "iroh-peer-compat");
                assert_eq!(parsed.sla_ms, mesh_ops::DEFAULT_PEER_REVOKE_SLA_MS);
            }
            "n_minus_1_structured_panel_node_card_defaults" => {
                let parsed: agui::StructuredPanelNode = read_compat(case);
                assert_eq!(
                    parsed,
                    agui::StructuredPanelNode::Card {
                        title: "Compat Card".into(),
                        children: vec![],
                    }
                );
            }
            "n_minus_1_structured_panel_node_action_button_default_style" => {
                let parsed: agui::StructuredPanelNode = read_compat(case);
                assert_eq!(
                    parsed,
                    agui::StructuredPanelNode::ActionButton {
                        action_id: "compat_confirm".into(),
                        label: "Continue".into(),
                        style: agui::ActionButtonStyle::Primary,
                    }
                );
            }
            "n_minus_1_rpc_response_ok_with_future_field" => {
                let parsed: rpc::RpcResponse = read_compat(case);
                match parsed {
                    rpc::RpcResponse::Ok(ok) => {
                        assert_eq!(ok.jsonrpc, "2.0");
                        assert_eq!(ok.id, Some(rpc::RpcId::Number(99)));
                        assert_eq!(ok.result, serde_json::json!({"ok": true}));
                    }
                    rpc::RpcResponse::Err(_) => panic!("expected Ok variant"),
                }
            }
            "n_minus_1_rpc_response_err_with_future_field" => {
                let parsed: rpc::RpcResponse = read_compat(case);
                match parsed {
                    rpc::RpcResponse::Err(err) => {
                        assert_eq!(err.jsonrpc, "2.0");
                        assert_eq!(err.id, Some(rpc::RpcId::Number(100)));
                        assert_eq!(err.error.code, rpc::RpcErrorCode::POLICY_DENIED);
                        assert_eq!(err.error.message, "policy denied");
                    }
                    rpc::RpcResponse::Ok(_) => panic!("expected Err variant"),
                }
            }
            "n_minus_1_domain_trust_binding_default_peer_scope_and_revoked" => {
                let parsed: vault_ipc::DomainTrustBinding = read_compat(case);
                assert_eq!(parsed.binding_id, "tofu-compat-001");
                assert_eq!(parsed.peer_scope, vault_ipc::PeerTrustScope::OwnerLocalOnly);
                assert!(parsed.allowed_methods.is_empty());
                assert!(parsed.path_prefixes.is_empty());
                assert!(!parsed.revoked);
                assert!(parsed.validate().is_ok());
            }
            other => panic!("unexpected compat case `{other}` (def=`{}`)", case.def),
        }
    }
}

#[test]
fn historical_v0_1_smoke_fixture_remains_unchanged_and_compatible() {
    let raw = fs::read_to_string(repo_root().join("fixtures/golden/contract_v0_1_smoke.json"))
        .expect("read contract_v0_1_smoke.json");
    check_fixture_for_card_signals(&raw, "contract_v0_1_smoke.json");
    let parsed: V01SmokeFixture =
        serde_json::from_str(&raw).expect("v0.1 smoke fixture must remain N-1 compatible");
    assert_eq!(parsed.contract_version, "0.1.0-alpha");
    assert_eq!(parsed.schema_namespace, SCHEMA_NAMESPACE);
    assert_eq!(
        parsed.ports,
        CONTRACT_PORTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(parsed.trust_levels.len(), 5);
    assert_eq!(parsed.lease_scopes.len(), 2);
    assert_eq!(parsed.memory_tiers.len(), 4);
}

#[derive(Debug, Deserialize)]
struct IdnaParityFixture {
    cases: Vec<IdnaParityCase>,
}

#[derive(Debug, Deserialize)]
struct IdnaParityCase {
    origin: String,
    expected_valid: bool,
    note: String,
}

#[test]
fn shared_idna_origin_parity_dataset_matches_contract_validator() {
    let raw = fs::read_to_string(repo_root().join("fixtures/idna_origin_parity.json"))
        .expect("read fixtures/idna_origin_parity.json");
    check_fixture_for_card_signals(&raw, "idna_origin_parity.json");
    let fixture: IdnaParityFixture =
        serde_json::from_str(&raw).expect("parse fixtures/idna_origin_parity.json");
    assert!(
        !fixture.cases.is_empty(),
        "idna_origin_parity.json must contain parity test cases"
    );
    for case in &fixture.cases {
        assert_eq!(
            vault_ipc::is_canonical_https_origin(&case.origin),
            case.expected_valid,
            "IDNA origin parity mismatch for {:?} ({})",
            case.origin,
            case.note
        );
    }
}
