//! Shared cross-module contract for Guanxi v3.1 (`Contract v0.9.0`).
//!
//! This crate is the single source of truth for wire types, JSON-RPC 2.0 envelopes,
//! Tier-0 security invariants (`ADR-0002`, `ADR-0003`, `ADR-0004`), synchronous `&self`
//! port traits, and Draft 2020-12 JSON Schema generation ([`ContractSchemaRoot`]).

pub mod agui;
pub mod capability;
pub mod governor;
pub mod intake;
pub mod memory_otel;
pub mod mesh_ops;
pub mod policy;
pub mod ports;
pub mod rpc;
pub mod task_handoff;
pub mod vault_ipc;

pub use crate::memory_otel::MemoryTier;
pub use crate::mesh_ops::LeaseScope;
pub use crate::policy::TrustLevel;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Frozen wire contract version for Gate 1 (`#30` / `#55`).
pub const CONTRACT_VERSION: &str = "0.9.0";
/// Stable telemetry and contract schema namespace (`guanxi.v1`).
pub const SCHEMA_NAMESPACE: &str = "guanxi.v1";
/// Canonical list of all 9 contract modules (`ADR-0003`, `ADR-0004`).
pub const CONTRACT_PORTS: [&str; 9] = [
    "task_handoff",
    "policy",
    "vault_ipc",
    "governor",
    "capability",
    "intake",
    "mesh_ops",
    "memory_otel",
    "agui",
];
/// Unconditional fail-closed policy rule identifier blocking raw bank card details in LLM/CDP.
pub const BANK_CARD_DENY: &str = "BANK_CARD_DENY";
/// Maximum safe integer representable losslessly in JavaScript/TypeScript (`2^53 - 1`).
pub const MAX_SAFE_JS_INT: u64 = 9_007_199_254_740_991;

/// Umbrella schema root referenced by `schemars::schema_for!(ContractSchemaRoot)` to emit the
/// complete `$defs` graph for all 9 domain modules and JSON-RPC 2.0 wire types (`#56`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ContractSchemaRoot {
    // 1. task_handoff
    pub task_id: task_handoff::TaskId,
    pub actor_role: task_handoff::ActorRole,
    pub task_state: task_handoff::TaskState,
    pub task_spec: task_handoff::TaskSpec,
    pub verifier_outcome: task_handoff::VerifierOutcome,
    pub verifier_verdict: task_handoff::VerifierVerdict,
    pub compaction_summary: task_handoff::CompactionSummary,
    pub task_journal_entry: task_handoff::TaskJournalEntry,
    pub handoff_envelope: task_handoff::HandoffEnvelope,

    // 2. policy
    pub trust_level: policy::TrustLevel,
    pub action_class: policy::ActionClass,
    pub egress_zone: policy::EgressZone,
    pub budget_envelope: policy::BudgetEnvelope,
    pub taint_level: policy::TaintLevel,
    pub policy_request_context: policy::PolicyRequestContext,
    pub action_envelope: policy::ActionEnvelope,
    pub grant_token: policy::GrantToken,
    pub subgrant_request: policy::SubgrantRequest,
    pub policy_effect: policy::PolicyEffect,
    pub policy_decision: policy::PolicyDecision,

    // 3. vault_ipc
    pub vault_ref: vault_ipc::VaultRef,
    pub vault_mode: vault_ipc::VaultMode,
    pub data_sensitivity_class: vault_ipc::DataSensitivityClass,
    pub dlp_action: vault_ipc::DlpAction,
    pub dlp_verdict: vault_ipc::DlpVerdict,
    pub peer_trust_scope: vault_ipc::PeerTrustScope,
    pub vault_resolve_request: vault_ipc::VaultResolveRequest,
    pub vault_resolve_result: vault_ipc::VaultResolveResult,
    pub domain_trust_binding: vault_ipc::DomainTrustBinding,
    pub ipc_peer_identity: vault_ipc::IpcPeerIdentity,
    pub sec_ui_approval: vault_ipc::SecUiApproval,

    // 4. governor
    pub governor_phase: governor::GovernorPhase,
    pub process_signal: governor::ProcessSignal,
    pub pause_command: governor::PauseCommand,
    pub pause_ack: governor::PauseAck,
    pub resume_ack: governor::ResumeAck,
    pub sidecar_stop_policy: governor::SidecarStopPolicy,
    pub resource_snapshot: governor::ResourceSnapshot,

    // 5. capability
    pub install_scope: capability::InstallScope,
    pub resource_requirements: capability::ResourceRequirements,
    pub capability_selector: capability::CapabilitySelector,
    pub capability_manifest: capability::CapabilityManifest,
    pub capability_invocation: capability::CapabilityInvocation,
    pub capability_invocation_result: capability::CapabilityInvocationResult,
    pub capability_diff: capability::CapabilityDiff,
    pub skill_check_report: capability::SkillCheckReport,

    // 6. intake
    pub trigger_kind: intake::TriggerKind,
    pub trigger_spec: intake::TriggerSpec,
    pub connector_manifest: intake::ConnectorManifest,

    // 7. mesh_ops
    pub fencing_epoch: mesh_ops::FencingEpoch,
    pub lease_scope: mesh_ops::LeaseScope,
    pub task_locality: mesh_ops::TaskLocality,
    pub sleep_handoff_budget: mesh_ops::SleepHandoffBudget,
    pub quota_entry_state: mesh_ops::QuotaEntryState,
    pub peer_quota_ledger_entry: mesh_ops::PeerQuotaLedgerEntry,
    pub peer_revoke_command: mesh_ops::PeerRevokeCommand,
    pub peer_revoke_ack: mesh_ops::PeerRevokeAck,
    pub backup_pre_hook: mesh_ops::BackupPreHook,
    pub custom_probe: mesh_ops::CustomProbe,

    // 8. memory_otel
    pub memory_tier: memory_otel::MemoryTier,
    pub actr_decay_params: memory_otel::ActrDecayParams,
    pub memory_decay_class: memory_otel::MemoryDecayClass,
    pub memory_entry: memory_otel::MemoryEntry,
    pub cold_archive_index_entry: memory_otel::ColdArchiveIndexEntry,
    pub otel_record_v1: memory_otel::OtelRecordV1,

    // 9. agui
    pub key_value_item: agui::KeyValueItem,
    pub form_field_type: agui::FormFieldType,
    pub form_field: agui::FormField,
    pub action_button_style: agui::ActionButtonStyle,
    pub structured_panel_node: agui::StructuredPanelNode,
    pub structured_panel: agui::StructuredPanel,
    pub panel_action_callback: agui::PanelActionCallback,
    pub panel_action_ack: agui::PanelActionAck,
    pub agui_event: agui::AgUiEvent,
    pub agui_envelope: agui::AgUiEnvelope,

    // 10. rpc
    pub rpc_id: rpc::RpcId,
    pub rpc_error_code: rpc::RpcErrorCode,
    pub rpc_error_object: rpc::RpcErrorObject,
    pub rpc_request: rpc::RpcRequest,
    pub rpc_success_response: rpc::RpcSuccessResponse,
    pub rpc_error_response: rpc::RpcErrorResponse,
    pub rpc_response: rpc::RpcResponse,
    pub rpc_method: rpc::RpcMethod,
    pub health_response: rpc::HealthResponse,
    pub version_response: rpc::VersionResponse,
    pub shutdown_request: rpc::ShutdownRequest,
    pub shutdown_ack: rpc::ShutdownAck,
    pub mint_subgrant_params: rpc::MintSubgrantParams,
    pub task_record: rpc::TaskRecord,
    pub append_journal_ack: rpc::AppendJournalAck,
    pub task_id_params: rpc::TaskIdParams,
    pub acquire_lease_request: rpc::AcquireLeaseRequest,
    pub lease_grant: rpc::LeaseGrant,
    pub memory_put_ack: rpc::MemoryPutAck,
    pub memory_query_request: rpc::MemoryQueryRequest,
    pub memory_query_response: rpc::MemoryQueryResponse,
    pub confirm_t2_request: rpc::ConfirmT2Request,
    pub capability_list_response: rpc::CapabilityListResponse,
    pub poll_events_request: rpc::PollEventsRequest,
    pub poll_events_response: rpc::PollEventsResponse,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct V01SmokeFixture {
        contract_version: String,
        schema_namespace: String,
        ports: Vec<String>,
        trust_levels: Vec<TrustLevel>,
        lease_scopes: Vec<LeaseScope>,
        memory_tiers: Vec<MemoryTier>,
    }

    fn contains_key_recursively(val: &serde_json::Value, forbidden_key: &str) -> bool {
        match val {
            serde_json::Value::Object(map) => {
                if map.contains_key(forbidden_key) {
                    return true;
                }
                map.values()
                    .any(|v| contains_key_recursively(v, forbidden_key))
            }
            serde_json::Value::Array(arr) => arr
                .iter()
                .any(|v| contains_key_recursively(v, forbidden_key)),
            _ => false,
        }
    }

    #[test]
    fn trust_delegation_is_monotonic() {
        assert!(TrustLevel::L3.can_delegate_to(TrustLevel::L2));
        assert!(TrustLevel::L2.can_delegate_to(TrustLevel::L2));
        assert!(!TrustLevel::L2.can_delegate_to(TrustLevel::L3));
        assert!(!TrustLevel::L0.can_delegate_to(TrustLevel::L4));
    }

    #[test]
    fn proposed_memory_is_invisible_in_prompt() {
        assert!(MemoryTier::T0.visible_in_prompt());
        assert!(MemoryTier::T1.visible_in_prompt());
        assert!(!MemoryTier::T2Proposed.visible_in_prompt());
        assert!(MemoryTier::T2Confirmed.visible_in_prompt());
    }

    #[test]
    fn v0_1_golden_fixture_remains_n_minus_1_compatible() {
        let raw = include_str!("../../../fixtures/golden/contract_v0_1_smoke.json");
        let parsed: V01SmokeFixture =
            serde_json::from_str(raw).expect("v0.1 golden fixture must deserialize into v0.9 types");
        assert_eq!(parsed.contract_version, "0.1.0-alpha");
        assert_eq!(parsed.schema_namespace, SCHEMA_NAMESPACE);
        let expected_ports: Vec<String> = CONTRACT_PORTS.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(parsed.ports, expected_ports);
        assert_eq!(
            parsed.trust_levels,
            vec![
                TrustLevel::L0,
                TrustLevel::L1,
                TrustLevel::L2,
                TrustLevel::L3,
                TrustLevel::L4,
            ]
        );
        assert_eq!(
            parsed.lease_scopes,
            vec![LeaseScope::LocalSingleNode, LeaseScope::FleetLinearizable]
        );
        assert_eq!(
            parsed.memory_tiers,
            vec![
                MemoryTier::T0,
                MemoryTier::T1,
                MemoryTier::T2Proposed,
                MemoryTier::T2Confirmed,
            ]
        );
    }

    #[test]
    fn contract_schema_root_emits_required_defs_and_clean_rpc_response() {
        let schema1 = schemars::schema_for!(ContractSchemaRoot);
        let schema2 = schemars::schema_for!(ContractSchemaRoot);
        let json1 = serde_json::to_string_pretty(&schema1).unwrap();
        let json2 = serde_json::to_string_pretty(&schema2).unwrap();
        assert_eq!(json1, json2, "schema generation must be deterministic");

        let root: serde_json::Value = serde_json::from_str(&json1).unwrap();
        assert_eq!(
            root["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );

        let defs = root["$defs"]
            .as_object()
            .expect("ContractSchemaRoot must emit $defs");

        // Required scalar newtypes and DLP/TOFU + RPC defs
        for name in [
            "TaskId",
            "VaultRef",
            "FencingEpoch",
            "RpcErrorCode",
            "DataSensitivityClass",
            "DlpAction",
            "DlpVerdict",
            "PeerTrustScope",
            "TaintLevel",
            "DomainTrustBinding",
            "RpcMethod",
            "RpcRequest",
            "RpcResponse",
            "RpcSuccessResponse",
            "RpcErrorResponse",
            "StructuredPanel",
            "StructuredPanelNode",
            "AgUiEvent",
            "OtelRecordV1",
        ] {
            assert!(defs.contains_key(name), "missing required $defs/{name}");
        }

        // Exact primitive shapes for scalar newtypes
        assert_eq!(defs["TaskId"]["type"], "string");
        assert_eq!(defs["VaultRef"]["type"], "string");
        assert_eq!(defs["FencingEpoch"]["type"], "integer");
        assert_eq!(defs["RpcErrorCode"]["type"], "integer");

        // RpcSuccessResponse and RpcErrorResponse must require "id" (and allow null)
        for resp_def in ["RpcSuccessResponse", "RpcErrorResponse"] {
            let req_fields = defs[resp_def]["required"]
                .as_array()
                .unwrap_or_else(|| panic!("{resp_def} missing `required` array"));
            assert!(
                req_fields.iter().any(|v| v == "id"),
                "{resp_def} must include `id` in `required` (JSON-RPC 2.0 §5)"
            );
            let id_prop = &defs[resp_def]["properties"]["id"];
            let id_any_of = id_prop["anyOf"]
                .as_array()
                .unwrap_or_else(|| panic!("{resp_def}.properties.id must remain nullable anyOf"));
            assert!(
                id_any_of.iter().any(|v| v["type"] == "null"),
                "{resp_def}.properties.id must allow null"
            );
        }

        // RpcResponse must NOT contain "not" (and must use anyOf for #56 TS emitter)
        let rpc_resp = &defs["RpcResponse"];
        assert!(
            !contains_key_recursively(rpc_resp, "not"),
            "RpcResponse schema must not contain `not`"
        );
        assert!(
            rpc_resp.get("anyOf").is_some(),
            "RpcResponse schema should use anyOf"
        );

        // No unsupported structural keywords anywhere in the root schema (#56 fail-closed emitter)
        for unsupported in [
            "not",
            "if",
            "then",
            "else",
            "patternProperties",
            "dependentSchemas",
            "propertyNames",
            "unevaluatedProperties",
            "contains",
        ] {
            assert!(
                !contains_key_recursively(&root, unsupported),
                "generated schema contains unsupported keyword `{unsupported}`"
            );
        }

        // Quarantine check: zero v1.1 / v2+ types in $defs
        let quarantined = [
            "Loro",
            "Kopia",
            "DuckLake",
            "Wasmtime",
            "Petgraph",
            "GigaAm",
            "Mlg2",
            "ModeD",
            "Gpui",
            "CartMandate",
            "SafeBrowsing",
        ];
        for key in defs.keys() {
            for banned in quarantined {
                assert!(
                    !key.contains(banned),
                    "quarantined v1.1/v2+ symbol {banned} leaked into $defs/{key}"
                );
            }
        }
    }
}
