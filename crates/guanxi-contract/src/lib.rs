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

/// Unified redaction marker used by custom `Debug`/`Display` implementations on raw payload carriers.
pub(crate) const REDACTED_DEBUG: &str = "<redacted>";

/// Canonical repository-relative paths for generated contract artifacts.
#[doc(hidden)]
pub mod artifact_paths {
    pub const SCHEMA_DIR_REL: &str = "fixtures/schema";
    pub const SCHEMA_FILE_NAME: &str = "guanxi-contract-v0.9.schema.json";
    pub const SCHEMA_REL: &str = "fixtures/schema/guanxi-contract-v0.9.schema.json";
    pub const TS_REL: &str = "packages/contract-ts/src/index.ts";
}

/// Returns `true` if `s` is non-empty, within `max_len` UTF-8 bytes, trimmed, and free of
/// Unicode control characters.
pub fn is_clean_identifier(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.trim() == s && !s.chars().any(char::is_control)
}

/// Returns `true` if `s` is an exact 64-character lowercase ASCII hexadecimal SHA-256 digest.
pub fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` if `v` fits losslessly in JavaScript/TypeScript `number` (`<= 2^53 - 1`).
pub const fn is_js_safe_u64(v: u64) -> bool {
    v <= MAX_SAFE_JS_INT
}

/// Strips control characters from an untrusted string and truncates it safely on a UTF-8 char
/// boundary so the returned string never exceeds `max_bytes` bytes.
pub fn format_bounded_untrusted(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut truncated = false;
    for ch in s.chars() {
        if ch.is_control() {
            continue;
        }
        let ch_len = ch.len_utf8();
        if out.len().saturating_add(ch_len) > max_bytes {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated && max_bytes >= 3 {
        while out.len().saturating_add(3) > max_bytes {
            if out.pop().is_none() {
                break;
            }
        }
        out.push_str("...");
    }
    out
}

/// `serde_json::Value` wrapper whose `Deserialize` implementation rejects duplicate object keys
/// at any nesting depth while preserving `serde_json`'s recursion depth limit (`128`).
pub(crate) struct UniqueJsonValue(pub(crate) serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct UniqueVisitor;

        impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
            type Value = UniqueJsonValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Number(value.into())))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(|n| UniqueJsonValue(serde_json::Value::Number(n)))
                    .ok_or_else(|| serde::de::Error::custom("invalid JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(value)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueJsonValue>()? {
                    values.push(elem.0);
                }
                Ok(UniqueJsonValue(serde_json::Value::Array(values)))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut map = serde_json::Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate JSON object key"));
                    }
                    let value = access.next_value::<UniqueJsonValue>()?;
                    map.insert(key, value.0);
                }
                Ok(UniqueJsonValue(serde_json::Value::Object(map)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

/// Parses a JSON string into [`serde_json::Value`], rejecting duplicate object keys at any
/// nesting depth while preserving `serde_json`'s recursion depth limit (`128`).
pub fn parse_json_unique(input: &str) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::from_str::<UniqueJsonValue>(input).map(|v| v.0)
}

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

    // 10b. rpc replay minimal additive slice (#97, proposed until #35 joint review)
    pub operation_key: rpc::OperationKey,
    pub version_capabilities_response: rpc::VersionCapabilitiesResponse,
    pub idempotent_rpc_request: rpc::IdempotentRpcRequest,
    pub get_operation_receipt_request: rpc::GetOperationReceiptRequest,
    pub operation_receipt_state: rpc::OperationReceiptState,
    pub absent_receipt_state: rpc::AbsentReceiptState,
    pub absent_receipt_error_data: rpc::AbsentReceiptErrorData,
    pub delivery_state: rpc::DeliveryState,
    pub operation_receipt: rpc::OperationReceipt,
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

    /// Fail-closed Draft 2020-12 subset validator (matching the keywords emitted by `schemars` v1)
    /// used to prove 1-to-1 equivalence between Rust `Deserialize` and the generated JSON Schema.
    ///
    /// Panics on any dangling `$ref` or unhandled schema keyword so test regressions can never
    /// silently pass.
    fn validates_against_schema(
        root: &serde_json::Value,
        schema: &serde_json::Value,
        instance: &serde_json::Value,
    ) -> bool {
        if let Some(b) = schema.as_bool() {
            return b;
        }
        let Some(obj) = schema.as_object() else {
            panic!("invalid JSON Schema node (expected object or bool): {schema}");
        };

        // Fail closed on any keyword not explicitly handled or recognized as an annotation.
        const ALLOWED_KEYS: &[&str] = &[
            "$schema",
            "$id",
            "$defs",
            "$ref",
            "title",
            "description",
            "default",
            "format",
            "type",
            "const",
            "enum",
            "minimum",
            "maximum",
            "minLength",
            "maxLength",
            "pattern",
            "allOf",
            "anyOf",
            "oneOf",
            "required",
            "properties",
            "additionalProperties",
        ];
        for key in obj.keys() {
            assert!(
                ALLOWED_KEYS.contains(&key.as_str()),
                "unhandled JSON Schema keyword `{key}` in test validator: {schema}"
            );
        }

        if let Some(ref_str) = obj.get("$ref").and_then(|v| v.as_str()) {
            let def_name = ref_str
                .strip_prefix("#/$defs/")
                .expect("only local #/$defs/ refs expected");
            let target = root["$defs"]
                .get(def_name)
                .unwrap_or_else(|| panic!("dangling $ref to missing $defs/{def_name}"));
            if !validates_against_schema(root, target, instance) {
                return false;
            }
        }

        if let Some(const_val) = obj.get("const") {
            if instance != const_val {
                return false;
            }
        }

        if let Some(enum_vals) = obj.get("enum").and_then(|v| v.as_array()) {
            if !enum_vals.iter().any(|v| v == instance) {
                return false;
            }
        }

        if let Some(ty) = obj.get("type") {
            let matches_single_type = |t: &str| -> bool {
                match t {
                    "null" => instance.is_null(),
                    "boolean" => instance.is_boolean(),
                    "string" => instance.is_string(),
                    "array" => instance.is_array(),
                    "object" => instance.is_object(),
                    "number" => instance.is_number(),
                    "integer" => instance.is_i64() || instance.is_u64(),
                    _ => panic!("unsupported JSON Schema type `{t}`"),
                }
            };
            let ok = match ty {
                serde_json::Value::String(s) => matches_single_type(s),
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .any(matches_single_type),
                _ => panic!("invalid `type` keyword: {ty}"),
            };
            if !ok {
                return false;
            }
        }

        if let Some(min) = obj.get("minimum").and_then(|v| v.as_f64()) {
            if let Some(n) = instance.as_f64() {
                if n < min {
                    return false;
                }
            }
        }

        if let Some(max) = obj.get("maximum").and_then(|v| v.as_f64()) {
            if let Some(n) = instance.as_f64() {
                if n > max {
                    return false;
                }
            }
        }

        if let Some(min_len) = obj.get("minLength").and_then(|v| v.as_u64()) {
            if let Some(s) = instance.as_str() {
                if (s.chars().count() as u64) < min_len {
                    return false;
                }
            }
        }

        if let Some(max_len) = obj.get("maxLength").and_then(|v| v.as_u64()) {
            if let Some(s) = instance.as_str() {
                if (s.chars().count() as u64) > max_len {
                    return false;
                }
            }
        }

        if obj.contains_key("pattern") {
            panic!("test subset validator does not evaluate `pattern` keywords: {schema}");
        }

        if let Some(all_of) = obj.get("allOf").and_then(|v| v.as_array()) {
            if !all_of
                .iter()
                .all(|sub| validates_against_schema(root, sub, instance))
            {
                return false;
            }
        }

        if let Some(any_of) = obj.get("anyOf").and_then(|v| v.as_array()) {
            if !any_of
                .iter()
                .any(|sub| validates_against_schema(root, sub, instance))
            {
                return false;
            }
        }

        if let Some(one_of) = obj.get("oneOf").and_then(|v| v.as_array()) {
            let count = one_of
                .iter()
                .filter(|sub| validates_against_schema(root, sub, instance))
                .count();
            if count != 1 {
                return false;
            }
        }

        if let Some(inst_obj) = instance.as_object() {
            if let Some(req) = obj.get("required").and_then(|v| v.as_array()) {
                for key in req.iter().filter_map(|v| v.as_str()) {
                    if !inst_obj.contains_key(key) {
                        return false;
                    }
                }
            }
            let props = obj.get("properties").and_then(|v| v.as_object());
            if let Some(props_map) = props {
                for (key, prop_schema) in props_map {
                    if let Some(val) = inst_obj.get(key) {
                        if !validates_against_schema(root, prop_schema, val) {
                            return false;
                        }
                    }
                }
            }
            if let Some(addl) = obj.get("additionalProperties") {
                for (key, val) in inst_obj {
                    let declared = props.is_some_and(|p| p.contains_key(key));
                    if !declared && !validates_against_schema(root, addl, val) {
                        return false;
                    }
                }
            }
        }

        true
    }

    #[test]
    fn shared_helpers_and_parse_json_unique_enforce_invariants() {
        assert!(is_clean_identifier("id-1", 16));
        assert!(!is_clean_identifier("", 16));
        assert!(!is_clean_identifier(" padded", 16));
        assert!(!is_clean_identifier("bad\nid", 16));
        assert!(!is_clean_identifier("toolong", 4));

        assert!(is_lower_sha256_hex(&"a".repeat(64)));
        assert!(!is_lower_sha256_hex(&"A".repeat(64)));
        assert!(!is_lower_sha256_hex("deadbeef"));

        assert!(is_js_safe_u64(MAX_SAFE_JS_INT));
        assert!(!is_js_safe_u64(MAX_SAFE_JS_INT + 1));

        assert_eq!(format_bounded_untrusted("ab\ncd\x00ef", 16), "abcdef");
        assert_eq!(format_bounded_untrusted("abcdefghij", 7), "abcd...");
        assert_eq!(format_bounded_untrusted("éééé", 6), "é...");
        assert_eq!(format_bounded_untrusted("abc", 2), "ab");
        assert_eq!(format_bounded_untrusted("abc", 0), "");

        assert!(parse_json_unique(r#"{"a":1,"b":{"c":[1,{"d":2}]}}"#).is_ok());
        assert!(parse_json_unique(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json_unique(r#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(parse_json_unique(r#"[{"x":1,"x":2}]"#).is_err());
        // Preserve serde_json recursion limit (128)
        let deep = format!("{}{}", "[".repeat(130), "]".repeat(130));
        assert!(parse_json_unique(&deep).is_err());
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
        let parsed: V01SmokeFixture = serde_json::from_str(raw)
            .expect("v0.1 golden fixture must deserialize into v0.9 types");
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
            "OperationKey",
            "VersionCapabilitiesResponse",
            "IdempotentRpcRequest",
            "GetOperationReceiptRequest",
            "OperationReceiptState",
            "AbsentReceiptState",
            "AbsentReceiptErrorData",
            "DeliveryState",
            "OperationReceipt",
        ] {
            assert!(defs.contains_key(name), "missing required $defs/{name}");
        }

        // Exact primitive shapes for scalar newtypes
        assert_eq!(defs["TaskId"]["type"], "string");
        assert_eq!(defs["VaultRef"]["type"], "string");
        assert_eq!(defs["FencingEpoch"]["type"], "integer");
        assert_eq!(defs["RpcErrorCode"]["type"], "integer");
        assert_eq!(defs["OperationKey"]["type"], "string");
        assert_eq!(
            defs["OperationKey"]["minLength"],
            rpc::MIN_OPERATION_KEY_LEN
        );
        assert_eq!(
            defs["OperationKey"]["maxLength"],
            rpc::MAX_OPERATION_KEY_LEN
        );
        assert_eq!(defs["OperationKey"]["pattern"], "^[A-Za-z0-9._-]+$");

        // RpcRequest must allow missing "id" (Notification), "id": null, or RpcId, without default: null
        let rpc_req = &defs["RpcRequest"];
        let req_required = rpc_req["required"].as_array().unwrap();
        assert!(req_required.iter().any(|v| v == "jsonrpc"));
        assert!(req_required.iter().any(|v| v == "method"));
        assert!(
            !req_required.iter().any(|v| v == "id"),
            "RpcRequest.id must be optional so Notifications omit `id`"
        );
        assert!(
            rpc_req["properties"]["id"].get("default").is_none(),
            "RpcRequest.id must not emit default: null (Missing != Null)"
        );
        assert_eq!(rpc_req["properties"]["jsonrpc"]["const"], "2.0");

        // RpcSuccessResponse and RpcErrorResponse must require "id", "jsonrpc"=="2.0", and payload key
        for (resp_def, payload_key) in [
            ("RpcSuccessResponse", "result"),
            ("RpcErrorResponse", "error"),
        ] {
            let req_fields = defs[resp_def]["required"]
                .as_array()
                .unwrap_or_else(|| panic!("{resp_def} missing `required` array"));
            for expected_req in ["jsonrpc", "id", payload_key] {
                assert!(
                    req_fields.iter().any(|v| v == expected_req),
                    "{resp_def} must include `{expected_req}` in `required` (JSON-RPC 2.0 §5)"
                );
            }
            assert_eq!(defs[resp_def]["properties"]["jsonrpc"]["const"], "2.0");
            let id_prop = &defs[resp_def]["properties"]["id"];
            let id_any_of = id_prop["anyOf"]
                .as_array()
                .unwrap_or_else(|| panic!("{resp_def}.properties.id must remain nullable anyOf"));
            assert!(
                id_any_of.iter().any(|v| v["type"] == "null"),
                "{resp_def}.properties.id must allow null"
            );
        }

        // RpcResponse must NOT contain "not" and must enforce XOR via oneOf + forbidden sibling `false`
        let rpc_resp = &defs["RpcResponse"];
        assert!(
            !contains_key_recursively(rpc_resp, "not"),
            "RpcResponse schema must not contain `not`"
        );
        let resp_branches = rpc_resp["oneOf"]
            .as_array()
            .expect("RpcResponse schema must use oneOf with forbidden sibling boolean schema");
        assert_eq!(resp_branches.len(), 2);
        assert_eq!(resp_branches[0]["allOf"][1]["properties"]["error"], false);
        assert_eq!(resp_branches[1]["allOf"][1]["properties"]["result"], false);

        // Prove 1-to-1 equivalence between Rust RpcResponse::deserialize and generated JSON Schema
        let response_cases: &[(&str, serde_json::Value, bool)] = &[
            (
                "ok object result + numeric id",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}}),
                true,
            ),
            (
                "ok null result + string id",
                serde_json::json!({"jsonrpc": "2.0", "id": "req-1", "result": null}),
                true,
            ),
            (
                "ok null result + null id",
                serde_json::json!({"jsonrpc": "2.0", "id": null, "result": null}),
                true,
            ),
            (
                "ok with N-1 unknown extra field",
                serde_json::json!({"jsonrpc": "2.0", "id": 2, "result": "ok", "future_v2": 42}),
                true,
            ),
            (
                "err with null id",
                serde_json::json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse"}}),
                true,
            ),
            (
                "err with N-1 unknown extra field",
                serde_json::json!({"jsonrpc": "2.0", "id": 3, "error": {"code": -32601, "message": "missing"}, "trace": "x"}),
                true,
            ),
            (
                "both result and error object MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {"code": -32603, "message": "boom"}}),
                false,
            ),
            (
                "both result and error: null MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {}, "error": null}),
                false,
            ),
            (
                "both result: null and error object MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": null, "error": {"code": -32603, "message": "boom"}}),
                false,
            ),
            (
                "both result: null and error: null MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": null, "error": null}),
                false,
            ),
            (
                "only error: null MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": null}),
                false,
            ),
            (
                "both result and invalid error scalar MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": "x", "error": 123}),
                false,
            ),
            (
                "malformed error code string MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": "bad", "message": "x"}}),
                false,
            ),
            (
                "malformed error missing message MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32603}}),
                false,
            ),
            (
                "neither result nor error MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1}),
                false,
            ),
            (
                "missing id key MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "result": true}),
                false,
            ),
            (
                "missing jsonrpc key MUST fail",
                serde_json::json!({"id": 1, "result": true}),
                false,
            ),
            (
                "wrong jsonrpc version MUST fail",
                serde_json::json!({"jsonrpc": "1.0", "id": 1, "result": true}),
                false,
            ),
            (
                "negative integer id MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": -1, "result": true}),
                false,
            ),
            (
                "non-integer float id MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1.5, "result": true}),
                false,
            ),
            ("non-object array MUST fail", serde_json::json!([]), false),
        ];

        for (label, payload, expected) in response_cases {
            let rust_ok = serde_json::from_value::<rpc::RpcResponse>(payload.clone()).is_ok();
            let schema_ok = validates_against_schema(&root, rpc_resp, payload);
            assert_eq!(
                rust_ok, *expected,
                "Rust RpcResponse::deserialize mismatch on case `{label}`: payload={payload}"
            );
            assert_eq!(
                schema_ok, *expected,
                "JSON Schema RpcResponse mismatch on case `{label}`: payload={payload}"
            );
        }

        // Also verify RpcRequest Rust <-> Schema equivalence for Missing, Null, Value, and invalid ids
        let request_cases: &[(&str, serde_json::Value, bool)] = &[
            (
                "notification without id",
                serde_json::json!({"jsonrpc": "2.0", "method": "system.health"}),
                true,
            ),
            (
                "request with explicit null id",
                serde_json::json!({"jsonrpc": "2.0", "id": null, "method": "system.health"}),
                true,
            ),
            (
                "request with numeric id",
                serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "system.health"}),
                true,
            ),
            (
                "request with string id",
                serde_json::json!({"jsonrpc": "2.0", "id": "req-9", "method": "system.health"}),
                true,
            ),
            (
                "request with negative integer id MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": -1, "method": "system.health"}),
                false,
            ),
            (
                "request with boolean id MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": true, "method": "system.health"}),
                false,
            ),
            (
                "request with float id MUST fail",
                serde_json::json!({"jsonrpc": "2.0", "id": 1.5, "method": "system.health"}),
                false,
            ),
        ];
        for (label, payload, expected) in request_cases {
            let rust_ok = serde_json::from_value::<rpc::RpcRequest>(payload.clone()).is_ok();
            let schema_ok = validates_against_schema(&root, rpc_req, payload);
            assert_eq!(rust_ok, *expected, "Rust RpcRequest mismatch on `{label}`");
            assert_eq!(
                schema_ok, *expected,
                "Schema RpcRequest mismatch on `{label}`"
            );
        }

        // Verify IdempotentRpcRequest preserves Missing vs Null vs Value(id) without default: null
        let idem_req = &defs["IdempotentRpcRequest"];
        assert!(
            idem_req["properties"]["id"].get("default").is_none(),
            "IdempotentRpcRequest.id must not emit default: null (Missing != Null)"
        );
        assert_eq!(idem_req["properties"]["jsonrpc"]["const"], "2.0");
        assert_eq!(
            defs["GetOperationReceiptRequest"]["properties"].get("profile_id"),
            None,
            "GetOperationReceiptRequest must not accept profile_id from DTO"
        );
        assert_eq!(
            defs["AbsentReceiptState"]["enum"],
            serde_json::json!(["absent"])
        );
        assert!(
            !defs["OperationReceiptState"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "absent"),
            "OperationReceiptState must exclude `absent` (belongs only in -32006 error.data)"
        );

        let idem_cases: &[(&str, serde_json::Value, bool)] = &[
            (
                "notification without id",
                serde_json::json!({"jsonrpc": "2.0", "method": "task.create"}),
                true,
            ),
            (
                "explicit null id",
                serde_json::json!({"jsonrpc": "2.0", "id": null, "method": "task.create"}),
                true,
            ),
            (
                "numeric id with params_schema_version",
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "task.create",
                    "params_schema_version": 1
                }),
                true,
            ),
            (
                "params_schema_version 0 MUST fail",
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "task.create",
                    "params_schema_version": 0
                }),
                false,
            ),
        ];
        for (label, payload, expected) in idem_cases {
            let rust_ok =
                serde_json::from_value::<rpc::IdempotentRpcRequest>(payload.clone()).is_ok();
            let schema_ok = validates_against_schema(&root, idem_req, payload);
            assert_eq!(
                rust_ok, *expected,
                "Rust IdempotentRpcRequest mismatch on `{label}`"
            );
            assert_eq!(
                schema_ok, *expected,
                "Schema IdempotentRpcRequest mismatch on `{label}`"
            );
        }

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
