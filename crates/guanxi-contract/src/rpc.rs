//! JSON-RPC 2.0 wire envelopes, error codes, and full 21-method v0.9 DTO matrix.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use crate::agui::AgUiEnvelope;
use crate::capability::CapabilityManifest;
use crate::memory_otel::{MemoryEntry, MemoryTier};
use crate::mesh_ops::{FencingEpoch, LeaseScope};
use crate::policy::SubgrantRequest;
use crate::task_handoff::{TaskId, TaskSpec, TaskState};

/// JSON-RPC protocol version literal (`"2.0"`).
pub const JSONRPC_VERSION: &str = "2.0";
/// Shared `1 MiB` NDJSON frame limit enforced by both `guanxid` and `guanxi-orchestrator`.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// JSON-RPC 2.0 request/response correlation identifier (integer or string, §4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RpcId {
    Number(u64),
    String(String),
}

/// JSON-RPC 2.0 and Guanxi domain error code (`i32`).
///
/// Serializes transparently as an `i32` while preserving a named `$defs/RpcErrorCode` entry in
/// generated JSON Schemas.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct RpcErrorCode(pub i32);

impl RpcErrorCode {
    /// JSON-RPC 2.0 standard: invalid JSON received by server (`-32700`).
    pub const PARSE_ERROR: Self = Self(-32700);
    /// JSON-RPC 2.0 standard: JSON is not a valid request object (`-32600`).
    pub const INVALID_REQUEST: Self = Self(-32600);
    /// JSON-RPC 2.0 standard: method does not exist (`-32601`).
    pub const METHOD_NOT_FOUND: Self = Self(-32601);
    /// JSON-RPC 2.0 standard: invalid method parameter(s) (`-32602`).
    pub const INVALID_PARAMS: Self = Self(-32602);
    /// JSON-RPC 2.0 standard: internal JSON-RPC error (`-32603`).
    pub const INTERNAL_ERROR: Self = Self(-32603);

    /// Guanxi domain: Tier-0 policy or subgrant attenuation denied (`-32001`).
    pub const POLICY_DENIED: Self = Self(-32001);
    /// Guanxi domain: Resource Governor `PAUSE ALL` active (`-32002`).
    pub const GOVERNOR_PAUSED: Self = Self(-32002);
    /// Guanxi domain: stale fencing epoch CAS conflict (`-32003`).
    pub const FENCING_CONFLICT: Self = Self(-32003);
    /// Guanxi domain: invalid `vault://` URI reference (`-32004`).
    pub const INVALID_VAULT_REF: Self = Self(-32004);
    /// Guanxi domain: unconditional `BANK_CARD_DENY` violation (`-32005`).
    pub const BANK_CARD_DENY: Self = Self(-32005);
    /// Guanxi domain: referenced task, grant, memory, or capability not found (`-32006`).
    pub const NOT_FOUND: Self = Self(-32006);
    /// Guanxi domain: configured capacity cap (e.g. `Dendrem <= 50K`) exceeded (`-32007`).
    pub const CAPACITY_LIMIT_EXCEEDED: Self = Self(-32007);

    /// Returns the raw `i32` error code value.
    pub const fn code(self) -> i32 {
        self.0
    }
}

impl fmt::Display for RpcErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl JsonSchema for RpcErrorCode {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RpcErrorCode")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::RpcErrorCode"))
    }

    fn inline_schema() -> bool {
        false
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        i32::json_schema(generator)
    }
}

/// JSON-RPC 2.0 error payload object (§5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcErrorObject {
    pub code: RpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// Validation error returned by [`RpcRequest::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcValidationError {
    InvalidJsonRpcVersion(String),
    EmptyMethod,
}

impl fmt::Display for RpcValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJsonRpcVersion(v) => {
                write!(f, "invalid jsonrpc version {v:?}: expected \"2.0\"")
            }
            Self::EmptyMethod => f.write_str("rpc request method must be non-empty and trimmed"),
        }
    }
}

impl std::error::Error for RpcValidationError {}

/// JSON-RPC 2.0 request envelope.
///
/// `method` is intentionally a `String` (not a closed enum) so unknown future methods preserve
/// `id` during parsing and can receive a standard `-32601 METHOD_NOT_FOUND` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RpcId>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl RpcRequest {
    /// Builds a JSON-RPC 2.0 request for a known [`RpcMethod`].
    pub fn from_method(
        id: Option<RpcId>,
        method: RpcMethod,
        params: Option<serde_json::Value>,
    ) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.as_str().to_owned(),
            params,
        }
    }

    /// Parses `self.method` into a known v0.9 [`RpcMethod`], returning `None` for unknown methods.
    pub fn known_method(&self) -> Option<RpcMethod> {
        RpcMethod::from_str(&self.method).ok()
    }

    /// Validates `jsonrpc == "2.0"` and non-empty trimmed `method`.
    pub fn validate(&self) -> Result<(), RpcValidationError> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err(RpcValidationError::InvalidJsonRpcVersion(
                self.jsonrpc.clone(),
            ));
        }
        if self.method.is_empty() || self.method.trim() != self.method {
            return Err(RpcValidationError::EmptyMethod);
        }
        Ok(())
    }
}

fn nullable_rpc_id_schema(generator: &mut SchemaGenerator) -> Schema {
    Option::<RpcId>::json_schema(generator)
}

/// JSON-RPC 2.0 success response (`"id"` always serialized and required in JSON Schema;
/// `"result"` required without default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcSuccessResponse {
    pub jsonrpc: String,
    #[schemars(schema_with = "nullable_rpc_id_schema")]
    pub id: Option<RpcId>,
    pub result: serde_json::Value,
}

/// JSON-RPC 2.0 error response (`"id"` always serialized and required in JSON Schema, including
/// `"id": null` on parse errors).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcErrorResponse {
    pub jsonrpc: String,
    #[schemars(schema_with = "nullable_rpc_id_schema")]
    pub id: Option<RpcId>,
    pub error: RpcErrorObject,
}

/// JSON-RPC 2.0 response envelope enforcing strict XOR (`result ^ error`, §5) on deserialization
/// while emitting a clean `anyOf` schema without `"not"` for downstream TypeScript generation.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum RpcResponse {
    Ok(RpcSuccessResponse),
    Err(RpcErrorResponse),
}

impl RpcResponse {
    /// Creates a JSON-RPC 2.0 success response.
    pub fn ok(id: Option<RpcId>, result: serde_json::Value) -> Self {
        Self::Ok(RpcSuccessResponse {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result,
        })
    }

    /// Creates a JSON-RPC 2.0 error response.
    pub fn err(id: Option<RpcId>, error: RpcErrorObject) -> Self {
        Self::Err(RpcErrorResponse {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            error,
        })
    }
}

impl<'de> Deserialize<'de> for RpcResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;

        match map.get("jsonrpc") {
            Some(serde_json::Value::String(v)) if v == JSONRPC_VERSION => {}
            Some(other) => {
                return Err(de::Error::custom(format!(
                    "invalid jsonrpc version in RpcResponse: {other}"
                )));
            }
            None => {
                return Err(de::Error::missing_field("jsonrpc"));
            }
        }

        if !map.contains_key("id") {
            return Err(de::Error::missing_field("id"));
        }

        let has_result = map.contains_key("result");
        let has_error = map.contains_key("error");
        match (has_result, has_error) {
            (true, false) => serde_json::from_value::<RpcSuccessResponse>(serde_json::Value::Object(map))
                .map(RpcResponse::Ok)
                .map_err(de::Error::custom),
            (false, true) => serde_json::from_value::<RpcErrorResponse>(serde_json::Value::Object(map))
                .map(RpcResponse::Err)
                .map_err(de::Error::custom),
            (true, true) => Err(de::Error::custom(
                "JSON-RPC 2.0 response must not contain both `result` and `error`",
            )),
            (false, false) => Err(de::Error::custom(
                "JSON-RPC 2.0 response must contain either `result` or `error`",
            )),
        }
    }
}

/// Complete frozen set of 21 JSON-RPC 2.0 methods for `Contract v0.9.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum RpcMethod {
    #[serde(rename = "system.health")]
    SystemHealth,
    #[serde(rename = "system.version")]
    SystemVersion,
    #[serde(rename = "system.shutdown")]
    SystemShutdown,
    #[serde(rename = "policy.evaluate")]
    PolicyEvaluate,
    #[serde(rename = "policy.mint_subgrant")]
    PolicyMintSubgrant,
    #[serde(rename = "vault.resolve_ref")]
    VaultResolveRef,
    #[serde(rename = "task.create")]
    TaskCreate,
    #[serde(rename = "task.append_journal")]
    TaskAppendJournal,
    #[serde(rename = "task.get_handoff")]
    TaskGetHandoff,
    #[serde(rename = "task.acquire_lease")]
    TaskAcquireLease,
    #[serde(rename = "memory.put")]
    MemoryPut,
    #[serde(rename = "memory.query_prompt")]
    MemoryQueryPrompt,
    #[serde(rename = "memory.confirm_t2")]
    MemoryConfirmT2,
    #[serde(rename = "governor.pause_all")]
    GovernorPauseAll,
    #[serde(rename = "governor.resume")]
    GovernorResume,
    #[serde(rename = "governor.snapshot")]
    GovernorSnapshot,
    #[serde(rename = "capability.list")]
    CapabilityList,
    #[serde(rename = "capability.invoke")]
    CapabilityInvoke,
    #[serde(rename = "mesh.revoke_peer")]
    MeshRevokePeer,
    #[serde(rename = "agui.poll_events")]
    AgUiPollEvents,
    #[serde(rename = "agui.submit_panel_action")]
    AgUiSubmitPanelAction,
}

impl RpcMethod {
    /// All 21 methods in deterministic contract order.
    pub const ALL: [Self; 21] = [
        Self::SystemHealth,
        Self::SystemVersion,
        Self::SystemShutdown,
        Self::PolicyEvaluate,
        Self::PolicyMintSubgrant,
        Self::VaultResolveRef,
        Self::TaskCreate,
        Self::TaskAppendJournal,
        Self::TaskGetHandoff,
        Self::TaskAcquireLease,
        Self::MemoryPut,
        Self::MemoryQueryPrompt,
        Self::MemoryConfirmT2,
        Self::GovernorPauseAll,
        Self::GovernorResume,
        Self::GovernorSnapshot,
        Self::CapabilityList,
        Self::CapabilityInvoke,
        Self::MeshRevokePeer,
        Self::AgUiPollEvents,
        Self::AgUiSubmitPanelAction,
    ];

    /// Returns the canonical wire method string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemHealth => "system.health",
            Self::SystemVersion => "system.version",
            Self::SystemShutdown => "system.shutdown",
            Self::PolicyEvaluate => "policy.evaluate",
            Self::PolicyMintSubgrant => "policy.mint_subgrant",
            Self::VaultResolveRef => "vault.resolve_ref",
            Self::TaskCreate => "task.create",
            Self::TaskAppendJournal => "task.append_journal",
            Self::TaskGetHandoff => "task.get_handoff",
            Self::TaskAcquireLease => "task.acquire_lease",
            Self::MemoryPut => "memory.put",
            Self::MemoryQueryPrompt => "memory.query_prompt",
            Self::MemoryConfirmT2 => "memory.confirm_t2",
            Self::GovernorPauseAll => "governor.pause_all",
            Self::GovernorResume => "governor.resume",
            Self::GovernorSnapshot => "governor.snapshot",
            Self::CapabilityList => "capability.list",
            Self::CapabilityInvoke => "capability.invoke",
            Self::MeshRevokePeer => "mesh.revoke_peer",
            Self::AgUiPollEvents => "agui.poll_events",
            Self::AgUiSubmitPanelAction => "agui.submit_panel_action",
        }
    }
}

impl fmt::Display for RpcMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown [`RpcMethod`] wire string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownRpcMethodError {
    pub method: String,
}

impl fmt::Display for UnknownRpcMethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown RPC method: {:?}", self.method)
    }
}

impl std::error::Error for UnknownRpcMethodError {}

impl FromStr for RpcMethod {
    type Err = UnknownRpcMethodError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "system.health" => Ok(Self::SystemHealth),
            "system.version" => Ok(Self::SystemVersion),
            "system.shutdown" => Ok(Self::SystemShutdown),
            "policy.evaluate" => Ok(Self::PolicyEvaluate),
            "policy.mint_subgrant" => Ok(Self::PolicyMintSubgrant),
            "vault.resolve_ref" => Ok(Self::VaultResolveRef),
            "task.create" => Ok(Self::TaskCreate),
            "task.append_journal" => Ok(Self::TaskAppendJournal),
            "task.get_handoff" => Ok(Self::TaskGetHandoff),
            "task.acquire_lease" => Ok(Self::TaskAcquireLease),
            "memory.put" => Ok(Self::MemoryPut),
            "memory.query_prompt" => Ok(Self::MemoryQueryPrompt),
            "memory.confirm_t2" => Ok(Self::MemoryConfirmT2),
            "governor.pause_all" => Ok(Self::GovernorPauseAll),
            "governor.resume" => Ok(Self::GovernorResume),
            "governor.snapshot" => Ok(Self::GovernorSnapshot),
            "capability.list" => Ok(Self::CapabilityList),
            "capability.invoke" => Ok(Self::CapabilityInvoke),
            "mesh.revoke_peer" => Ok(Self::MeshRevokePeer),
            "agui.poll_events" => Ok(Self::AgUiPollEvents),
            "agui.submit_panel_action" => Ok(Self::AgUiSubmitPanelAction),
            other => Err(UnknownRpcMethodError {
                method: other.to_owned(),
            }),
        }
    }
}

/// Result DTO for `system.health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HealthResponse {
    pub ok: bool,
    pub mock_mode: bool,
    pub contract_version: String,
    pub schema_namespace: String,
    pub governor_paused: bool,
    pub uptime_ms: u64,
}

/// Result DTO for `system.version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VersionResponse {
    pub crate_version: String,
    pub contract_version: String,
    pub schema_namespace: String,
    pub ports: Vec<String>,
}

/// Params DTO for `system.shutdown`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ShutdownRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Result DTO for `system.shutdown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShutdownAck {
    pub shutting_down: bool,
}

/// Params DTO for `policy.mint_subgrant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MintSubgrantParams {
    pub parent_grant_id: String,
    pub request: SubgrantRequest,
}

/// Result DTO for `task.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskRecord {
    pub spec: TaskSpec,
    pub state: TaskState,
    pub fencing_epoch: FencingEpoch,
    pub created_at_ms: u64,
}

/// Result DTO for `task.append_journal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppendJournalAck {
    pub task_id: TaskId,
    pub step_index: u64,
    pub fencing_epoch: FencingEpoch,
}

/// Params DTO for `task.get_handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskIdParams {
    pub task_id: TaskId,
}

/// Params DTO for `task.acquire_lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AcquireLeaseRequest {
    pub task_id: TaskId,
    pub scope: LeaseScope,
    #[serde(default)]
    pub expected_epoch: Option<FencingEpoch>,
}

/// Result DTO for `task.acquire_lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeaseGrant {
    pub task_id: TaskId,
    pub scope: LeaseScope,
    pub fencing_epoch: FencingEpoch,
    pub granted_at_ms: u64,
}

/// Result DTO for `memory.put`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryPutAck {
    pub memory_id: String,
    pub tier: MemoryTier,
    pub quarantined: bool,
}

/// Params DTO for `memory.query_prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryQueryRequest {
    pub query: String,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Result DTO for `memory.query_prompt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryQueryResponse {
    pub entries: Vec<MemoryEntry>,
}

/// Params DTO for `memory.confirm_t2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfirmT2Request {
    pub memory_id: String,
    pub confirmed_by: String,
}

/// Result DTO for `capability.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityListResponse {
    pub capabilities: Vec<CapabilityManifest>,
}

/// Params DTO for `agui.poll_events`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct PollEventsRequest {
    #[serde(default)]
    pub since_seq: u64,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Result DTO for `agui.poll_events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PollEventsResponse {
    pub events: Vec<AgUiEnvelope>,
    pub next_seq: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_request_preserves_id_for_unknown_method() {
        let raw = r#"{"jsonrpc":"2.0","id":"req-99","method":"future.v2_method","params":{"x":1}}"#;
        let req: RpcRequest = serde_json::from_str(raw).unwrap();
        assert!(req.validate().is_ok());
        assert_eq!(req.id, Some(RpcId::String("req-99".into())));
        assert_eq!(req.known_method(), None);

        let err_resp = RpcResponse::err(
            req.id.clone(),
            RpcErrorObject {
                code: RpcErrorCode::METHOD_NOT_FOUND,
                message: "method not found".into(),
                data: None,
            },
        );
        let val = serde_json::to_value(&err_resp).unwrap();
        assert_eq!(val["error"]["code"], -32601);
        assert_eq!(val["id"], "req-99");
        assert!(val.get("result").is_none());
    }

    #[test]
    fn rpc_response_enforces_strict_xor_and_null_id() {
        // Error response with "id": null and no "result"
        let err_resp = RpcResponse::err(
            None,
            RpcErrorObject {
                code: RpcErrorCode::PARSE_ERROR,
                message: "parse error".into(),
                data: None,
            },
        );
        let json = serde_json::to_string(&err_resp).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val.get("id"), Some(&serde_json::Value::Null));
        assert!(val.get("result").is_none());
        let decoded: RpcResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, err_resp);

        // Success response with "result": null is valid and never confused with Err
        let ok_null = r#"{"jsonrpc":"2.0","id":7,"result":null}"#;
        let parsed: RpcResponse = serde_json::from_str(ok_null).unwrap();
        assert!(matches!(parsed, RpcResponse::Ok(r) if r.result.is_null()));

        // Simultaneous "result" and "error" MUST fail
        let both = r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32603,"message":"boom"}}"#;
        assert!(serde_json::from_str::<RpcResponse>(both).is_err());

        // Missing both "result" and "error" MUST fail
        let neither = r#"{"jsonrpc":"2.0","id":1}"#;
        assert!(serde_json::from_str::<RpcResponse>(neither).is_err());

        // Missing "id" key MUST fail
        let missing_id = r#"{"jsonrpc":"2.0","result":{"ok":true}}"#;
        assert!(serde_json::from_str::<RpcResponse>(missing_id).is_err());

        // Unknown extra fields on valid Ok/Err response remain N-1 compatible
        let extra = r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true},"future_meta":"ignored"}"#;
        assert!(matches!(
            serde_json::from_str::<RpcResponse>(extra),
            Ok(RpcResponse::Ok(_))
        ));

        // Wrong jsonrpc version or non-object JSON MUST fail
        assert!(serde_json::from_str::<RpcResponse>(r#"{"jsonrpc":"1.0","id":1,"result":true}"#).is_err());
        assert!(serde_json::from_str::<RpcResponse>(r#"[]"#).is_err());

        // RpcRequest::validate rejects bad version and empty/untrimmed method
        let bad_ver = RpcRequest {
            jsonrpc: "1.0".into(),
            id: Some(RpcId::Number(1)),
            method: "system.health".into(),
            params: None,
        };
        assert!(matches!(
            bad_ver.validate(),
            Err(RpcValidationError::InvalidJsonRpcVersion(_))
        ));
        let bad_method = RpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(RpcId::Number(1)),
            method: " system.health ".into(),
            params: None,
        };
        assert_eq!(bad_method.validate(), Err(RpcValidationError::EmptyMethod));
    }

    #[test]
    fn all_21_rpc_methods_round_trip_wire_and_from_str() {
        assert_eq!(RpcMethod::ALL.len(), 21);
        for method in RpcMethod::ALL {
            let wire = serde_json::to_string(&method).unwrap();
            assert_eq!(wire, format!("\"{}\"", method.as_str()));
            let parsed_serde: RpcMethod = serde_json::from_str(&wire).unwrap();
            assert_eq!(parsed_serde, method);
            let parsed_str: RpcMethod = method.as_str().parse().unwrap();
            assert_eq!(parsed_str, method);
        }
    }
}
