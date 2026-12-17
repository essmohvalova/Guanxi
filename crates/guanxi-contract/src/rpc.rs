//! JSON-RPC 2.0 wire envelopes, error codes, and full 21-method v0.9 DTO matrix.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::agui::AgUiEnvelope;
use crate::capability::CapabilityManifest;
use crate::memory_otel::{MemoryEntry, MemoryTier};
use crate::mesh_ops::{FencingEpoch, LeaseScope};
use crate::policy::SubgrantRequest;
use crate::task_handoff::{TaskId, TaskSpec, TaskState};
use crate::REDACTED_DEBUG;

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

/// Tri-state JSON-RPC 2.0 request `id` preserving the protocol distinction between:
/// - [`RpcRequestId::Missing`] — `"id"` key omitted (Notification: server MUST NOT reply);
/// - [`RpcRequestId::Null`] — explicit `"id": null` (Request: server MUST reply with `"id": null`);
/// - [`RpcRequestId::Value`] — explicit integer or string [`RpcId`] (Request: server echoes `id`).
///
/// Struct fields of type `RpcRequestId` must carry
/// `#[serde(default, skip_serializing_if = "RpcRequestId::is_missing")]`; serializing
/// [`RpcRequestId::Missing`] standalone returns an error rather than silently coercing to `null`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum RpcRequestId {
    #[default]
    Missing,
    Null,
    Value(RpcId),
}

impl RpcRequestId {
    /// Returns `true` when the `"id"` key was absent (JSON-RPC 2.0 Notification).
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }

    /// Converts this request `id` into the response `Option<RpcId>`:
    /// `Value(id) -> Some(id)`, `Null -> None`, and `Missing -> None`.
    ///
    /// Dispatchers must check [`Self::is_missing`] (or [`RpcRequest::is_notification`]) before
    /// calling this method so Notifications never receive a response.
    pub fn as_response_id(&self) -> Option<RpcId> {
        match self {
            Self::Value(id) => Some(id.clone()),
            Self::Missing | Self::Null => None,
        }
    }
}

impl From<RpcId> for RpcRequestId {
    fn from(id: RpcId) -> Self {
        Self::Value(id)
    }
}

impl Serialize for RpcRequestId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Missing => Err(serde::ser::Error::custom(
                "RpcRequestId::Missing must be omitted via skip_serializing_if",
            )),
            Self::Null => serializer.serialize_none(),
            Self::Value(id) => id.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RpcRequestId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Option::<RpcId>::deserialize(deserializer)? {
            None => Ok(Self::Null),
            Some(id) => Ok(Self::Value(id)),
        }
    }
}

impl JsonSchema for RpcRequestId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RpcRequestId")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::RpcRequestId"))
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        Option::<RpcId>::json_schema(generator)
    }
}

/// JSON-RPC 2.0 and Guanxi domain error code (`i32`).
///
/// Serializes transparently as an `i32` while preserving a named `$defs/RpcErrorCode` entry in
/// generated JSON Schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
///
/// Callers must never place raw secrets or PAN/CVV inputs in `data`; only structured diagnostic
/// metadata (such as `{"current_epoch": 3}`) belongs there. Because wire `error.data` may come
/// from untrusted peers, the custom [`fmt::Debug`] implementation redacts `data`.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcErrorObject {
    pub code: RpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl fmt::Debug for RpcErrorObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcErrorObject")
            .field("code", &self.code)
            .field("message", &self.message)
            .field("data", &self.data.as_ref().map(|_| REDACTED_DEBUG))
            .finish()
    }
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

fn jsonrpc_v2_const_schema(_generator: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({
        "type": "string",
        "const": JSONRPC_VERSION
    })
}

fn nullable_rpc_id_schema(generator: &mut SchemaGenerator) -> Schema {
    Option::<RpcId>::json_schema(generator)
}

/// JSON-RPC 2.0 request envelope.
///
/// - `jsonrpc` carries `"const": "2.0"` in the generated JSON Schema for valid wire requests,
///   while `Deserialize` intentionally accepts arbitrary strings so dispatchers can inspect `id`
///   and reject invalid versions via [`Self::validate`] with `-32600 INVALID_REQUEST`.
/// - `method` is intentionally a `String` (not a closed enum) so unknown future methods preserve
///   `id` during parsing and can receive a standard `-32601 METHOD_NOT_FOUND` response.
/// - `id` uses [`RpcRequestId`] so missing `"id"` (Notification, no response) and explicit
///   `"id": null` (Request requiring a response with `"id": null`) remain distinct across parse
///   and serialization.
/// - The custom [`fmt::Debug`] implementation redacts `params` so raw untrusted arguments (such
///   as `policy.evaluate` `input_text_preview`, capability payloads, or form values) never leak
///   into diagnostic logs or panic output.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcRequest {
    #[schemars(schema_with = "jsonrpc_v2_const_schema")]
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "RpcRequestId::is_missing")]
    pub id: RpcRequestId,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl fmt::Debug for RpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcRequest")
            .field("jsonrpc", &self.jsonrpc)
            .field("id", &self.id)
            .field("method", &self.method)
            .field("params", &self.params.as_ref().map(|_| REDACTED_DEBUG))
            .finish()
    }
}

impl RpcRequest {
    /// Builds a JSON-RPC 2.0 request for a known [`RpcMethod`].
    pub fn from_method(
        id: impl Into<RpcRequestId>,
        method: RpcMethod,
        params: Option<serde_json::Value>,
    ) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.into(),
            method: method.as_str().to_owned(),
            params,
        }
    }

    /// Builds a JSON-RPC 2.0 Notification (`id: RpcRequestId::Missing`, no response expected).
    pub fn notification(method: RpcMethod, params: Option<serde_json::Value>) -> Self {
        Self::from_method(RpcRequestId::Missing, method, params)
    }

    /// Returns `true` when this request is a JSON-RPC 2.0 Notification (no `"id"` key).
    pub fn is_notification(&self) -> bool {
        self.id.is_missing()
    }

    /// Returns the correlation `Option<RpcId>` to echo in a JSON-RPC 2.0 response.
    pub fn response_id(&self) -> Option<RpcId> {
        self.id.as_response_id()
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

/// JSON-RPC 2.0 success response (`"jsonrpc": "2.0"`, `"id"` always present and required in JSON
/// Schema, `"result"` required without default).
///
/// The custom [`fmt::Debug`] implementation redacts `result` so raw tool/memory outputs never
/// leak into diagnostic logs.
#[derive(Clone, PartialEq, Serialize, JsonSchema)]
pub struct RpcSuccessResponse {
    #[schemars(schema_with = "jsonrpc_v2_const_schema")]
    pub jsonrpc: String,
    #[schemars(schema_with = "nullable_rpc_id_schema")]
    pub id: Option<RpcId>,
    pub result: serde_json::Value,
}

impl fmt::Debug for RpcSuccessResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcSuccessResponse")
            .field("jsonrpc", &self.jsonrpc)
            .field("id", &self.id)
            .field("result", &REDACTED_DEBUG)
            .finish()
    }
}

impl<'de> Deserialize<'de> for RpcSuccessResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        parse_success_from_map(map).map_err(de::Error::custom)
    }
}

/// JSON-RPC 2.0 error response (`"jsonrpc": "2.0"`, `"id"` always present and required in JSON
/// Schema, including `"id": null` on parse errors).
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct RpcErrorResponse {
    #[schemars(schema_with = "jsonrpc_v2_const_schema")]
    pub jsonrpc: String,
    #[schemars(schema_with = "nullable_rpc_id_schema")]
    pub id: Option<RpcId>,
    pub error: RpcErrorObject,
}

impl<'de> Deserialize<'de> for RpcErrorResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        parse_error_from_map(map).map_err(de::Error::custom)
    }
}

fn take_validated_jsonrpc_and_id(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(String, Option<RpcId>), String> {
    let jsonrpc = match map.remove("jsonrpc") {
        Some(serde_json::Value::String(v)) if v == JSONRPC_VERSION => v,
        Some(other) => {
            return Err(format!("invalid jsonrpc version in RpcResponse: {other}"));
        }
        None => return Err("missing field `jsonrpc`".into()),
    };
    let id_val = map
        .remove("id")
        .ok_or_else(|| "missing field `id`".to_string())?;
    let id: Option<RpcId> =
        serde_json::from_value(id_val).map_err(|e| format!("invalid field `id`: {e}"))?;
    Ok((jsonrpc, id))
}

fn parse_success_from_map(
    mut map: serde_json::Map<String, serde_json::Value>,
) -> Result<RpcSuccessResponse, String> {
    let (jsonrpc, id) = take_validated_jsonrpc_and_id(&mut map)?;
    let result = map
        .remove("result")
        .ok_or_else(|| "missing field `result`".to_string())?;
    Ok(RpcSuccessResponse {
        jsonrpc,
        id,
        result,
    })
}

fn parse_error_from_map(
    mut map: serde_json::Map<String, serde_json::Value>,
) -> Result<RpcErrorResponse, String> {
    let (jsonrpc, id) = take_validated_jsonrpc_and_id(&mut map)?;
    let err_val = map
        .remove("error")
        .ok_or_else(|| "missing field `error`".to_string())?;
    let error: RpcErrorObject =
        serde_json::from_value(err_val).map_err(|e| format!("invalid field `error`: {e}"))?;
    Ok(RpcErrorResponse { jsonrpc, id, error })
}

/// JSON-RPC 2.0 response envelope enforcing strict XOR (`result ^ error`, §5) in **both** Rust
/// deserialization and the generated Draft 2020-12 JSON Schema (via `oneOf` branches forbidding
/// the opposite sibling key with boolean schema `false` — zero `"not"`, full `N-1` compatibility,
/// and strict TypeScript `(RpcSuccessResponse & { error?: never }) | (RpcErrorResponse & { result?: never })`).
#[derive(Debug, Clone, PartialEq, Serialize)]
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
        let has_result = map.contains_key("result");
        let has_error = map.contains_key("error");
        match (has_result, has_error) {
            (true, false) => parse_success_from_map(map)
                .map(RpcResponse::Ok)
                .map_err(de::Error::custom),
            (false, true) => parse_error_from_map(map)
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

impl JsonSchema for RpcResponse {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RpcResponse")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::RpcResponse"))
    }

    fn inline_schema() -> bool {
        false
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let ok_schema = generator.subschema_for::<RpcSuccessResponse>();
        let err_schema = generator.subschema_for::<RpcErrorResponse>();
        schemars::json_schema!({
            "oneOf": [
                {
                    "allOf": [
                        ok_schema,
                        {
                            "type": "object",
                            "properties": {
                                "error": false
                            }
                        }
                    ]
                },
                {
                    "allOf": [
                        err_schema,
                        {
                            "type": "object",
                            "properties": {
                                "result": false
                            }
                        }
                    ]
                }
            ]
        })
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
    fn rpc_request_debug_redacts_params_and_preserves_serialization() {
        let canary = "SENSITIVE_PREVIEW_CANARY_987654";
        let req = RpcRequest::from_method(
            RpcId::String("req-policy-1".into()),
            RpcMethod::PolicyEvaluate,
            Some(serde_json::json!({
                "action_id": "act-1",
                "context": {
                    "egress_zone": "zero_egress",
                    "input_text_preview": canary
                }
            })),
        );

        let dbg_compact = format!("{req:?}");
        let dbg_pretty = format!("{req:#?}");
        assert!(!dbg_compact.contains(canary));
        assert!(!dbg_pretty.contains(canary));
        assert!(dbg_compact.contains("<redacted>"));
        assert!(dbg_compact.contains("policy.evaluate"));
        assert!(dbg_compact.contains("req-policy-1"));
        assert!(dbg_compact.contains("2.0"));

        // Normal JSON serialization must remain completely lossless
        let serialized = serde_json::to_string(&req).unwrap();
        assert!(serialized.contains(canary));
        let round_trip: RpcRequest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(round_trip, req);

        // RpcSuccessResponse, RpcResponse::Ok, and RpcErrorObject also redact Value fields in Debug
        let ok_resp = RpcResponse::ok(
            Some(RpcId::Number(1)),
            serde_json::json!({"secret_output": canary}),
        );
        assert!(!format!("{ok_resp:?}").contains(canary));
        assert!(!format!("{ok_resp:#?}").contains(canary));
        assert!(format!("{ok_resp:?}").contains("<redacted>"));
        let ok_json = serde_json::to_string(&ok_resp).unwrap();
        assert!(ok_json.contains(canary));

        let err_resp = RpcResponse::err(
            Some(RpcId::Number(2)),
            RpcErrorObject {
                code: RpcErrorCode::INTERNAL_ERROR,
                message: "failed".into(),
                data: Some(serde_json::json!({"leaked": canary})),
            },
        );
        assert!(!format!("{err_resp:?}").contains(canary));
        assert!(!format!("{err_resp:#?}").contains(canary));
        assert!(format!("{err_resp:?}").contains("<redacted>"));
        assert!(serde_json::to_string(&err_resp).unwrap().contains(canary));
    }

    #[test]
    fn rpc_request_distinguishes_missing_null_and_value_id() {
        // 1. Missing "id" -> Notification
        let notif_raw = r#"{"jsonrpc":"2.0","method":"system.health"}"#;
        let notif: RpcRequest = serde_json::from_str(notif_raw).unwrap();
        assert_eq!(notif.id, RpcRequestId::Missing);
        assert!(notif.is_notification());
        assert_eq!(notif.response_id(), None);
        let notif_val = serde_json::to_value(&notif).unwrap();
        assert!(notif_val.get("id").is_none());

        // 2. Explicit "id": null -> Request requiring a response with "id": null
        let null_raw = r#"{"jsonrpc":"2.0","id":null,"method":"system.health"}"#;
        let null_req: RpcRequest = serde_json::from_str(null_raw).unwrap();
        assert_eq!(null_req.id, RpcRequestId::Null);
        assert!(!null_req.is_notification());
        assert_eq!(null_req.response_id(), None);
        let null_val = serde_json::to_value(&null_req).unwrap();
        assert_eq!(null_val.get("id"), Some(&serde_json::Value::Null));

        // 3. Explicit integer / string "id" -> Request echoing value
        let num_raw = r#"{"jsonrpc":"2.0","id":42,"method":"system.health"}"#;
        let num_req: RpcRequest = serde_json::from_str(num_raw).unwrap();
        assert_eq!(num_req.id, RpcRequestId::Value(RpcId::Number(42)));
        assert!(!num_req.is_notification());
        assert_eq!(num_req.response_id(), Some(RpcId::Number(42)));
        assert_eq!(serde_json::to_value(&num_req).unwrap()["id"], 42);

        // 4. Non-integer id still rejected
        let bad_id = r#"{"jsonrpc":"2.0","id":1.5,"method":"system.health"}"#;
        assert!(serde_json::from_str::<RpcRequest>(bad_id).is_err());

        // 5. Constructors & standalone RpcRequestId invariants
        let built_notif = RpcRequest::notification(RpcMethod::SystemHealth, None);
        assert!(built_notif.is_notification());
        assert!(serde_json::to_value(&built_notif).unwrap().get("id").is_none());
        assert!(serde_json::to_string(&RpcRequestId::Missing).is_err());
        assert_eq!(serde_json::to_string(&RpcRequestId::Null).unwrap(), "null");
        assert_eq!(
            serde_json::from_str::<RpcRequestId>("null").unwrap(),
            RpcRequestId::Null
        );
    }

    #[test]
    fn rpc_request_preserves_id_for_unknown_method() {
        let raw = r#"{"jsonrpc":"2.0","id":"req-99","method":"future.v2_method","params":{"x":1}}"#;
        let req: RpcRequest = serde_json::from_str(raw).unwrap();
        assert!(req.validate().is_ok());
        assert_eq!(req.id, RpcRequestId::Value(RpcId::String("req-99".into())));
        assert_eq!(req.known_method(), None);

        let err_resp = RpcResponse::err(
            req.response_id(),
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

        // Simultaneous "result" and "error" (including "error": null) MUST fail
        let both =
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32603,"message":"boom"}}"#;
        assert!(serde_json::from_str::<RpcResponse>(both).is_err());
        let both_null_error = r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#;
        assert!(serde_json::from_str::<RpcResponse>(both_null_error).is_err());

        // Missing both "result" and "error" MUST fail
        let neither = r#"{"jsonrpc":"2.0","id":1}"#;
        assert!(serde_json::from_str::<RpcResponse>(neither).is_err());

        // Missing "id" key MUST fail on RpcResponse AND direct RpcSuccessResponse / RpcErrorResponse
        let missing_id = r#"{"jsonrpc":"2.0","result":{"ok":true}}"#;
        assert!(serde_json::from_str::<RpcResponse>(missing_id).is_err());
        assert!(serde_json::from_str::<RpcSuccessResponse>(missing_id).is_err());
        let missing_id_err = r#"{"jsonrpc":"2.0","error":{"code":-32603,"message":"x"}}"#;
        assert!(serde_json::from_str::<RpcErrorResponse>(missing_id_err).is_err());

        // Unknown extra fields on valid Ok/Err response remain N-1 compatible
        let extra = r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true},"future_meta":"ignored"}"#;
        assert!(matches!(
            serde_json::from_str::<RpcResponse>(extra),
            Ok(RpcResponse::Ok(_))
        ));

        // Wrong jsonrpc version or non-object JSON MUST fail on all response types
        let bad_ver = r#"{"jsonrpc":"1.0","id":1,"result":true}"#;
        assert!(serde_json::from_str::<RpcResponse>(bad_ver).is_err());
        assert!(serde_json::from_str::<RpcSuccessResponse>(bad_ver).is_err());
        assert!(serde_json::from_str::<RpcResponse>(r#"[]"#).is_err());

        // RpcRequest::validate rejects bad version and empty/untrimmed method
        let bad_req_ver = RpcRequest {
            jsonrpc: "1.0".into(),
            id: RpcRequestId::Value(RpcId::Number(1)),
            method: "system.health".into(),
            params: None,
        };
        assert!(matches!(
            bad_req_ver.validate(),
            Err(RpcValidationError::InvalidJsonRpcVersion(_))
        ));
        let bad_method = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcRequestId::Value(RpcId::Number(1)),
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
