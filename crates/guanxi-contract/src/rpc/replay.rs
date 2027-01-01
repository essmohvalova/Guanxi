//! Additive JSON-RPC 2.0 replay and receipt contract slice (`#97`, proposed until `#35` review).
//!
//! Preserves `CONTRACT_VERSION = "0.9.0"`, the frozen 21-variant `RpcMethod` enum, all 8 traits
//! in `crate::ports`, and existing DTOs (`TaskSpec`, `TaskJournalEntry`, `RpcRequest`,
//! `VersionResponse`). Do not treat these types as finalized public `v1.0` API before
//! `needs:joint-review`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de;
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::envelopes::{deserialize_strict_unique_map, jsonrpc_v2_const_schema};
use super::{
    RpcErrorCode, RpcErrorObject, RpcId, RpcRequest, RpcRequestId, VersionResponse,
    JSONRPC_VERSION, MAX_FRAME_BYTES,
};
use crate::ports::PortError;
use crate::{is_clean_identifier, is_js_safe_u64, MAX_SAFE_JS_INT, REDACTED_DEBUG};

/// Capability flag advertised by servers implementing `#97` replay deduplication and receipt lookup.
pub const RPC_REPLAY_V1_CAPABILITY: &str = "rpc_replay_v1";
/// Proposed read-only JSON-RPC 2.0 method name for querying an operation receipt (`#84`, `#97`).
///
/// Kept as a string constant rather than a 22nd [`RpcMethod`] variant so existing exhaustive
/// `match` blocks remain compatible until joint review in `#35`.
pub const OPERATION_GET_RECEIPT_METHOD: &str = "operation.get_receipt";
/// Minimum mutating method slice targeted by `#97` and `#109`.
pub const REPLAY_MINIMAL_MUTATING_METHODS: [&str; 2] = ["task.create", "task.append_journal"];

/// Minimum byte length for a CSPRNG `>= 128`-bit `operation_key` (22 base64url or 32 hex chars).
pub const MIN_OPERATION_KEY_LEN: usize = 22;
/// Maximum allowed UTF-8 byte length of a serialized [`OperationKey`].
pub const MAX_OPERATION_KEY_LEN: usize = 128;
/// Maximum allowed UTF-8 byte length of a JSON-RPC method name in replay DTOs.
pub const MAX_RPC_METHOD_LEN: usize = 128;
/// Maximum nesting depth permitted during replay parameter canonicalization (matches `serde_json`).
///
/// Exclusive bound: `serde_json` rejects `128` nested containers, so standalone `params` allow at
/// most `127` nested containers and `canonicalize_replay_request_payload` allows at most `126`
/// inside its wrapper object.
pub const MAX_REPLAY_CANONICAL_DEPTH: usize = 128;

const OPERATION_KEY_SCHEMA_PATTERN: &str = r"^[A-Za-z0-9._-]+$";
const RPC_METHOD_SCHEMA_PATTERN: &str = r"^[\x21-\x7e]+$";
const MAX_APPROVAL_ID_LEN: usize = 256;
const MAX_APPROVAL_STATUS_LEN: usize = 64;

/// Returns `true` if `method` is a non-empty, `<= 128`-byte printable ASCII method name
/// (`0x21..=0x7E`, no whitespace or control characters).
pub fn is_clean_rpc_method_name(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= MAX_RPC_METHOD_LEN
        && method.bytes().all(|b| b.is_ascii_graphic())
}

/// Error returned when constructing or deserializing an invalid [`OperationKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationKeyError {
    message: &'static str,
}

impl fmt::Display for OperationKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for OperationKeyError {}

/// Durable caller-generated idempotency key persisted before writing request bytes (`#84`, `#97`).
///
/// Enforces `22..=128` ASCII bytes from `[A-Za-z0-9._-]` (forbidding `:`, `/`, `%`, whitespace,
/// and control characters). Both `Debug` and `Display` redact the key value; use
/// [`OperationKey::as_str`] only when encoding onto the wire or querying the receipt store.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OperationKey(String);

impl OperationKey {
    /// Parses and validates an [`OperationKey`] without echoing invalid input in errors.
    pub fn parse(raw: &str) -> Result<Self, OperationKeyError> {
        if raw.len() < MIN_OPERATION_KEY_LEN || raw.len() > MAX_OPERATION_KEY_LEN {
            return Err(OperationKeyError {
                message: "invalid operation_key: length must be between 22 and 128 bytes",
            });
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(OperationKeyError {
                message: "invalid operation_key: must contain only [A-Za-z0-9._-]",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw key slice for serialization or trusted receipt lookup.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OperationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OperationKey")
            .field(&REDACTED_DEBUG)
            .finish()
    }
}

impl fmt::Display for OperationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_DEBUG)
    }
}

impl TryFrom<String> for OperationKey {
    type Error = OperationKeyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl TryFrom<&str> for OperationKey {
    type Error = OperationKeyError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<OperationKey> for String {
    fn from(value: OperationKey) -> Self {
        value.0
    }
}

impl AsRef<str> for OperationKey {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl JsonSchema for OperationKey {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("OperationKey")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::OperationKey"))
    }

    fn inline_schema() -> bool {
        false
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": MIN_OPERATION_KEY_LEN,
            "maxLength": MAX_OPERATION_KEY_LEN,
            "pattern": OPERATION_KEY_SCHEMA_PATTERN,
            "description": "Durable caller-generated idempotency key (CSPRNG >= 128 bits, 22..=128 ASCII [A-Za-z0-9._-] bytes)."
        })
    }
}

/// Additive `system.version` response DTO carrying capability negotiation flags (`#97`).
///
/// Leaves [`VersionResponse`] unchanged so existing `v0.9.0` callers continue to compile. Older
/// `v0.9.0` servers omit `capabilities`, defaulting to an empty list (`rpc_replay_v1` absent ->
/// zero blind retries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VersionCapabilitiesResponse {
    pub crate_version: String,
    pub contract_version: String,
    pub schema_namespace: String,
    pub ports: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl VersionCapabilitiesResponse {
    /// Returns `true` when the server explicitly advertises [`RPC_REPLAY_V1_CAPABILITY`].
    pub fn supports_rpc_replay_v1(&self) -> bool {
        self.capabilities
            .iter()
            .any(|cap| cap == RPC_REPLAY_V1_CAPABILITY)
    }

    /// Returns `true` iff the client explicitly opted in, the server advertises the exact
    /// [`RPC_REPLAY_V1_CAPABILITY`], and `method` is in the minimal mutating allowlist
    /// ([`REPLAY_MINIMAL_MUTATING_METHODS`]: only `task.create` and `task.append_journal`).
    ///
    /// Strict deny for every other method, including unknown and near-miss names and the separate
    /// read `operation.get_receipt`. Passing this gate never authorizes a blind retry after an
    /// unknown outcome; first resolve the outcome via `operation.get_receipt`.
    pub fn allows_idempotent_replay_send(&self, method: &str, client_opt_in: bool) -> bool {
        client_opt_in
            && self.supports_rpc_replay_v1()
            && REPLAY_MINIMAL_MUTATING_METHODS.contains(&method)
    }
}

impl From<VersionResponse> for VersionCapabilitiesResponse {
    fn from(resp: VersionResponse) -> Self {
        Self {
            crate_version: resp.crate_version,
            contract_version: resp.contract_version,
            schema_namespace: resp.schema_namespace,
            ports: resp.ports,
            capabilities: Vec::new(),
        }
    }
}

/// Validation error returned by replay DTO checks, canonicalization, and error-envelope guards.
///
/// Custom `Debug` and `Display` implementations never echo raw untrusted wire payloads.
#[derive(Clone, PartialEq, Eq)]
pub enum ReplayValidationError {
    InvalidJsonRpcVersion,
    InvalidMethod,
    InvalidParamsType,
    InvalidParamsSchemaVersion,
    NotificationNotAllowedForReplay,
    UnsafeInteger,
    NonFiniteNumber,
    CanonicalDepthExceeded,
    UnexpectedResultForState,
    ReplayedWithoutCommit,
    UnexpectedLeaseFlagForState,
    InvalidDeliveryStateForRejectedPreCommit,
    InvalidApprovalId,
    InvalidApprovalStatus,
    MissingAbsentReceiptState,
    UnexpectedReceiptStateLeak,
}

impl fmt::Debug for ReplayValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::InvalidJsonRpcVersion => "InvalidJsonRpcVersion",
            Self::InvalidMethod => "InvalidMethod",
            Self::InvalidParamsType => "InvalidParamsType",
            Self::InvalidParamsSchemaVersion => "InvalidParamsSchemaVersion",
            Self::NotificationNotAllowedForReplay => "NotificationNotAllowedForReplay",
            Self::UnsafeInteger => "UnsafeInteger",
            Self::NonFiniteNumber => "NonFiniteNumber",
            Self::CanonicalDepthExceeded => "CanonicalDepthExceeded",
            Self::UnexpectedResultForState => "UnexpectedResultForState",
            Self::ReplayedWithoutCommit => "ReplayedWithoutCommit",
            Self::UnexpectedLeaseFlagForState => "UnexpectedLeaseFlagForState",
            Self::InvalidDeliveryStateForRejectedPreCommit => {
                "InvalidDeliveryStateForRejectedPreCommit"
            }
            Self::InvalidApprovalId => "InvalidApprovalId",
            Self::InvalidApprovalStatus => "InvalidApprovalStatus",
            Self::MissingAbsentReceiptState => "MissingAbsentReceiptState",
            Self::UnexpectedReceiptStateLeak => "UnexpectedReceiptStateLeak",
        };
        f.write_str(label)
    }
}

impl fmt::Display for ReplayValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidJsonRpcVersion => "invalid jsonrpc version: expected \"2.0\"",
            Self::InvalidMethod => {
                "rpc method must be 1..=128 printable ASCII bytes in [0x21..=0x7E]"
            }
            Self::InvalidParamsType => "rpc params must be a JSON object or array",
            Self::InvalidParamsSchemaVersion => {
                "params_schema_version must be present and >= 1 when operation_key is set, and omitted otherwise"
            }
            Self::NotificationNotAllowedForReplay => {
                "notifications without `id` are forbidden with `operation_key` or mutating methods"
            }
            Self::UnsafeInteger => "integer exceeds safe JavaScript range (±MAX_SAFE_JS_INT)",
            Self::NonFiniteNumber => "number must be finite JSON",
            Self::CanonicalDepthExceeded => {
                "params nesting depth reaches or exceeds serde_json limit (128)"
            }
            Self::UnexpectedResultForState => {
                "receipt `result` is allowed only when receipt_state is `committed`"
            }
            Self::ReplayedWithoutCommit => {
                "receipt `replayed: true` is allowed only when receipt_state is `committed`"
            }
            Self::UnexpectedLeaseFlagForState => {
                "receipt `lease_still_current` is allowed only when receipt_state is `committed`"
            }
            Self::InvalidDeliveryStateForRejectedPreCommit => {
                "rejected_pre_commit must not carry delivery_state `maybe_sent` or `acked`"
            }
            Self::InvalidApprovalId => "approval_id must be a clean identifier of at most 256 bytes",
            Self::InvalidApprovalStatus => {
                "approval_status must be a clean identifier of at most 64 bytes"
            }
            Self::MissingAbsentReceiptState => {
                "NOT_FOUND (-32006) error.data must carry strictly {\"receipt_state\":\"absent\"}"
            }
            Self::UnexpectedReceiptStateLeak => {
                "POLICY_DENIED (-32001) must omit error.data; other errors must not expose `receipt_state`"
            }
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ReplayValidationError {}

fn nullable_schema_version_schema(_generator: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({
        "type": ["integer", "null"],
        "format": "uint32",
        "minimum": 1,
        "maximum": u32::MAX,
        "default": null,
        "description": "Schema version for normalizing request params under `operation_key` (required and >= 1 when `operation_key` is set)."
    })
}

fn rpc_method_name_schema(_generator: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAX_RPC_METHOD_LEN,
        "pattern": RPC_METHOD_SCHEMA_PATTERN,
        "description": "Non-empty printable ASCII JSON-RPC method name (1..=128 bytes in [0x21..=0x7E], no whitespace or control chars)."
    })
}

/// Additive JSON-RPC 2.0 request envelope carrying optional `#97` replay metadata
/// (`operation_key` and `params_schema_version`) without changing [`RpcRequest`].
///
/// - Rejects duplicate JSON object keys at any nesting depth.
/// - Preserves `Missing` vs `Null` vs `Value(RpcId)` via [`RpcRequestId`].
/// - Redacts `params` and `operation_key` in `Debug`.
/// - `v0.9.0` servers ignore unknown top-level fields, so callers MUST check
///   [`RPC_REPLAY_V1_CAPABILITY`] before relying on server-side deduplication.
#[derive(Clone, PartialEq, Serialize, JsonSchema)]
pub struct IdempotentRpcRequest {
    #[schemars(schema_with = "jsonrpc_v2_const_schema")]
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "RpcRequestId::is_missing")]
    pub id: RpcRequestId,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_key: Option<OperationKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "nullable_schema_version_schema")]
    pub params_schema_version: Option<u32>,
}

impl<'de> Deserialize<'de> for IdempotentRpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut map = deserialize_strict_unique_map(deserializer)?;
        let jsonrpc = match map.remove("jsonrpc") {
            Some(Value::String(s)) => s,
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `jsonrpc` in IdempotentRpcRequest",
                ));
            }
            None => {
                return Err(de::Error::custom(
                    "missing field `jsonrpc` in IdempotentRpcRequest",
                ));
            }
        };
        let id = match map.remove("id") {
            None => RpcRequestId::Missing,
            Some(Value::Null) => RpcRequestId::Null,
            Some(val) => {
                let rpc_id: RpcId = serde_json::from_value(val)
                    .map_err(|_| de::Error::custom("invalid field `id` in IdempotentRpcRequest"))?;
                RpcRequestId::Value(rpc_id)
            }
        };
        let method = match map.remove("method") {
            Some(Value::String(s)) => s,
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `method` in IdempotentRpcRequest",
                ));
            }
            None => {
                return Err(de::Error::custom(
                    "missing field `method` in IdempotentRpcRequest",
                ));
            }
        };
        let params = match map.remove("params") {
            None | Some(Value::Null) => None,
            Some(val) => Some(val),
        };
        let operation_key = match map.remove("operation_key") {
            None | Some(Value::Null) => None,
            Some(val) => {
                let key: OperationKey = serde_json::from_value(val).map_err(|_| {
                    de::Error::custom("invalid field `operation_key` in IdempotentRpcRequest")
                })?;
                Some(key)
            }
        };
        let params_schema_version = match map.remove("params_schema_version") {
            None | Some(Value::Null) => None,
            Some(val) => {
                let ver: u32 = serde_json::from_value(val).map_err(|_| {
                    de::Error::custom(
                        "invalid field `params_schema_version` in IdempotentRpcRequest",
                    )
                })?;
                if ver == 0 {
                    return Err(de::Error::custom(
                        "field `params_schema_version` must be >= 1",
                    ));
                }
                Some(ver)
            }
        };
        Ok(Self {
            jsonrpc,
            id,
            method,
            params,
            operation_key,
            params_schema_version,
        })
    }
}

impl fmt::Debug for IdempotentRpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotentRpcRequest")
            .field("jsonrpc", &self.jsonrpc)
            .field("id", &self.id)
            .field("method", &self.method)
            .field("params", &self.params.as_ref().map(|_| REDACTED_DEBUG))
            .field(
                "operation_key",
                &self.operation_key.as_ref().map(|_| REDACTED_DEBUG),
            )
            .field("params_schema_version", &self.params_schema_version)
            .finish()
    }
}

impl IdempotentRpcRequest {
    /// Wraps an existing [`RpcRequest`] with optional replay metadata.
    pub fn from_rpc_request(
        req: RpcRequest,
        operation_key: Option<OperationKey>,
        params_schema_version: Option<u32>,
    ) -> Self {
        Self {
            jsonrpc: req.jsonrpc,
            id: req.id,
            method: req.method,
            params: req.params,
            operation_key,
            params_schema_version,
        }
    }

    /// Strips replay metadata to yield the base `v0.9.0` [`RpcRequest`].
    pub fn into_rpc_request(self) -> RpcRequest {
        RpcRequest {
            jsonrpc: self.jsonrpc,
            id: self.id,
            method: self.method,
            params: self.params,
        }
    }

    /// Returns `true` when the `"id"` key was omitted (JSON-RPC 2.0 Notification).
    pub fn is_notification(&self) -> bool {
        self.id.is_missing()
    }

    /// Returns the correlation `Option<RpcId>` to echo in a JSON-RPC 2.0 response.
    pub fn response_id(&self) -> Option<RpcId> {
        self.id.as_response_id()
    }

    /// Validates envelope fields, enforces `params_schema_version >= 1` iff `operation_key` is
    /// set (rejecting orphaned `params_schema_version` without a key), and forbids Notifications
    /// when `operation_key` is present or for mutating replay methods in
    /// [`REPLAY_MINIMAL_MUTATING_METHODS`] (`#84` §2.2, `#97`).
    pub fn validate(&self) -> Result<(), ReplayValidationError> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err(ReplayValidationError::InvalidJsonRpcVersion);
        }
        if !is_clean_rpc_method_name(&self.method) {
            return Err(ReplayValidationError::InvalidMethod);
        }
        if let Some(ref params) = self.params {
            if !matches!(params, Value::Object(_) | Value::Array(_)) {
                return Err(ReplayValidationError::InvalidParamsType);
            }
        }
        if self.params_schema_version == Some(0)
            || self.operation_key.is_some() != self.params_schema_version.is_some()
        {
            return Err(ReplayValidationError::InvalidParamsSchemaVersion);
        }
        if self.id.is_missing()
            && (self.operation_key.is_some()
                || REPLAY_MINIMAL_MUTATING_METHODS.contains(&self.method.as_str()))
        {
            return Err(ReplayValidationError::NotificationNotAllowedForReplay);
        }
        Ok(())
    }
}

/// Params DTO for the proposed read-only `operation.get_receipt` method (`#84`, `#97`).
///
/// Intentionally omits `profile_id`, `user_id`, and `peer_id`: the server takes owner and profile
/// identity exclusively from the trusted IPC transport channel. Unknown extra fields (including
/// spoofed identity fields) are ignored on deserialization and never enter the lookup key.
#[derive(Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct GetOperationReceiptRequest {
    #[schemars(schema_with = "rpc_method_name_schema")]
    pub method: String,
    pub operation_key: OperationKey,
}

impl<'de> Deserialize<'de> for GetOperationReceiptRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut map = deserialize_strict_unique_map(deserializer)?;
        let method = match map.remove("method") {
            Some(Value::String(s)) if is_clean_rpc_method_name(&s) => s,
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `method` in GetOperationReceiptRequest",
                ));
            }
            None => {
                return Err(de::Error::custom(
                    "missing field `method` in GetOperationReceiptRequest",
                ));
            }
        };
        let key_val = map.remove("operation_key").ok_or_else(|| {
            de::Error::custom("missing field `operation_key` in GetOperationReceiptRequest")
        })?;
        let operation_key: OperationKey = serde_json::from_value(key_val).map_err(|_| {
            de::Error::custom("invalid field `operation_key` in GetOperationReceiptRequest")
        })?;
        Ok(Self {
            method,
            operation_key,
        })
    }
}

impl fmt::Debug for GetOperationReceiptRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetOperationReceiptRequest")
            .field("method", &self.method)
            .field("operation_key", &self.operation_key)
            .finish()
    }
}

impl GetOperationReceiptRequest {
    /// Validates `method` hygiene (`1..=128` printable ASCII bytes in `[0x21..=0x7E]`).
    pub fn validate(&self) -> Result<(), ReplayValidationError> {
        if !is_clean_rpc_method_name(&self.method) {
            return Err(ReplayValidationError::InvalidMethod);
        }
        Ok(())
    }
}

/// Success-envelope receipt states returned by `operation.get_receipt` (`#84`, `#97`).
///
/// `"absent"` is intentionally excluded here and lives in [`AbsentReceiptState`] so it can appear
/// strictly inside `-32006 NOT_FOUND` `error.data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationReceiptState {
    Committed,
    InProgress,
    RejectedPreCommit,
    ExpiredTtl,
    StorageUnavailable,
}

impl OperationReceiptState {
    /// Returns `true` when effect completion is uncertain until reconciled.
    pub const fn is_outcome_unknown(self) -> bool {
        matches!(
            self,
            Self::InProgress | Self::ExpiredTtl | Self::StorageUnavailable
        )
    }
}

/// Single-variant marker allowed strictly inside `-32006 NOT_FOUND` `error.data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AbsentReceiptState {
    Absent,
}

/// Structured `error.data` payload for `-32006 NOT_FOUND` on `operation.get_receipt`.
///
/// Never emitted on `-32001 POLICY_DENIED`, preventing revoked callers from distinguishing receipt
/// states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AbsentReceiptErrorData {
    pub receipt_state: AbsentReceiptState,
}

/// Optional outbox delivery status reported alongside an [`OperationReceipt`] (`#84`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    NotSent,
    MaybeSent,
    Acked,
}

/// Success-envelope result DTO for `operation.get_receipt` (`#84`, `#97`).
///
/// Custom `Debug` redacts `result`, `approval_id`, and `approval_status`; `Deserialize` rejects duplicate object keys
/// at any nesting depth and positional arrays.
#[derive(Clone, PartialEq, Serialize, JsonSchema)]
pub struct OperationReceipt {
    pub receipt_state: OperationReceiptState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_state: Option<DeliveryState>,
    #[serde(default)]
    pub replayed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_still_current: Option<bool>,
}

impl<'de> Deserialize<'de> for OperationReceipt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut map = deserialize_strict_unique_map(deserializer)?;
        let state_val = map.remove("receipt_state").ok_or_else(|| {
            de::Error::custom("missing field `receipt_state` in OperationReceipt")
        })?;
        let receipt_state: OperationReceiptState = serde_json::from_value(state_val)
            .map_err(|_| de::Error::custom("invalid field `receipt_state` in OperationReceipt"))?;
        let delivery_state = match map.remove("delivery_state") {
            None | Some(Value::Null) => None,
            Some(val) => {
                let ds: DeliveryState = serde_json::from_value(val).map_err(|_| {
                    de::Error::custom("invalid field `delivery_state` in OperationReceipt")
                })?;
                Some(ds)
            }
        };
        let replayed = match map.remove("replayed") {
            None => false,
            Some(Value::Bool(b)) => b,
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `replayed` in OperationReceipt",
                ));
            }
        };
        let result = map.remove("result");
        let approval_id = match map.remove("approval_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s),
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `approval_id` in OperationReceipt",
                ));
            }
        };
        let approval_status = match map.remove("approval_status") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s),
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `approval_status` in OperationReceipt",
                ));
            }
        };
        let lease_still_current = match map.remove("lease_still_current") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(b),
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `lease_still_current` in OperationReceipt",
                ));
            }
        };
        Ok(Self {
            receipt_state,
            delivery_state,
            replayed,
            result,
            approval_id,
            approval_status,
            lease_still_current,
        })
    }
}

impl fmt::Debug for OperationReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationReceipt")
            .field("receipt_state", &self.receipt_state)
            .field("delivery_state", &self.delivery_state)
            .field("replayed", &self.replayed)
            .field("result", &self.result.as_ref().map(|_| REDACTED_DEBUG))
            .field(
                "approval_id",
                &self.approval_id.as_ref().map(|_| REDACTED_DEBUG),
            )
            .field(
                "approval_status",
                &self.approval_status.as_ref().map(|_| REDACTED_DEBUG),
            )
            .field("lease_still_current", &self.lease_still_current)
            .finish()
    }
}

struct BoundedCountWriter {
    len: usize,
    limit: usize,
}

impl Write for BoundedCountWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.len.checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WriteZero, "frame byte budget overflow")
        })?;
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "frame byte budget exceeded",
            ));
        }
        self.len = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl OperationReceipt {
    /// Validates cross-field receipt invariants without returning sensitive data in errors.
    pub fn validate(&self) -> Result<(), ReplayValidationError> {
        if self.receipt_state != OperationReceiptState::Committed {
            if self.result.is_some() {
                return Err(ReplayValidationError::UnexpectedResultForState);
            }
            if self.replayed {
                return Err(ReplayValidationError::ReplayedWithoutCommit);
            }
            if self.lease_still_current.is_some() {
                return Err(ReplayValidationError::UnexpectedLeaseFlagForState);
            }
        }
        if self.receipt_state == OperationReceiptState::RejectedPreCommit
            && matches!(
                self.delivery_state,
                Some(DeliveryState::MaybeSent | DeliveryState::Acked)
            )
        {
            return Err(ReplayValidationError::InvalidDeliveryStateForRejectedPreCommit);
        }
        if let Some(ref approval_id) = self.approval_id {
            if !is_clean_identifier(approval_id, MAX_APPROVAL_ID_LEN) {
                return Err(ReplayValidationError::InvalidApprovalId);
            }
        }
        if let Some(ref approval_status) = self.approval_status {
            if !is_clean_identifier(approval_status, MAX_APPROVAL_STATUS_LEN) {
                return Err(ReplayValidationError::InvalidApprovalStatus);
            }
        }
        Ok(())
    }

    /// Returns `true` strictly when `receipt_state` is `rejected_pre_commit`, `delivery_state`
    /// is allowlisted (`None` = no outbox delivery applies, or `Some(DeliveryState::NotSent)`),
    /// and no commit markers (`replayed`, `result`, `lease_still_current`) are present.
    pub fn allows_safe_retry(&self) -> bool {
        matches!(self.receipt_state, OperationReceiptState::RejectedPreCommit)
            && matches!(self.delivery_state, None | Some(DeliveryState::NotSent))
            && !self.replayed
            && self.result.is_none()
            && self.lease_still_current.is_none()
    }

    /// Returns `true` iff the serialized JSON-RPC 2.0 success NDJSON frame for this receipt fits
    /// within [`MAX_FRAME_BYTES`] without allocating an intermediate byte buffer.
    pub fn fits_frame_budget(&self, id: Option<&RpcId>) -> bool {
        let mut w = BoundedCountWriter {
            len: 0,
            limit: MAX_FRAME_BYTES,
        };
        w.write_all(br#"{"jsonrpc":""#).is_ok()
            && w.write_all(JSONRPC_VERSION.as_bytes()).is_ok()
            && w.write_all(br#"","id":"#).is_ok()
            && serde_json::to_writer(&mut w, &id).is_ok()
            && w.write_all(br#","result":"#).is_ok()
            && serde_json::to_writer(&mut w, self).is_ok()
            && w.write_all(b"}\n").is_ok()
    }
}

/// Separate additive synchronous port trait for reading operation receipts (`#97`, `#109`).
///
/// Kept outside `crate::ports` (the frozen 8 traits) until joint review in `#35`.
/// Implementations must bind `(trusted_owner_user_id, trusted_profile_id)` from the IPC channel.
pub trait OperationReceiptPort {
    fn get_operation_receipt(
        &self,
        req: &GetOperationReceiptRequest,
    ) -> Result<OperationReceipt, PortError>;
}

/// Validates wire shape for `operation.get_receipt` request `params`.
///
/// Accepts unknown extra fields (including ignored spoofed `profile_id`/`user_id`/`peer_id` or
/// `future_*`) while enforcing strict string `method` and validated `operation_key`.
pub fn validate_operation_get_receipt_params_shape(
    params: Option<&Value>,
) -> Result<(), &'static str> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err("expected JSON object params for operation.get_receipt");
    };
    match obj.get("method") {
        Some(Value::String(m)) if is_clean_rpc_method_name(m) => {}
        _ => return Err("expected clean string `method` in operation.get_receipt params"),
    }
    match obj.get("operation_key") {
        Some(Value::String(k)) if OperationKey::parse(k).is_ok() => {}
        _ => return Err("expected valid string `operation_key` in operation.get_receipt params"),
    }
    Ok(())
}

/// Validates wire shape for `operation.get_receipt` success `result`.
///
/// Rejects positional arrays, map-encoded unit enums, `"absent"` (which belongs strictly in
/// `-32006 NOT_FOUND` `error.data`), and malformed `approval_id` / `approval_status` strings
/// (matching [`OperationReceipt::validate`] hygiene limits).
pub fn validate_operation_get_receipt_result_shape(result: &Value) -> Result<(), &'static str> {
    let Some(obj) = result.as_object() else {
        return Err("expected JSON object result for operation.get_receipt");
    };
    let receipt_state = match obj.get("receipt_state").and_then(Value::as_str) {
        Some(
            state @ ("committed"
            | "in_progress"
            | "rejected_pre_commit"
            | "expired_ttl"
            | "storage_unavailable"),
        ) => state,
        _ => return Err("expected valid OperationReceiptState string in `receipt_state`"),
    };
    if let Some(ds) = obj.get("delivery_state") {
        if !ds.is_null() && !matches!(ds.as_str(), Some("not_sent" | "maybe_sent" | "acked")) {
            return Err("expected valid DeliveryState string or null in `delivery_state`");
        }
        if receipt_state == "rejected_pre_commit"
            && matches!(ds.as_str(), Some("maybe_sent" | "acked"))
        {
            return Err(
                "rejected_pre_commit must not carry delivery_state `maybe_sent` or `acked`",
            );
        }
    }
    if let Some(replayed) = obj.get("replayed") {
        if !replayed.is_boolean() {
            return Err("expected boolean in `replayed`");
        }
        if receipt_state != "committed" && replayed.as_bool() == Some(true) {
            return Err("`replayed: true` is allowed only when receipt_state is `committed`");
        }
    }
    if receipt_state != "committed" && obj.contains_key("result") {
        return Err("`result` is allowed only when receipt_state is `committed`");
    }
    for (opt_str, max_len, err_msg) in [
        (
            "approval_id",
            MAX_APPROVAL_ID_LEN,
            "expected clean string (1..=256 bytes) or null for `approval_id`",
        ),
        (
            "approval_status",
            MAX_APPROVAL_STATUS_LEN,
            "expected clean string (1..=64 bytes) or null for `approval_status`",
        ),
    ] {
        if let Some(val) = obj.get(opt_str) {
            match val {
                Value::Null => {}
                Value::String(s) if is_clean_identifier(s, max_len) => {}
                _ => return Err(err_msg),
            }
        }
    }
    if let Some(lease_flag) = obj.get("lease_still_current") {
        if !lease_flag.is_null() && !lease_flag.is_boolean() {
            return Err("expected boolean or null in `lease_still_current`");
        }
        if receipt_state != "committed" && !lease_flag.is_null() {
            return Err("`lease_still_current` is allowed only when receipt_state is `committed`");
        }
    }
    Ok(())
}

fn contains_key_anywhere(val: &Value, key: &str) -> bool {
    match val {
        Value::Object(map) => {
            map.contains_key(key) || map.values().any(|v| contains_key_anywhere(v, key))
        }
        Value::Array(items) => items.iter().any(|v| contains_key_anywhere(v, key)),
        _ => false,
    }
}

/// Verifies `error` envelope discipline for `operation.get_receipt`:
/// - `-32006 NOT_FOUND` must carry strictly `{"receipt_state":"absent"}` (no extra fields);
/// - `-32001 POLICY_DENIED` must omit `error.data` completely (zero existence oracle);
/// - all other error codes must never expose `receipt_state`.
pub fn validate_receipt_error_object(err: &RpcErrorObject) -> Result<(), ReplayValidationError> {
    if err.code == RpcErrorCode::NOT_FOUND {
        let Some(ref data) = err.data else {
            return Err(ReplayValidationError::MissingAbsentReceiptState);
        };
        let Some(map) = data.as_object() else {
            return Err(ReplayValidationError::MissingAbsentReceiptState);
        };
        if map.len() != 1 || map.get("receipt_state").and_then(Value::as_str) != Some("absent") {
            return Err(ReplayValidationError::MissingAbsentReceiptState);
        }
        return Ok(());
    }

    if err.code == RpcErrorCode::POLICY_DENIED && err.data.is_some() {
        return Err(ReplayValidationError::UnexpectedReceiptStateLeak);
    }

    if let Some(ref data) = err.data {
        if contains_key_anywhere(data, "receipt_state") {
            return Err(ReplayValidationError::UnexpectedReceiptStateLeak);
        }
    }
    Ok(())
}

fn validate_canonical_json(value: &Value, depth: usize) -> Result<(), ReplayValidationError> {
    if depth >= MAX_REPLAY_CANONICAL_DEPTH {
        return Err(ReplayValidationError::CanonicalDepthExceeded);
    }
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if !is_js_safe_u64(u) {
                    return Err(ReplayValidationError::UnsafeInteger);
                }
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE_JS_INT {
                    return Err(ReplayValidationError::UnsafeInteger);
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(ReplayValidationError::NonFiniteNumber);
                }
                if f.fract() == 0.0 && f.abs() > MAX_SAFE_JS_INT as f64 {
                    return Err(ReplayValidationError::UnsafeInteger);
                }
            } else {
                return Err(ReplayValidationError::NonFiniteNumber);
            }
            Ok(())
        }
        Value::Array(items) => {
            if depth + 1 >= MAX_REPLAY_CANONICAL_DEPTH {
                return Err(ReplayValidationError::CanonicalDepthExceeded);
            }
            for item in items {
                validate_canonical_json(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            if depth + 1 >= MAX_REPLAY_CANONICAL_DEPTH {
                return Err(ReplayValidationError::CanonicalDepthExceeded);
            }
            for v in map.values() {
                validate_canonical_json(v, depth + 1)?;
            }
            Ok(())
        }
    }
}

struct CanonicalJsonRef<'a>(&'a Value);

impl Serialize for CanonicalJsonRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => {
                if n.as_u64().is_some() || n.as_i64().is_some() {
                    n.serialize(serializer)
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(serde::ser::Error::custom("non-finite JSON number"));
                    }
                    if f.fract() == 0.0 && f.abs() <= MAX_SAFE_JS_INT as f64 {
                        let normalized = if f == 0.0 { 0_i64 } else { f as i64 };
                        serializer.serialize_i64(normalized)
                    } else {
                        n.serialize(serializer)
                    }
                } else {
                    n.serialize(serializer)
                }
            }
            Value::String(s) => serializer.serialize_str(s),
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&CanonicalJsonRef(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                // UTF-8 byte ordering matches Unicode scalar value ordering (not UTF-16).
                let sorted: BTreeMap<&str, &Value> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                let mut out = serializer.serialize_map(Some(sorted.len()))?;
                for (k, v) in sorted {
                    out.serialize_entry(k, &CanonicalJsonRef(v))?;
                }
                out.end()
            }
        }
    }
}

#[derive(Clone, Copy)]
enum DefaultFieldValue {
    Null,
    EmptyArray,
}

impl Serialize for DefaultFieldValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::EmptyArray => serializer.serialize_seq(Some(0))?.end(),
        }
    }
}

const TASK_SPEC_V1_DEFAULTS: &[(&str, DefaultFieldValue)] = &[
    ("acceptance_criteria", DefaultFieldValue::EmptyArray),
    ("constraints", DefaultFieldValue::EmptyArray),
    ("parent_task_id", DefaultFieldValue::Null),
];
const TASK_JOURNAL_ENTRY_V1_DEFAULTS: &[(&str, DefaultFieldValue)] = &[
    ("artifacts", DefaultFieldValue::EmptyArray),
    ("verdict", DefaultFieldValue::Null),
];
const VERIFIER_VERDICT_V1_DEFAULTS: &[(&str, DefaultFieldValue)] = &[
    ("checks_failed", DefaultFieldValue::EmptyArray),
    ("checks_passed", DefaultFieldValue::EmptyArray),
    ("evidence_refs", DefaultFieldValue::EmptyArray),
];

enum CanonicalEntry<'a> {
    Existing(&'a Value),
    NestedObject(
        &'a Map<String, Value>,
        &'static [(&'static str, DefaultFieldValue)],
    ),
    Default(DefaultFieldValue),
}

impl Serialize for CanonicalEntry<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match *self {
            Self::Existing(v) => CanonicalJsonRef(v).serialize(serializer),
            Self::NestedObject(map, defaults) => {
                serialize_object_with_defaults(map, defaults, None, serializer)
            }
            Self::Default(d) => d.serialize(serializer),
        }
    }
}

fn serialize_object_with_defaults<S>(
    map: &Map<String, Value>,
    defaults: &[(&'static str, DefaultFieldValue)],
    nested_verdict_defaults: Option<&'static [(&'static str, DefaultFieldValue)]>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    // UTF-8 byte ordering matches Unicode scalar value ordering (not UTF-16).
    let mut sorted: BTreeMap<&str, CanonicalEntry<'_>> = BTreeMap::new();
    for (k, v) in map {
        let entry = if k == "verdict" {
            if let (Some(v_defaults), Some(v_obj)) = (nested_verdict_defaults, v.as_object()) {
                CanonicalEntry::NestedObject(v_obj, v_defaults)
            } else {
                CanonicalEntry::Existing(v)
            }
        } else {
            CanonicalEntry::Existing(v)
        };
        sorted.insert(k.as_str(), entry);
    }
    for &(default_key, default_val) in defaults {
        sorted
            .entry(default_key)
            .or_insert(CanonicalEntry::Default(default_val));
    }
    let mut out = serializer.serialize_map(Some(sorted.len()))?;
    for (k, v) in sorted {
        out.serialize_entry(k, &v)?;
    }
    out.end()
}

enum CanonicalParamsRef<'a> {
    Raw(&'a Value),
    ObjectWithDefaults {
        map: &'a Map<String, Value>,
        defaults: &'static [(&'static str, DefaultFieldValue)],
        nested_verdict_defaults: Option<&'static [(&'static str, DefaultFieldValue)]>,
    },
}

impl Serialize for CanonicalParamsRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match *self {
            Self::Raw(v) => CanonicalJsonRef(v).serialize(serializer),
            Self::ObjectWithDefaults {
                map,
                defaults,
                nested_verdict_defaults,
            } => serialize_object_with_defaults(map, defaults, nested_verdict_defaults, serializer),
        }
    }
}

struct ReplayCanonicalPayloadRef<'a> {
    method: &'a str,
    params: CanonicalParamsRef<'a>,
    params_schema_version: u32,
}

impl Serialize for ReplayCanonicalPayloadRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = serializer.serialize_map(Some(3))?;
        // Keys in Unicode scalar order: "method" < "params" < "params_schema_version".
        out.serialize_entry("method", self.method)?;
        out.serialize_entry("params", &self.params)?;
        out.serialize_entry("params_schema_version", &self.params_schema_version)?;
        out.end()
    }
}

/// Produces compact canonical JSON for raw `params` (object keys sorted by Unicode scalar value,
/// not UTF-16; array order preserved; no whitespace; signed/unsigned integers checked against
/// `±MAX_SAFE_JS_INT` within `serde_json` bounds; container depth `< 128`).
///
/// Floating-point fields must be validated strictly according to DTO semantics before calling this
/// helper; finite integral floats within `±MAX_SAFE_JS_INT` (including `0.0`, `-0.0`, `1.0`) are
/// emitted in integer form to match JS/TS `JSON.stringify`. Method-scoped `#[serde(default)]`
/// normalization lives in [`canonicalize_replay_request_payload`]; hashing happens outside
/// `guanxi-contract`.
pub fn canonicalize_replay_params_json(params: &Value) -> Result<String, ReplayValidationError> {
    validate_canonical_json(params, 0)?;
    serde_json::to_string(&CanonicalJsonRef(params))
        .map_err(|_| ReplayValidationError::NonFiniteNumber)
}

/// Produces the canonical digest input covering `(method, params_schema_version, params)` without
/// cloning `params`.
///
/// Excludes transport fields (`jsonrpc`, `id`, connection number, attempt number, `operation_key`),
/// while retaining precondition fields inside `params` (`fencing_epoch`, `expected_epoch`,
/// `expected_pause_epoch`, `view_epoch`, `boot_id`) and any unknown forward-compatible fields.
/// For `params_schema_version == 1`, inserts missing `#[serde(default)]` DTO fields of
/// `task.create` (`TaskSpec`: `parent_task_id: null`, `acceptance_criteria: []`,
/// `constraints: []`) and `task.append_journal` (`TaskJournalEntry`: `artifacts: []`,
/// `verdict: null`; and inside object `verdict`, `VerifierVerdict`: `checks_passed: []`,
/// `checks_failed: []`, `evidence_refs: []`) without coercing invalid explicit `null` values on
/// array fields. Accounts for the outer wrapper object when enforcing `serde_json`'s recursion
/// limit (`params` container depth `<= 126`).
pub fn canonicalize_replay_request_payload(
    method: &str,
    params_schema_version: u32,
    params: &Value,
) -> Result<String, ReplayValidationError> {
    if !is_clean_rpc_method_name(method) {
        return Err(ReplayValidationError::InvalidMethod);
    }
    if params_schema_version == 0 {
        return Err(ReplayValidationError::InvalidParamsSchemaVersion);
    }
    if !matches!(params, Value::Object(_) | Value::Array(_) | Value::Null) {
        return Err(ReplayValidationError::InvalidParamsType);
    }
    validate_canonical_json(params, 1)?;

    let canonical_params = match (method, params_schema_version, params) {
        ("task.create", 1, Value::Object(map)) => CanonicalParamsRef::ObjectWithDefaults {
            map,
            defaults: TASK_SPEC_V1_DEFAULTS,
            nested_verdict_defaults: None,
        },
        ("task.append_journal", 1, Value::Object(map)) => CanonicalParamsRef::ObjectWithDefaults {
            map,
            defaults: TASK_JOURNAL_ENTRY_V1_DEFAULTS,
            nested_verdict_defaults: Some(VERIFIER_VERDICT_V1_DEFAULTS),
        },
        _ => CanonicalParamsRef::Raw(params),
    };
    let root = ReplayCanonicalPayloadRef {
        method,
        params: canonical_params,
        params_schema_version,
    };
    serde_json::to_string(&root).map_err(|_| ReplayValidationError::NonFiniteNumber)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SAMPLE_KEY: &str = "opk-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";

    #[test]
    fn operation_key_validation_and_redacted_debug_display() {
        let key = OperationKey::parse(SAMPLE_KEY).expect("valid operation key");
        assert_eq!(key.as_str(), SAMPLE_KEY);
        assert!(!format!("{key:?}").contains(SAMPLE_KEY));
        assert!(!format!("{key}").contains(SAMPLE_KEY));
        assert!(format!("{key:?}").contains(REDACTED_DEBUG));
        assert_eq!(format!("{key}"), REDACTED_DEBUG);
        assert_eq!(
            serde_json::to_string(&key).unwrap(),
            format!("\"{SAMPLE_KEY}\"")
        );

        // 22 chars base64url accepted; 21 chars and >128 rejected; `:`, `/`, `%`, spaces rejected.
        assert!(OperationKey::parse(&"A".repeat(MIN_OPERATION_KEY_LEN)).is_ok());
        assert!(OperationKey::parse(&"A".repeat(MAX_OPERATION_KEY_LEN)).is_ok());
        for bad in [
            "".to_owned(),
            "A".repeat(MIN_OPERATION_KEY_LEN - 1),
            "A".repeat(MAX_OPERATION_KEY_LEN + 1),
            "opk:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d".to_owned(),
            "opk/9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d".to_owned(),
            "opk%9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d".to_owned(),
            "opk 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d".to_owned(),
            "opk\n9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d".to_owned(),
            "opk-éééééééééééééééééééé".to_owned(),
        ] {
            let err = OperationKey::parse(&bad).unwrap_err();
            if !bad.is_empty() {
                assert!(!err.to_string().contains(&bad));
            }
            assert!(serde_json::from_value::<OperationKey>(json!(bad)).is_err());
        }
    }

    #[test]
    fn version_capabilities_gate_blocks_blind_retries_on_v0_9_server() {
        let old_wire = json!({
            "crate_version": "0.9.0",
            "contract_version": "0.9.0",
            "schema_namespace": "guanxi.v1",
            "ports": ["task_handoff"]
        });
        let old_parsed: VersionCapabilitiesResponse =
            serde_json::from_value(old_wire).expect("old VersionResponse deserializes");
        assert!(old_parsed.capabilities.is_empty());
        assert!(!old_parsed.supports_rpc_replay_v1());
        assert!(!old_parsed.allows_idempotent_replay_send("task.create", true));

        let new_wire = json!({
            "crate_version": "0.9.0",
            "contract_version": "0.9.0",
            "schema_namespace": "guanxi.v1",
            "ports": ["task_handoff"],
            "capabilities": [RPC_REPLAY_V1_CAPABILITY]
        });
        let new_parsed: VersionCapabilitiesResponse =
            serde_json::from_value(new_wire.clone()).expect("new VersionCapabilitiesResponse");
        assert!(new_parsed.supports_rpc_replay_v1());
        assert!(new_parsed.allows_idempotent_replay_send("task.create", true));

        // Reverse N-1: old v0.9.0 client ignores unknown `capabilities`.
        let legacy: VersionResponse =
            serde_json::from_value(new_wire).expect("old VersionResponse ignores capabilities");
        assert_eq!(legacy.contract_version, "0.9.0");
        assert!(!VersionCapabilitiesResponse::from(legacy).supports_rpc_replay_v1());
    }

    #[test]
    fn replay_send_gate_requires_opt_in_capability_and_exact_allowlisted_method() {
        let response_with = |capabilities: &[&str]| VersionCapabilitiesResponse {
            crate_version: "0.9.0".to_owned(),
            contract_version: "0.9.0".to_owned(),
            schema_namespace: "guanxi.v1".to_owned(),
            ports: Vec::new(),
            capabilities: capabilities.iter().map(|cap| (*cap).to_owned()).collect(),
        };
        let with_capability = response_with(&[RPC_REPLAY_V1_CAPABILITY]);
        let old_server = response_with(&[]);
        let foreign_capability = response_with(&[
            "rpc_replay_v2",
            "RPC_REPLAY_V1",
            "rpc_replay_v1_extra",
            " rpc_replay_v1",
        ]);

        // Only both allowlisted methods pass, and only with opt-in plus the exact capability.
        for method in REPLAY_MINIMAL_MUTATING_METHODS {
            assert!(
                with_capability.allows_idempotent_replay_send(method, true),
                "expected allowlisted method {method:?} with opt-in and capability"
            );
            assert!(!old_server.allows_idempotent_replay_send(method, true));
            assert!(!with_capability.allows_idempotent_replay_send(method, false));
            assert!(!foreign_capability.allows_idempotent_replay_send(method, true));
        }

        // Unsupported mutations, unknown methods, near-misses, and the separate receipt read
        // are strictly denied even with opt-in and the exact capability.
        for denied_method in [
            OPERATION_GET_RECEIPT_METHOD,
            "task.create.extra",
            "task.append_journal.extra",
            "task.create_v2",
            "task.create ",
            " task.create",
            "Task.Create",
            "TASK.APPEND_JOURNAL",
            "task..create",
            "task.delete",
            "governor.pause",
            "vault.grant_domain_binding",
            "system.version",
            "unknown.method",
            "",
        ] {
            assert!(
                !with_capability.allows_idempotent_replay_send(denied_method, true),
                "method {denied_method:?} must be strictly denied"
            );
        }
    }

    #[test]
    fn idempotent_rpc_request_preserves_id_states_forbids_notifications_and_n_minus_1() {
        let key = OperationKey::parse(SAMPLE_KEY).unwrap();
        let canary = "SECRET_CANARY_PAYLOAD_99";

        let req_raw = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "task.create",
            "params": {"task_id": "t-1", "goal": canary},
            "operation_key": SAMPLE_KEY,
            "params_schema_version": 1
        });
        let req: IdempotentRpcRequest = serde_json::from_value(req_raw.clone()).unwrap();
        assert_eq!(req.id, RpcRequestId::Value(RpcId::Number(7)));
        assert_eq!(req.operation_key.as_ref(), Some(&key));
        assert_eq!(req.params_schema_version, Some(1));
        assert!(req.validate().is_ok());

        let dbg = format!("{req:?}");
        assert!(!dbg.contains(canary));
        assert!(!dbg.contains(SAMPLE_KEY));
        assert!(dbg.contains(REDACTED_DEBUG));

        // Reverse N-1: old RpcRequest ignores replay fields.
        let legacy_req: RpcRequest = serde_json::from_value(req_raw).unwrap();
        assert_eq!(legacy_req.method, "task.create");
        assert!(serde_json::to_value(&legacy_req)
            .unwrap()
            .get("operation_key")
            .is_none());

        // Forward N-1: old request without key or schema version deserializes cleanly.
        let old_req: IdempotentRpcRequest = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":null,"method":"task.create","params":{}}"#,
        )
        .unwrap();
        assert_eq!(old_req.id, RpcRequestId::Null);
        assert!(old_req.operation_key.is_none());
        assert!(old_req.params_schema_version.is_none());
        assert!(old_req.validate().is_ok());

        // Notification without `id` carrying `operation_key` is rejected by validate().
        let notif: IdempotentRpcRequest = serde_json::from_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"task.create","params":{{}},"operation_key":"{SAMPLE_KEY}","params_schema_version":1}}"#
        ))
        .unwrap();
        assert!(notif.is_notification());
        assert_eq!(
            notif.validate(),
            Err(ReplayValidationError::NotificationNotAllowedForReplay)
        );

        // Notifications on mutating replay methods are rejected even without `operation_key`.
        for mutating in REPLAY_MINIMAL_MUTATING_METHODS {
            let mutating_notif: IdempotentRpcRequest = serde_json::from_str(&format!(
                r#"{{"jsonrpc":"2.0","method":"{mutating}","params":{{}}}}"#
            ))
            .unwrap();
            assert!(mutating_notif.is_notification());
            assert_eq!(
                mutating_notif.validate(),
                Err(ReplayValidationError::NotificationNotAllowedForReplay)
            );
        }

        // Read-only notifications without `operation_key` remain allowed.
        let ro_notif: IdempotentRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"system.health"}"#).unwrap();
        assert!(ro_notif.validate().is_ok());

        // `operation_key` without `params_schema_version` (omitted or explicit null) is rejected.
        for missing_ver_raw in [
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"task.create","params":{{}},"operation_key":"{SAMPLE_KEY}"}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"task.create","params":{{}},"operation_key":"{SAMPLE_KEY}","params_schema_version":null}}"#
            ),
        ] {
            let missing_ver: IdempotentRpcRequest = serde_json::from_str(&missing_ver_raw).unwrap();
            assert_eq!(
                missing_ver.validate(),
                Err(ReplayValidationError::InvalidParamsSchemaVersion)
            );
        }

        // Orphaned `params_schema_version` without `operation_key` (omitted or explicit null)
        // is rejected so losing the key cannot silently run an un-deduplicated mutation.
        for orphan_raw in [
            r#"{"jsonrpc":"2.0","id":4,"method":"task.create","params":{},"params_schema_version":1}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"task.create","params":{},"operation_key":null,"params_schema_version":1}"#,
        ] {
            let orphan_ver: IdempotentRpcRequest = serde_json::from_str(orphan_raw).unwrap();
            assert!(orphan_ver.operation_key.is_none());
            assert_eq!(orphan_ver.params_schema_version, Some(1));
            assert_eq!(
                orphan_ver.validate(),
                Err(ReplayValidationError::InvalidParamsSchemaVersion)
            );
        }

        // Direct construction with `params_schema_version: Some(0)` and no key is also rejected.
        let direct_zero_ver = IdempotentRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcRequestId::Value(RpcId::Number(6)),
            method: "task.create".to_owned(),
            params: Some(json!({})),
            operation_key: None,
            params_schema_version: Some(0),
        };
        assert_eq!(
            direct_zero_ver.validate(),
            Err(ReplayValidationError::InvalidParamsSchemaVersion)
        );

        // params_schema_version == 0 and duplicate keys rejected on Deserialize.
        assert!(serde_json::from_str::<IdempotentRpcRequest>(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"task.create","operation_key":"{SAMPLE_KEY}","params_schema_version":0}}"#
        ))
        .is_err());
        assert!(serde_json::from_str::<IdempotentRpcRequest>(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"task.create","operation_key":"{SAMPLE_KEY}","operation_key":"{SAMPLE_KEY}"}}"#
        ))
        .is_err());
        assert!(serde_json::from_str::<IdempotentRpcRequest>(
            r#"{"jsonrpc":"2.0","id":1,"method":"task.create","params":{"a":1,"a":2}}"#
        )
        .is_err());

        // Method hygiene rejects whitespace, controls, non-ASCII, and >128 bytes.
        assert!(is_clean_rpc_method_name(&"a".repeat(MAX_RPC_METHOD_LEN)));
        for bad_method in [
            "".to_owned(),
            " task.create ".to_owned(),
            "a\nb".to_owned(),
            "a\u{0000}b".to_owned(),
            "a\u{00a0}b".to_owned(),
            "é".repeat(100),
            "a".repeat(MAX_RPC_METHOD_LEN + 1),
        ] {
            assert!(!is_clean_rpc_method_name(&bad_method));
            assert!(serde_json::from_value::<GetOperationReceiptRequest>(json!({
                "method": bad_method,
                "operation_key": SAMPLE_KEY
            }))
            .is_err());
        }
    }

    #[test]
    fn canonical_replay_payload_handles_key_order_arrays_preconditions_and_safe_ints() {
        let p1 = json!({"z": 1, "é": 2, "a": [3, 1, 2], "fencing_epoch": 1});
        let p2 = json!({"fencing_epoch": 1, "a": [3, 1, 2], "z": 1, "é": 2});
        assert_eq!(
            canonicalize_replay_params_json(&p1).unwrap(),
            canonicalize_replay_params_json(&p2).unwrap()
        );
        // UTF-8 / Unicode code point order places ASCII 'z' (U+007A) before 'é' (U+00E9).
        assert_eq!(
            canonicalize_replay_params_json(&p1).unwrap(),
            r#"{"a":[3,1,2],"fencing_epoch":1,"z":1,"é":2}"#
        );

        // Array reordering changes digest input.
        let p_reordered = json!({"a": [1, 2, 3], "fencing_epoch": 1, "z": 1, "é": 2});
        assert_ne!(
            canonicalize_replay_params_json(&p1).unwrap(),
            canonicalize_replay_params_json(&p_reordered).unwrap()
        );

        // Precondition change and params_schema_version change alter canonical payload.
        let base_pre = json!({
            "fencing_epoch": 1,
            "expected_epoch": 1,
            "expected_pause_epoch": 0,
            "view_epoch": 2,
            "boot_id": "boot-a"
        });
        let changed_pre = json!({
            "fencing_epoch": 2,
            "expected_epoch": 1,
            "expected_pause_epoch": 0,
            "view_epoch": 2,
            "boot_id": "boot-a"
        });
        let c1 = canonicalize_replay_request_payload("task.append_journal", 1, &base_pre).unwrap();
        let c2 =
            canonicalize_replay_request_payload("task.append_journal", 1, &changed_pre).unwrap();
        let c3 = canonicalize_replay_request_payload("task.append_journal", 2, &base_pre).unwrap();
        assert_ne!(c1, c2);
        assert_ne!(c1, c3);

        // Integral float canonicalization matches JS/TS JSON.stringify (1.0 == 1, 0.0 == -0.0 == 0).
        let int_vals = json!({"a": 1, "b": 0, "c": -5, "d": 100});
        let float_vals: Value =
            serde_json::from_str(r#"{"a":1.0,"b":-0.0,"c":-5.0,"d":1e2}"#).unwrap();
        assert_eq!(
            canonicalize_replay_params_json(&int_vals).unwrap(),
            r#"{"a":1,"b":0,"c":-5,"d":100}"#
        );
        assert_eq!(
            canonicalize_replay_params_json(&int_vals).unwrap(),
            canonicalize_replay_params_json(&float_vals).unwrap()
        );
        let zero_float: Value = serde_json::from_str("0.0").unwrap();
        assert_eq!(canonicalize_replay_params_json(&zero_float).unwrap(), "0");
        assert_eq!(
            canonicalize_replay_params_json(&json!({"confidence": 0.85})).unwrap(),
            r#"{"confidence":0.85}"#
        );

        // Unsafe integers and excessive nesting rejected without panic (including i64::MIN).
        assert_eq!(
            canonicalize_replay_params_json(&json!({"n": MAX_SAFE_JS_INT + 1})),
            Err(ReplayValidationError::UnsafeInteger)
        );
        assert_eq!(
            canonicalize_replay_params_json(&json!({"n": i64::MIN})),
            Err(ReplayValidationError::UnsafeInteger)
        );
        let float_unsafe: Value = serde_json::from_str("9007199254740993.0").unwrap();
        assert_eq!(
            canonicalize_replay_params_json(&float_unsafe),
            Err(ReplayValidationError::UnsafeInteger)
        );

        // Exact serde_json recursion bound (127 standalone, 126 wrapped, 128 rejected).
        let nest_arrays = |levels: usize, inner: Value| -> Value {
            let mut val = inner;
            for _ in 0..levels {
                val = json!([val]);
            }
            val
        };
        let deep_126 = nest_arrays(MAX_REPLAY_CANONICAL_DEPTH - 2, json!(0));
        let wrapped_126 = canonicalize_replay_request_payload("task.create", 1, &deep_126).unwrap();
        assert!(crate::parse_json_unique(&wrapped_126).is_ok());

        let deep_127 = nest_arrays(MAX_REPLAY_CANONICAL_DEPTH - 1, json!(0));
        let standalone_127 = canonicalize_replay_params_json(&deep_127).unwrap();
        assert!(crate::parse_json_unique(&standalone_127).is_ok());
        assert_eq!(
            canonicalize_replay_request_payload("task.create", 1, &deep_127),
            Err(ReplayValidationError::CanonicalDepthExceeded)
        );

        let deep_128 = nest_arrays(MAX_REPLAY_CANONICAL_DEPTH, json!(0));
        assert_eq!(
            canonicalize_replay_params_json(&deep_128),
            Err(ReplayValidationError::CanonicalDepthExceeded)
        );
        assert_eq!(
            canonicalize_replay_request_payload("task.create", 1, &deep_128),
            Err(ReplayValidationError::CanonicalDepthExceeded)
        );

        let empty_128 = nest_arrays(MAX_REPLAY_CANONICAL_DEPTH - 1, json!([]));
        assert_eq!(
            canonicalize_replay_params_json(&empty_128),
            Err(ReplayValidationError::CanonicalDepthExceeded)
        );
    }

    #[test]
    fn canonical_replay_normalizes_v1_dto_defaults_without_coercing_invalid_values() {
        // TaskSpec: omitted vs explicit null/[] vs typed DTO round-trip match on schema v1.
        let task_omitted = json!({
            "task_id": "task-def-1",
            "goal": "Check defaults",
            "budget": {
                "max_usd_micros": 100000,
                "max_tokens": 20000,
                "max_wall_time_ms": 60000,
                "max_steps": 10
            },
            "locality": "migratable",
            "lease_scope": "LocalSingleNode"
        });
        let task_explicit = json!({
            "task_id": "task-def-1",
            "parent_task_id": null,
            "goal": "Check defaults",
            "acceptance_criteria": [],
            "budget": {
                "max_usd_micros": 100000,
                "max_tokens": 20000,
                "max_wall_time_ms": 60000,
                "max_steps": 10
            },
            "locality": "migratable",
            "lease_scope": "LocalSingleNode",
            "constraints": []
        });
        let task_typed: crate::task_handoff::TaskSpec =
            serde_json::from_value(task_omitted.clone()).expect("valid TaskSpec");
        let task_round_tripped = serde_json::to_value(&task_typed).expect("serialize TaskSpec");

        let c_task_omitted =
            canonicalize_replay_request_payload("task.create", 1, &task_omitted).unwrap();
        let c_task_explicit =
            canonicalize_replay_request_payload("task.create", 1, &task_explicit).unwrap();
        let c_task_typed =
            canonicalize_replay_request_payload("task.create", 1, &task_round_tripped).unwrap();
        assert_eq!(c_task_omitted, c_task_explicit);
        assert_eq!(c_task_omitted, c_task_typed);

        // Non-default values, invalid null on Vec<String>, unknown fields, and v2 stay distinct.
        let mut task_parent = task_omitted.clone();
        task_parent["parent_task_id"] = json!("parent-1");
        let mut task_ac = task_omitted.clone();
        task_ac["acceptance_criteria"] = json!(["ok"]);
        let mut task_ac_null = task_omitted.clone();
        task_ac_null["acceptance_criteria"] = Value::Null;
        assert!(
            serde_json::from_value::<crate::task_handoff::TaskSpec>(task_ac_null.clone()).is_err()
        );
        let mut task_constraints_null = task_omitted.clone();
        task_constraints_null["constraints"] = Value::Null;
        assert!(serde_json::from_value::<crate::task_handoff::TaskSpec>(
            task_constraints_null.clone()
        )
        .is_err());
        let mut task_future = task_omitted.clone();
        task_future["future_v2_flag"] = json!(true);
        for other in [
            &task_parent,
            &task_ac,
            &task_ac_null,
            &task_constraints_null,
            &task_future,
        ] {
            assert_ne!(
                c_task_omitted,
                canonicalize_replay_request_payload("task.create", 1, other).unwrap()
            );
        }
        assert_ne!(
            canonicalize_replay_request_payload("task.create", 2, &task_omitted).unwrap(),
            canonicalize_replay_request_payload("task.create", 2, &task_explicit).unwrap()
        );

        // TaskJournalEntry (including nested VerifierVerdict) defaults match on schema v1.
        let journal_omitted = json!({
            "entry_id": "j-1",
            "task_id": "task-def-1",
            "step_index": 1,
            "fencing_epoch": 1,
            "actor_role": "executor",
            "summary": "Check journal defaults",
            "timestamp_ms": 1734437215000_u64
        });
        let journal_explicit = json!({
            "entry_id": "j-1",
            "task_id": "task-def-1",
            "step_index": 1,
            "fencing_epoch": 1,
            "actor_role": "executor",
            "summary": "Check journal defaults",
            "artifacts": [],
            "verdict": null,
            "timestamp_ms": 1734437215000_u64
        });
        let journal_typed: crate::task_handoff::TaskJournalEntry =
            serde_json::from_value(journal_omitted.clone()).expect("valid TaskJournalEntry");
        let journal_round_tripped =
            serde_json::to_value(&journal_typed).expect("serialize TaskJournalEntry");
        let c_journal_omitted =
            canonicalize_replay_request_payload("task.append_journal", 1, &journal_omitted)
                .unwrap();
        let c_journal_explicit =
            canonicalize_replay_request_payload("task.append_journal", 1, &journal_explicit)
                .unwrap();
        let c_journal_typed =
            canonicalize_replay_request_payload("task.append_journal", 1, &journal_round_tripped)
                .unwrap();
        assert_eq!(c_journal_omitted, c_journal_explicit);
        assert_eq!(c_journal_omitted, c_journal_typed);

        let mut journal_artifacts_null = journal_omitted.clone();
        journal_artifacts_null["artifacts"] = Value::Null;
        assert!(
            serde_json::from_value::<crate::task_handoff::TaskJournalEntry>(
                journal_artifacts_null.clone()
            )
            .is_err()
        );
        assert_ne!(
            c_journal_omitted,
            canonicalize_replay_request_payload("task.append_journal", 1, &journal_artifacts_null)
                .unwrap()
        );
        let mut journal_artifacts = journal_omitted.clone();
        journal_artifacts["artifacts"] = json!(["art-1"]);
        assert_ne!(
            c_journal_omitted,
            canonicalize_replay_request_payload("task.append_journal", 1, &journal_artifacts)
                .unwrap()
        );

        let mut journal_verdict_omitted = journal_omitted.clone();
        journal_verdict_omitted["verdict"] = json!({"outcome": "pass", "reason": "ok"});
        let mut journal_verdict_explicit = journal_explicit.clone();
        journal_verdict_explicit["verdict"] = json!({
            "outcome": "pass",
            "reason": "ok",
            "checks_passed": [],
            "checks_failed": [],
            "evidence_refs": []
        });
        let jv_typed: crate::task_handoff::TaskJournalEntry =
            serde_json::from_value(journal_verdict_omitted.clone()).expect("valid verdict entry");
        let jv_rt = serde_json::to_value(&jv_typed).expect("serialize verdict entry");
        let c_jv_omitted =
            canonicalize_replay_request_payload("task.append_journal", 1, &journal_verdict_omitted)
                .unwrap();
        assert_eq!(
            c_jv_omitted,
            canonicalize_replay_request_payload(
                "task.append_journal",
                1,
                &journal_verdict_explicit,
            )
            .unwrap()
        );
        assert_eq!(
            c_jv_omitted,
            canonicalize_replay_request_payload("task.append_journal", 1, &jv_rt).unwrap()
        );
        assert_ne!(c_journal_omitted, c_jv_omitted);

        let mut jv_checks_null = journal_verdict_explicit.clone();
        jv_checks_null["verdict"]["checks_passed"] = Value::Null;
        assert!(
            serde_json::from_value::<crate::task_handoff::TaskJournalEntry>(jv_checks_null.clone())
                .is_err()
        );
        assert_ne!(
            c_jv_omitted,
            canonicalize_replay_request_payload("task.append_journal", 1, &jv_checks_null).unwrap()
        );
        let mut jv_checks_non_empty = journal_verdict_explicit;
        jv_checks_non_empty["verdict"]["checks_passed"] = json!(["unit"]);
        assert_ne!(
            c_jv_omitted,
            canonicalize_replay_request_payload("task.append_journal", 1, &jv_checks_non_empty)
                .unwrap()
        );

        // Large payload canonicalization (512 KiB goal) works without cloning params.
        let mut large_omitted = task_omitted;
        large_omitted["goal"] = Value::String("g".repeat(MAX_FRAME_BYTES / 2));
        let mut large_explicit = task_explicit;
        large_explicit["goal"] = Value::String("g".repeat(MAX_FRAME_BYTES / 2));
        let c_large_omitted =
            canonicalize_replay_request_payload("task.create", 1, &large_omitted).unwrap();
        let c_large_explicit =
            canonicalize_replay_request_payload("task.create", 1, &large_explicit).unwrap();
        assert_eq!(c_large_omitted, c_large_explicit);
        assert!(c_large_omitted.len() > MAX_FRAME_BYTES / 2);
    }

    #[test]
    fn get_operation_receipt_ignores_spoofed_identity_and_enforces_envelope_invariants() {
        let spoofed = json!({
            "method": "task.create",
            "operation_key": SAMPLE_KEY,
            "profile_id": "victim-profile",
            "user_id": "victim-user",
            "peer_id": "victim-peer"
        });
        assert!(validate_operation_get_receipt_params_shape(Some(&spoofed)).is_ok());
        let parsed: GetOperationReceiptRequest = serde_json::from_value(spoofed).unwrap();
        let reencoded = serde_json::to_value(&parsed).unwrap();
        assert!(reencoded.get("profile_id").is_none());
        assert!(reencoded.get("user_id").is_none());
        assert!(reencoded.get("peer_id").is_none());
        assert!(!format!("{parsed:?}").contains(SAMPLE_KEY));

        let committed_json = json!({
            "receipt_state": "committed",
            "delivery_state": "acked",
            "replayed": true,
            "result": {"task_id": "t-1", "step_index": 1, "fencing_epoch": 1},
            "approval_id": "appr-secret-canary",
            "approval_status": "status-secret-canary"
        });
        assert!(validate_operation_get_receipt_result_shape(&committed_json).is_ok());
        let committed: OperationReceipt = serde_json::from_value(committed_json).unwrap();
        assert!(committed.validate().is_ok());
        assert!(committed.fits_frame_budget(Some(&RpcId::Number(1))));
        let dbg = format!("{committed:?}");
        assert!(!dbg.contains("appr-secret-canary"));
        assert!(!dbg.contains("status-secret-canary"));
        assert!(!dbg.contains("t-1"));
        assert!(dbg.contains(REDACTED_DEBUG));
        assert!(dbg.contains(&format!("approval_status: {:?}", Some(REDACTED_DEBUG))));

        // Non-committed states reject result, replayed: true, and lease_still_current.
        let bad_in_progress = OperationReceipt {
            receipt_state: OperationReceiptState::InProgress,
            delivery_state: None,
            replayed: false,
            result: Some(json!({"leaked": true})),
            approval_id: None,
            approval_status: None,
            lease_still_current: None,
        };
        assert_eq!(
            bad_in_progress.validate(),
            Err(ReplayValidationError::UnexpectedResultForState)
        );
        let bad_replayed = OperationReceipt {
            receipt_state: OperationReceiptState::ExpiredTtl,
            delivery_state: None,
            replayed: true,
            result: None,
            approval_id: None,
            approval_status: None,
            lease_still_current: None,
        };
        assert_eq!(
            bad_replayed.validate(),
            Err(ReplayValidationError::ReplayedWithoutCommit)
        );
        let bad_lease = OperationReceipt {
            receipt_state: OperationReceiptState::StorageUnavailable,
            delivery_state: None,
            replayed: false,
            result: None,
            approval_id: None,
            approval_status: None,
            lease_still_current: Some(true),
        };
        assert_eq!(
            bad_lease.validate(),
            Err(ReplayValidationError::UnexpectedLeaseFlagForState)
        );

        // Explicit `"result": null` round-trips distinctly on `committed` and fails elsewhere.
        let committed_null_raw = r#"{"receipt_state":"committed","replayed":false,"result":null}"#;
        let committed_null: OperationReceipt = serde_json::from_str(committed_null_raw).unwrap();
        assert_eq!(committed_null.result, Some(Value::Null));
        assert!(committed_null.validate().is_ok());
        assert_eq!(
            serde_json::to_string(&committed_null).unwrap(),
            committed_null_raw
        );
        let committed_omitted: OperationReceipt =
            serde_json::from_str(r#"{"receipt_state":"committed","replayed":false}"#).unwrap();
        assert_eq!(committed_omitted.result, None);
        assert!(format!("{committed_omitted:?}").contains("approval_status: None"));
        assert!(serde_json::to_value(&committed_omitted)
            .unwrap()
            .get("result")
            .is_none());
        let rejected_null_res: OperationReceipt = serde_json::from_str(
            r#"{"receipt_state":"rejected_pre_commit","delivery_state":"not_sent","result":null}"#,
        )
        .unwrap();
        assert_eq!(
            rejected_null_res.validate(),
            Err(ReplayValidationError::UnexpectedResultForState)
        );
        assert!(!rejected_null_res.allows_safe_retry());
        assert!(validate_operation_get_receipt_result_shape(&json!({
            "receipt_state": "rejected_pre_commit",
            "delivery_state": "not_sent",
            "result": null
        }))
        .is_err());

        // Shape validator rejects "absent", contradictory delivery_state/commit markers, dups,
        // and malformed approval_* strings (synchronized with OperationReceipt::validate).
        assert!(
            validate_operation_get_receipt_result_shape(&json!({"receipt_state": "absent"}))
                .is_err()
        );
        let overlong_approval_id = "a".repeat(MAX_APPROVAL_ID_LEN + 1);
        let overlong_approval_status = "s".repeat(MAX_APPROVAL_STATUS_LEN + 1);
        for bad_shape in [
            json!({"receipt_state": "rejected_pre_commit", "delivery_state": "maybe_sent"}),
            json!({"receipt_state": "rejected_pre_commit", "delivery_state": "acked"}),
            json!({"receipt_state": "rejected_pre_commit", "replayed": true}),
            json!({"receipt_state": "in_progress", "lease_still_current": false}),
            json!({"receipt_state": "in_progress", "approval_id": ""}),
            json!({"receipt_state": "in_progress", "approval_id": " appr "}),
            json!({"receipt_state": "in_progress", "approval_id": "appr\n1"}),
            json!({"receipt_state": "in_progress", "approval_id": overlong_approval_id}),
            json!({"receipt_state": "in_progress", "approval_status": ""}),
            json!({"receipt_state": "in_progress", "approval_status": "pending "}),
            json!({"receipt_state": "in_progress", "approval_status": "p\0q"}),
            json!({"receipt_state": "in_progress", "approval_status": overlong_approval_status}),
        ] {
            assert!(
                validate_operation_get_receipt_result_shape(&bad_shape).is_err(),
                "expected shape rejection for {bad_shape}"
            );
            let parsed: OperationReceipt = serde_json::from_value(bad_shape.clone()).unwrap();
            assert!(
                parsed.validate().is_err(),
                "expected OperationReceipt::validate rejection for {bad_shape}"
            );
        }
        for bad_approval_type in [
            json!({"receipt_state": "in_progress", "approval_id": 123}),
            json!({"receipt_state": "in_progress", "approval_status": ["pending"]}),
        ] {
            assert!(validate_operation_get_receipt_result_shape(&bad_approval_type).is_err());
            assert!(serde_json::from_value::<OperationReceipt>(bad_approval_type).is_err());
        }
        let max_clean_approval = json!({
            "receipt_state": "in_progress",
            "approval_id": "a".repeat(MAX_APPROVAL_ID_LEN),
            "approval_status": "s".repeat(MAX_APPROVAL_STATUS_LEN)
        });
        assert!(validate_operation_get_receipt_result_shape(&max_clean_approval).is_ok());
        assert!(
            serde_json::from_value::<OperationReceipt>(max_clean_approval)
                .unwrap()
                .validate()
                .is_ok()
        );
        let null_approval = json!({
            "receipt_state": "in_progress",
            "approval_id": null,
            "approval_status": null
        });
        assert!(validate_operation_get_receipt_result_shape(&null_approval).is_ok());
        assert!(serde_json::from_value::<OperationReceipt>(null_approval)
            .unwrap()
            .validate()
            .is_ok());
        assert!(serde_json::from_str::<OperationReceipt>(
            r#"{"receipt_state":"committed","result":{"a":1,"a":2}}"#
        )
        .is_err());

        // Oversized result fails frame budget without allocating a full response buffer.
        let huge = OperationReceipt {
            receipt_state: OperationReceiptState::Committed,
            delivery_state: None,
            replayed: true,
            result: Some(json!({"blob": "x".repeat(MAX_FRAME_BYTES)})),
            approval_id: None,
            approval_status: None,
            lease_still_current: None,
        };
        assert!(!huge.fits_frame_budget(Some(&RpcId::Number(1))));
    }

    #[test]
    fn receipt_error_object_prevents_existence_oracle_on_policy_denied_and_not_found() {
        assert_eq!(RpcErrorCode::IDEMPOTENCY_CONFLICT.code(), -32008);

        let absent_ok = RpcErrorObject {
            code: RpcErrorCode::NOT_FOUND,
            message: "not found".to_owned(),
            data: Some(
                serde_json::to_value(AbsentReceiptErrorData {
                    receipt_state: AbsentReceiptState::Absent,
                })
                .unwrap(),
            ),
        };
        assert!(validate_receipt_error_object(&absent_ok).is_ok());

        for leaked_state in [
            "committed",
            "in_progress",
            "expired_ttl",
            "storage_unavailable",
        ] {
            let bad_absent = RpcErrorObject {
                code: RpcErrorCode::NOT_FOUND,
                message: "not found".to_owned(),
                data: Some(json!({"receipt_state": leaked_state})),
            };
            assert_eq!(
                validate_receipt_error_object(&bad_absent),
                Err(ReplayValidationError::MissingAbsentReceiptState)
            );
        }
        for extra_absent in [
            json!({"receipt_state": "absent", "state": "committed"}),
            json!({"receipt_state": "absent", "detail": {"receipt_state": "committed"}}),
            json!({"receipt_state": "absent", "future_x": 1}),
        ] {
            let bad_absent = RpcErrorObject {
                code: RpcErrorCode::NOT_FOUND,
                message: "not found".to_owned(),
                data: Some(extra_absent),
            };
            assert_eq!(
                validate_receipt_error_object(&bad_absent),
                Err(ReplayValidationError::MissingAbsentReceiptState)
            );
        }

        let denied_ok = RpcErrorObject {
            code: RpcErrorCode::POLICY_DENIED,
            message: "policy denied".to_owned(),
            data: None,
        };
        assert!(validate_receipt_error_object(&denied_ok).is_ok());

        for denied_data in [
            json!({"receipt_state": "in_progress"}),
            json!({"detail": {"receipt_state": "absent"}}),
            json!({"state": "committed"}),
            json!({"exists": true}),
        ] {
            let denied_leak = RpcErrorObject {
                code: RpcErrorCode::POLICY_DENIED,
                message: "policy denied".to_owned(),
                data: Some(denied_data),
            };
            assert_eq!(
                validate_receipt_error_object(&denied_leak),
                Err(ReplayValidationError::UnexpectedReceiptStateLeak)
            );
        }

        let unsupported = RpcErrorObject {
            code: RpcErrorCode::METHOD_NOT_FOUND,
            message: "method not found".to_owned(),
            data: None,
        };
        assert!(validate_receipt_error_object(&unsupported).is_ok());
    }

    #[test]
    fn replay_model_gap_between_commit_and_reply_permits_zero_duplicate_effects() {
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        struct ScopeKey {
            owner: &'static str,
            profile: &'static str,
            method: String,
            operation_key: OperationKey,
        }

        struct StoredEntry {
            digest: String,
            result: Value,
        }

        #[derive(Default)]
        struct MockReceiver {
            store: BTreeMap<ScopeKey, StoredEntry>,
            effect_count: usize,
        }

        impl MockReceiver {
            fn execute(
                &mut self,
                trusted_owner: &'static str,
                trusted_profile: &'static str,
                authorized: bool,
                req: &IdempotentRpcRequest,
            ) -> Result<OperationReceipt, RpcErrorObject> {
                req.validate().expect("validated request");
                if !authorized {
                    return Err(RpcErrorObject {
                        code: RpcErrorCode::POLICY_DENIED,
                        message: "policy denied".to_owned(),
                        data: None,
                    });
                }
                let op_key = req.operation_key.clone().expect("operation_key");
                let schema_ver = req.params_schema_version.expect("params_schema_version");
                let digest = canonicalize_replay_request_payload(
                    &req.method,
                    schema_ver,
                    req.params.as_ref().expect("params"),
                )
                .expect("canonical payload");
                let scope = ScopeKey {
                    owner: trusted_owner,
                    profile: trusted_profile,
                    method: req.method.clone(),
                    operation_key: op_key,
                };
                if let Some(existing) = self.store.get(&scope) {
                    if existing.digest != digest {
                        return Err(RpcErrorObject {
                            code: RpcErrorCode::IDEMPOTENCY_CONFLICT,
                            message: "idempotency conflict".to_owned(),
                            data: None,
                        });
                    }
                    return Ok(OperationReceipt {
                        receipt_state: OperationReceiptState::Committed,
                        delivery_state: None,
                        replayed: true,
                        result: Some(existing.result.clone()),
                        approval_id: None,
                        approval_status: None,
                        lease_still_current: None,
                    });
                }
                self.effect_count += 1;
                let ack = json!({"task_id": "t-gap-1", "step_index": 1, "fencing_epoch": 1});
                self.store.insert(
                    scope,
                    StoredEntry {
                        digest,
                        result: ack.clone(),
                    },
                );
                Ok(OperationReceipt {
                    receipt_state: OperationReceiptState::Committed,
                    delivery_state: None,
                    replayed: false,
                    result: Some(ack),
                    approval_id: None,
                    approval_status: None,
                    lease_still_current: None,
                })
            }

            fn get_receipt(
                &self,
                trusted_owner: &'static str,
                trusted_profile: &'static str,
                authorized: bool,
                req: &GetOperationReceiptRequest,
            ) -> Result<OperationReceipt, RpcErrorObject> {
                req.validate().expect("validated receipt lookup");
                if !authorized {
                    return Err(RpcErrorObject {
                        code: RpcErrorCode::POLICY_DENIED,
                        message: "policy denied".to_owned(),
                        data: None,
                    });
                }
                let scope = ScopeKey {
                    owner: trusted_owner,
                    profile: trusted_profile,
                    method: req.method.clone(),
                    operation_key: req.operation_key.clone(),
                };
                match self.store.get(&scope) {
                    Some(existing) => Ok(OperationReceipt {
                        receipt_state: OperationReceiptState::Committed,
                        delivery_state: None,
                        replayed: true,
                        result: Some(existing.result.clone()),
                        approval_id: None,
                        approval_status: None,
                        lease_still_current: None,
                    }),
                    None => Err(RpcErrorObject {
                        code: RpcErrorCode::NOT_FOUND,
                        message: "receipt not found".to_owned(),
                        data: Some(
                            serde_json::to_value(AbsentReceiptErrorData {
                                receipt_state: AbsentReceiptState::Absent,
                            })
                            .unwrap(),
                        ),
                    }),
                }
            }
        }

        // Model a dropped response immediately after COMMIT, a restart with a new JSON-RPC id,
        // conflicts, foreign-owner isolation, revoked access, and uncertain/legacy observations.
        let key = OperationKey::parse(SAMPLE_KEY).unwrap();
        let params = json!({"task_id": "t-gap-1", "step_index": 1, "fencing_epoch": 1});
        let attempt_1 = IdempotentRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcRequestId::Value(RpcId::Number(1)),
            method: "task.append_journal".to_owned(),
            params: Some(params.clone()),
            operation_key: Some(key.clone()),
            params_schema_version: Some(1),
        };
        let attempt_2_after_restart = IdempotentRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcRequestId::Value(RpcId::String("restart-req-42".to_owned())),
            method: "task.append_journal".to_owned(),
            params: Some(params.clone()),
            operation_key: Some(key.clone()),
            params_schema_version: Some(1),
        };
        let conflict_params_req = IdempotentRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcRequestId::Value(RpcId::Number(2)),
            method: "task.append_journal".to_owned(),
            params: Some(json!({"task_id": "t-gap-1", "step_index": 2, "fencing_epoch": 1})),
            operation_key: Some(key.clone()),
            params_schema_version: Some(1),
        };
        let conflict_ver_req = IdempotentRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcRequestId::Value(RpcId::Number(3)),
            method: "task.append_journal".to_owned(),
            params: Some(params),
            operation_key: Some(key.clone()),
            params_schema_version: Some(2),
        };
        assert!(attempt_1.validate().is_ok());
        assert!(attempt_2_after_restart.validate().is_ok());
        let d1 = canonicalize_replay_request_payload(
            &attempt_1.method,
            attempt_1.params_schema_version.unwrap(),
            attempt_1.params.as_ref().unwrap(),
        )
        .unwrap();
        let d2 = canonicalize_replay_request_payload(
            &attempt_2_after_restart.method,
            attempt_2_after_restart.params_schema_version.unwrap(),
            attempt_2_after_restart.params.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(
            d1, d2,
            "new id + restart must produce identical digest input"
        );

        let mut receiver = MockReceiver::default();
        let first_receipt = receiver
            .execute("owner-a", "profile-a", true, &attempt_1)
            .expect("initial commit succeeds (reply simulated dropped)");
        assert!(first_receipt.validate().is_ok());
        assert!(first_receipt.delivery_state.is_none());
        assert!(!first_receipt.replayed);
        assert!(!first_receipt.allows_safe_retry());
        assert_eq!(receiver.effect_count, 1);

        let replayed_receipt = receiver
            .execute("owner-a", "profile-a", true, &attempt_2_after_restart)
            .expect("retry with new id returns stored receipt");
        assert!(replayed_receipt.validate().is_ok());
        assert!(replayed_receipt.delivery_state.is_none());
        assert!(replayed_receipt.replayed);
        assert_eq!(replayed_receipt.result, first_receipt.result);
        assert!(!replayed_receipt.allows_safe_retry());
        assert_eq!(receiver.effect_count, 1);

        let owner_lookup = GetOperationReceiptRequest {
            method: "task.append_journal".to_owned(),
            operation_key: key.clone(),
        };
        let fetched_receipt = receiver
            .get_receipt("owner-a", "profile-a", true, &owner_lookup)
            .expect("owner reads stored local receipt");
        assert!(fetched_receipt.validate().is_ok());
        assert!(fetched_receipt.delivery_state.is_none());
        assert!(fetched_receipt.replayed);
        assert_eq!(fetched_receipt.result, first_receipt.result);

        for conflict_req in [&conflict_params_req, &conflict_ver_req] {
            let err = receiver
                .execute("owner-a", "profile-a", true, conflict_req)
                .unwrap_err();
            assert_eq!(err.code, RpcErrorCode::IDEMPOTENCY_CONFLICT);
            assert!(validate_receipt_error_object(&err).is_ok());
        }
        assert_eq!(receiver.effect_count, 1);

        // Possession of operation_key grants zero cross-profile authority (spoofed DTO stripped).
        let foreign_lookup: GetOperationReceiptRequest = serde_json::from_value(json!({
            "method": "task.append_journal",
            "operation_key": key.as_str(),
            "profile_id": "profile-a",
            "user_id": "owner-a"
        }))
        .unwrap();
        let foreign_err = receiver
            .get_receipt("owner-b", "profile-b", true, &foreign_lookup)
            .unwrap_err();
        assert_eq!(foreign_err.code, RpcErrorCode::NOT_FOUND);
        assert_eq!(foreign_err.data, Some(json!({"receipt_state": "absent"})));
        assert!(validate_receipt_error_object(&foreign_err).is_ok());

        // Revoked access denies before lookup/replay and reveals neither receipt nor result.
        let revoked_lookup = GetOperationReceiptRequest {
            method: "task.append_journal".to_owned(),
            operation_key: key,
        };
        let revoked_exec_err = receiver
            .execute("owner-a", "profile-a", false, &attempt_2_after_restart)
            .unwrap_err();
        let revoked_get_err = receiver
            .get_receipt("owner-a", "profile-a", false, &revoked_lookup)
            .unwrap_err();
        for err in [revoked_exec_err, revoked_get_err] {
            assert_eq!(err.code, RpcErrorCode::POLICY_DENIED);
            assert!(err.data.is_none());
            assert!(validate_receipt_error_object(&err).is_ok());
        }
        assert_eq!(receiver.effect_count, 1);

        let mut permitted_extra_effects = 0usize;
        let old_server = VersionCapabilitiesResponse {
            crate_version: "0.9.0".to_owned(),
            contract_version: "0.9.0".to_owned(),
            schema_namespace: "guanxi.v1".to_owned(),
            ports: Vec::new(),
            capabilities: Vec::new(),
        };
        if old_server.allows_idempotent_replay_send("task.create", true) {
            permitted_extra_effects += 1;
        }
        for (state, delivery) in [
            (OperationReceiptState::Committed, None),
            (OperationReceiptState::Committed, Some(DeliveryState::Acked)),
            (OperationReceiptState::InProgress, None),
            (OperationReceiptState::ExpiredTtl, None),
            (OperationReceiptState::StorageUnavailable, None),
        ] {
            let receipt = OperationReceipt {
                receipt_state: state,
                delivery_state: delivery,
                replayed: state == OperationReceiptState::Committed,
                result: if state == OperationReceiptState::Committed {
                    Some(json!({"task_id": "t-gap-1", "step_index": 1, "fencing_epoch": 1}))
                } else {
                    None
                },
                approval_id: None,
                approval_status: None,
                lease_still_current: None,
            };
            assert!(receipt.validate().is_ok());
            assert_eq!(
                state.is_outcome_unknown(),
                state != OperationReceiptState::Committed
            );
            if receipt.allows_safe_retry() {
                permitted_extra_effects += 1;
            }
        }

        // Contradictory rejected_pre_commit payloads fail validate() and never permit retry.
        for bad_receipt in [
            OperationReceipt {
                receipt_state: OperationReceiptState::RejectedPreCommit,
                delivery_state: Some(DeliveryState::MaybeSent),
                replayed: false,
                result: None,
                approval_id: None,
                approval_status: None,
                lease_still_current: None,
            },
            OperationReceipt {
                receipt_state: OperationReceiptState::RejectedPreCommit,
                delivery_state: Some(DeliveryState::Acked),
                replayed: false,
                result: None,
                approval_id: None,
                approval_status: None,
                lease_still_current: None,
            },
        ] {
            assert_eq!(
                bad_receipt.validate(),
                Err(ReplayValidationError::InvalidDeliveryStateForRejectedPreCommit)
            );
            if bad_receipt.allows_safe_retry() {
                permitted_extra_effects += 1;
            }
        }
        let bad_replayed_reject = OperationReceipt {
            receipt_state: OperationReceiptState::RejectedPreCommit,
            delivery_state: Some(DeliveryState::NotSent),
            replayed: true,
            result: None,
            approval_id: None,
            approval_status: None,
            lease_still_current: None,
        };
        assert_eq!(
            bad_replayed_reject.validate(),
            Err(ReplayValidationError::ReplayedWithoutCommit)
        );
        if bad_replayed_reject.allows_safe_retry() {
            permitted_extra_effects += 1;
        }
        let bad_lease_reject = OperationReceipt {
            receipt_state: OperationReceiptState::RejectedPreCommit,
            delivery_state: Some(DeliveryState::NotSent),
            replayed: false,
            result: None,
            approval_id: None,
            approval_status: None,
            lease_still_current: Some(true),
        };
        assert_eq!(
            bad_lease_reject.validate(),
            Err(ReplayValidationError::UnexpectedLeaseFlagForState)
        );
        if bad_lease_reject.allows_safe_retry() {
            permitted_extra_effects += 1;
        }
        assert_eq!(
            permitted_extra_effects, 0,
            "uncertain outcomes, contradictory receipts, and legacy servers must permit zero duplicate effects"
        );

        for clean_delivery in [None, Some(DeliveryState::NotSent)] {
            let clean_reject = OperationReceipt {
                receipt_state: OperationReceiptState::RejectedPreCommit,
                delivery_state: clean_delivery,
                replayed: false,
                result: None,
                approval_id: None,
                approval_status: None,
                lease_still_current: None,
            };
            assert!(clean_reject.validate().is_ok());
            assert!(clean_reject.allows_safe_retry());
        }
    }
}
