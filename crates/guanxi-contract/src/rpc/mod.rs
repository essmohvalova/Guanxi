//! JSON-RPC 2.0 wire envelopes, error codes, strict wire-shape validators, and full 21-method
//! v0.9 DTO matrix.

mod dtos;
mod envelopes;
mod methods;
mod replay;
mod wire_shape;

pub use dtos::{
    AcquireLeaseRequest, AppendJournalAck, CapabilityListResponse, ConfirmT2Request,
    HealthResponse, LeaseGrant, MemoryPutAck, MemoryQueryRequest, MemoryQueryResponse,
    MintSubgrantParams, PollEventsRequest, PollEventsResponse, ShutdownAck, ShutdownRequest,
    TaskIdParams, TaskRecord, VersionResponse,
};
pub use envelopes::{
    RpcErrorObject, RpcErrorResponse, RpcRequest, RpcResponse, RpcSuccessResponse,
    RpcValidationError,
};
pub use methods::{RpcMethod, UnknownRpcMethodError};
pub use replay::{
    canonicalize_replay_params_json, canonicalize_replay_request_payload, is_clean_rpc_method_name,
    validate_operation_get_receipt_params_shape, validate_operation_get_receipt_result_shape,
    validate_receipt_error_object, AbsentReceiptErrorData, AbsentReceiptState, DeliveryState,
    GetOperationReceiptRequest, IdempotentRpcRequest, OperationKey, OperationKeyError,
    OperationReceipt, OperationReceiptPort, OperationReceiptState, ReplayValidationError,
    VersionCapabilitiesResponse, MAX_OPERATION_KEY_LEN, MAX_REPLAY_CANONICAL_DEPTH,
    MAX_RPC_METHOD_LEN, MIN_OPERATION_KEY_LEN, OPERATION_GET_RECEIPT_METHOD,
    REPLAY_MINIMAL_MUTATING_METHODS, RPC_REPLAY_V1_CAPABILITY,
};
pub use wire_shape::{validate_method_params_shape, validate_method_result_shape};

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// JSON-RPC protocol version literal (`"2.0"`).
pub const JSONRPC_VERSION: &str = "2.0";
/// Shared `1 MiB` NDJSON frame limit enforced by both `guanxid` and `guanxi-orchestrator`.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// JSON-RPC 2.0 request/response correlation identifier (unsigned integer or string, §4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RpcId {
    Number(u64),
    String(String),
}

/// Tri-state JSON-RPC 2.0 request `id` preserving the protocol distinction between:
/// - `Missing`: `"id"` key omitted (Notification: server MUST NOT reply);
/// - `Null`: explicit `"id": null` (Request: server MUST reply with `"id": null`);
/// - `Value(RpcId)`: explicit integer or string `RpcId` (Request: server echoes `id`).
///
/// Struct fields of type `RpcRequestId` must carry
/// `#[serde(default, skip_serializing_if = "RpcRequestId::is_missing")]`; serializing
/// `RpcRequestId::Missing` standalone returns an error rather than silently coercing to `null`.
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
    /// Dispatchers must check `is_missing()` (or `RpcRequest::is_notification()`) before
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
    /// Guanxi domain (proposed `#97`/`#35`): same `operation_key` reused with different normalized
    /// params or `params_schema_version` (`-32008`).
    pub const IDEMPOTENCY_CONFLICT: Self = Self(-32008);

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

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "integer",
            "format": "int32",
            "minimum": i32::MIN,
            "maximum": i32::MAX,
            "description": "JSON-RPC 2.0 standard or Guanxi domain error code (signed 32-bit integer)."
        })
    }
}
