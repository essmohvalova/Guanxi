//! Duplicate-key-rejecting JSON-RPC 2.0 request/response envelopes and redacted error carriers.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use super::{RpcErrorCode, RpcId, RpcMethod, RpcRequestId, JSONRPC_VERSION};
use crate::{UniqueJsonValue, REDACTED_DEBUG};

/// Deserializes a JSON object strictly via `deserialize_map` (rejecting positional arrays) while
/// rejecting duplicate keys at any nesting depth.
pub(super) fn deserialize_strict_unique_map<'de, D>(
    deserializer: D,
) -> Result<serde_json::Map<String, serde_json::Value>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StrictUniqueMapVisitor;

    impl<'de> Visitor<'de> for StrictUniqueMapVisitor {
        type Value = serde_json::Map<String, serde_json::Value>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object without duplicate keys")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut map = serde_json::Map::new();
            while let Some(key) = access.next_key::<String>()? {
                if map.contains_key(&key) {
                    return Err(de::Error::custom("duplicate JSON object key"));
                }
                let value = access.next_value::<UniqueJsonValue>()?;
                map.insert(key, value.0);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(StrictUniqueMapVisitor)
}

/// JSON-RPC 2.0 error payload object (§5.1).
///
/// Callers must never place raw secrets or PAN/CVV inputs in `data`; only structured diagnostic
/// metadata (such as `{"current_epoch": 3}`) belongs there. Because wire `error.message` and
/// `error.data` may come from untrusted peers, the custom `Debug` implementation redacts both.
/// `Deserialize` strictly requires a JSON object without duplicate keys (rejecting arrays such as
/// `[-32002, "paused", null]`).
#[derive(Clone, PartialEq, Serialize, JsonSchema)]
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
            .field("message", &REDACTED_DEBUG)
            .field("data", &self.data.as_ref().map(|_| REDACTED_DEBUG))
            .finish()
    }
}

impl<'de> Deserialize<'de> for RpcErrorObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut map = deserialize_strict_unique_map(deserializer)?;
        let code_val = map
            .remove("code")
            .ok_or_else(|| de::Error::custom("missing field `code` in RpcErrorObject"))?;
        let code: RpcErrorCode = serde_json::from_value(code_val)
            .map_err(|_| de::Error::custom("invalid field `code` in RpcErrorObject"))?;
        let message = match map.remove("message") {
            Some(serde_json::Value::String(s)) => s,
            Some(_) => {
                return Err(de::Error::custom(
                    "invalid field `message` in RpcErrorObject",
                ));
            }
            None => {
                return Err(de::Error::custom(
                    "missing field `message` in RpcErrorObject",
                ));
            }
        };
        let data = match map.remove("data") {
            None | Some(serde_json::Value::Null) => None,
            Some(val) => Some(val),
        };
        Ok(Self {
            code,
            message,
            data,
        })
    }
}

/// Validation error returned by `RpcRequest::validate`.
///
/// The custom `Debug` implementation redacts `InvalidJsonRpcVersion` payloads so untrusted
/// wire values never leak into diagnostic logs or panic output.
#[derive(Clone, PartialEq, Eq)]
pub enum RpcValidationError {
    InvalidJsonRpcVersion(String),
    EmptyMethod,
    InvalidMethod,
    InvalidParamsType,
}

impl fmt::Debug for RpcValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJsonRpcVersion(_) => f
                .debug_tuple("InvalidJsonRpcVersion")
                .field(&REDACTED_DEBUG)
                .finish(),
            Self::EmptyMethod => f.write_str("EmptyMethod"),
            Self::InvalidMethod => f.write_str("InvalidMethod"),
            Self::InvalidParamsType => f.write_str("InvalidParamsType"),
        }
    }
}

impl fmt::Display for RpcValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJsonRpcVersion(_) => {
                f.write_str("invalid jsonrpc version: expected \"2.0\"")
            }
            Self::EmptyMethod => f.write_str("rpc request method must be non-empty and trimmed"),
            Self::InvalidMethod => {
                f.write_str("rpc request method must not contain control characters or whitespace")
            }
            Self::InvalidParamsType => {
                f.write_str("rpc request params must be a JSON object or array")
            }
        }
    }
}

impl std::error::Error for RpcValidationError {}

pub(super) fn jsonrpc_v2_const_schema(_generator: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({
        "type": "string",
        "const": JSONRPC_VERSION
    })
}

pub(super) fn nullable_rpc_id_schema(generator: &mut SchemaGenerator) -> Schema {
    Option::<RpcId>::json_schema(generator)
}

/// JSON-RPC 2.0 request envelope.
///
/// - `jsonrpc` carries `"const": "2.0"` in the generated JSON Schema for valid wire requests,
///   while `Deserialize` intentionally accepts arbitrary strings so dispatchers can inspect `id`
///   and reject invalid versions via `validate()` with `-32600 INVALID_REQUEST`.
/// - `method` is intentionally a `String` (not a closed enum) so unknown future methods preserve
///   `id` during parsing and can receive a standard `-32601 METHOD_NOT_FOUND` response.
/// - `id` uses `RpcRequestId` so missing `"id"` (Notification, no response) and explicit
///   `"id": null` (Request requiring a response with `"id": null`) remain distinct across parse
///   and serialization.
/// - On the wire, `"params": null` deserializes to `None`, which remains an intentional v0.9
///   relaxation for the 6 no-param/defaultable methods (`system.health`, `system.version`,
///   `governor.resume`, `governor.snapshot`, `capability.list`, `agui.poll_events`, plus
///   `system.shutdown`). Explicit `Some(v)` in `validate()` must be a JSON object or array.
/// - The custom `Debug` implementation redacts `params` so raw untrusted arguments never leak
///   into diagnostic logs or panic output.
#[derive(Clone, PartialEq, Serialize, JsonSchema)]
pub struct RpcRequest {
    #[schemars(schema_with = "jsonrpc_v2_const_schema")]
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "RpcRequestId::is_missing")]
    pub id: RpcRequestId,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl<'de> Deserialize<'de> for RpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut map = deserialize_strict_unique_map(deserializer)?;
        let jsonrpc = match map.remove("jsonrpc") {
            Some(serde_json::Value::String(s)) => s,
            Some(_) => {
                return Err(de::Error::custom("invalid field `jsonrpc` in RpcRequest"));
            }
            None => {
                return Err(de::Error::custom("missing field `jsonrpc` in RpcRequest"));
            }
        };
        let id = match map.remove("id") {
            None => RpcRequestId::Missing,
            Some(serde_json::Value::Null) => RpcRequestId::Null,
            Some(val) => {
                let rpc_id: RpcId = serde_json::from_value(val)
                    .map_err(|_| de::Error::custom("invalid field `id` in RpcRequest"))?;
                RpcRequestId::Value(rpc_id)
            }
        };
        let method = match map.remove("method") {
            Some(serde_json::Value::String(s)) => s,
            Some(_) => {
                return Err(de::Error::custom("invalid field `method` in RpcRequest"));
            }
            None => {
                return Err(de::Error::custom("missing field `method` in RpcRequest"));
            }
        };
        // Preserve v0.9 relaxation: wire `"params": null` deserializes to `None`.
        let params = match map.remove("params") {
            None | Some(serde_json::Value::Null) => None,
            Some(val) => Some(val),
        };
        Ok(Self {
            jsonrpc,
            id,
            method,
            params,
        })
    }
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
    /// Builds a JSON-RPC 2.0 request for a known `RpcMethod`.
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

    /// Parses `self.method` into a known v0.9 `RpcMethod`, returning `None` for unknown methods.
    pub fn known_method(&self) -> Option<RpcMethod> {
        RpcMethod::from_str(&self.method).ok()
    }

    /// Validates `jsonrpc == "2.0"`, non-empty trimmed `method` free of control characters and
    /// interior ASCII whitespace, and structured `params` (object or array when `Some`).
    ///
    /// Wire `"params": null` deserializes to `None` and remains accepted on the 6
    /// no-param/defaultable v0.9 methods (plus `system.shutdown`).
    pub fn validate(&self) -> Result<(), RpcValidationError> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err(RpcValidationError::InvalidJsonRpcVersion(
                self.jsonrpc.clone(),
            ));
        }
        if self.method.is_empty() || self.method.trim() != self.method {
            return Err(RpcValidationError::EmptyMethod);
        }
        if self
            .method
            .chars()
            .any(|ch| ch.is_control() || ch.is_ascii_whitespace())
        {
            return Err(RpcValidationError::InvalidMethod);
        }
        if let Some(ref params) = self.params {
            if !matches!(
                params,
                serde_json::Value::Object(_) | serde_json::Value::Array(_)
            ) {
                return Err(RpcValidationError::InvalidParamsType);
            }
        }
        Ok(())
    }
}

/// JSON-RPC 2.0 success response (`"jsonrpc": "2.0"`, `"id"` always present and required in JSON
/// Schema, `"result"` required without default).
///
/// The custom `Debug` implementation redacts `result` so raw tool/memory outputs never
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
        let map = deserialize_strict_unique_map(deserializer)?;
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
        let map = deserialize_strict_unique_map(deserializer)?;
        parse_error_from_map(map).map_err(de::Error::custom)
    }
}

fn take_validated_jsonrpc_and_id(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(String, Option<RpcId>), String> {
    let jsonrpc = match map.remove("jsonrpc") {
        Some(serde_json::Value::String(v)) if v == JSONRPC_VERSION => v,
        Some(_) => {
            return Err("invalid jsonrpc version in RpcResponse: expected \"2.0\"".into());
        }
        None => return Err("missing field `jsonrpc`".into()),
    };
    let id_val = map
        .remove("id")
        .ok_or_else(|| "missing field `id`".to_string())?;
    let id: Option<RpcId> =
        serde_json::from_value(id_val).map_err(|_| "invalid field `id`".to_string())?;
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
        serde_json::from_value(err_val).map_err(|_| "invalid field `error`".to_string())?;
    Ok(RpcErrorResponse { jsonrpc, id, error })
}

/// JSON-RPC 2.0 response envelope enforcing strict XOR (`result ^ error`, §5) and rejecting
/// duplicate object keys in both Rust deserialization and the generated Draft 2020-12 JSON
/// Schema (via `oneOf` branches forbidding the opposite sibling key with boolean schema `false`
/// — zero `"not"`, full `N-1` forward compatibility).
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
        let map = deserialize_strict_unique_map(deserializer)?;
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
            "description": "JSON-RPC 2.0 response envelope enforcing strict XOR between result and error.",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_debug_and_display_redact_untrusted_payloads_and_messages() {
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

        let serialized = serde_json::to_string(&req).unwrap();
        assert!(serialized.contains(canary));
        assert_eq!(
            serde_json::from_str::<RpcRequest>(&serialized).unwrap(),
            req
        );

        let ok_resp = RpcResponse::ok(
            Some(RpcId::Number(1)),
            serde_json::json!({"secret_output": canary}),
        );
        assert!(!format!("{ok_resp:?}").contains(canary));
        assert!(!format!("{ok_resp:#?}").contains(canary));
        assert!(format!("{ok_resp:?}").contains("<redacted>"));
        assert!(serde_json::to_string(&ok_resp).unwrap().contains(canary));

        let msg_canary = "MSG_PAN_CANARY_4111_1111";
        let err_resp = RpcResponse::err(
            Some(RpcId::Number(2)),
            RpcErrorObject {
                code: RpcErrorCode::INTERNAL_ERROR,
                message: msg_canary.into(),
                data: Some(serde_json::json!({"leaked": canary})),
            },
        );
        let err_dbg = format!("{err_resp:?}");
        assert!(!err_dbg.contains(canary));
        assert!(!err_dbg.contains(msg_canary));
        assert!(!format!("{err_resp:#?}").contains(msg_canary));
        assert!(err_dbg.contains("<redacted>"));
        let err_json = serde_json::to_string(&err_resp).unwrap();
        assert!(err_json.contains(canary));
        assert!(err_json.contains(msg_canary));

        // Oversized untrusted jsonrpc version must never be echoed in Display, Debug, or Deserialize error
        let huge_ver = "V".repeat(10_000);
        let bad_ver_err = RpcRequest {
            jsonrpc: huge_ver.clone(),
            id: RpcRequestId::Value(RpcId::Number(1)),
            method: "system.health".into(),
            params: None,
        }
        .validate()
        .unwrap_err();
        assert!(!bad_ver_err.to_string().contains(&huge_ver));
        assert!(!format!("{bad_ver_err:?}").contains(&huge_ver));
        assert!(!format!("{bad_ver_err:#?}").contains(&huge_ver));
        assert!(format!("{bad_ver_err:?}").contains("<redacted>"));

        let bad_resp_err = serde_json::from_str::<RpcResponse>(&format!(
            r#"{{"jsonrpc":"{huge_ver}","id":1,"result":true}}"#
        ))
        .unwrap_err()
        .to_string();
        assert!(!bad_resp_err.contains(&huge_ver));
    }

    #[test]
    fn rpc_request_distinguishes_missing_null_and_value_id() {
        let notif_raw = r#"{"jsonrpc":"2.0","method":"system.health"}"#;
        let notif: RpcRequest = serde_json::from_str(notif_raw).unwrap();
        assert_eq!(notif.id, RpcRequestId::Missing);
        assert!(notif.is_notification());
        assert_eq!(notif.response_id(), None);
        assert!(serde_json::to_value(&notif).unwrap().get("id").is_none());

        let null_raw = r#"{"jsonrpc":"2.0","id":null,"method":"system.health"}"#;
        let null_req: RpcRequest = serde_json::from_str(null_raw).unwrap();
        assert_eq!(null_req.id, RpcRequestId::Null);
        assert!(!null_req.is_notification());
        assert_eq!(null_req.response_id(), None);
        assert_eq!(
            serde_json::to_value(&null_req).unwrap().get("id"),
            Some(&serde_json::Value::Null)
        );

        let num_raw = r#"{"jsonrpc":"2.0","id":42,"method":"system.health"}"#;
        let num_req: RpcRequest = serde_json::from_str(num_raw).unwrap();
        assert_eq!(num_req.id, RpcRequestId::Value(RpcId::Number(42)));
        assert!(!num_req.is_notification());
        assert_eq!(num_req.response_id(), Some(RpcId::Number(42)));
        assert_eq!(serde_json::to_value(&num_req).unwrap()["id"], 42);

        let bad_id = r#"{"jsonrpc":"2.0","id":1.5,"method":"system.health"}"#;
        assert!(serde_json::from_str::<RpcRequest>(bad_id).is_err());

        let built_notif = RpcRequest::notification(RpcMethod::SystemHealth, None);
        assert!(built_notif.is_notification());
        assert!(serde_json::to_value(&built_notif)
            .unwrap()
            .get("id")
            .is_none());
        assert!(serde_json::to_string(&RpcRequestId::Missing).is_err());
        assert_eq!(serde_json::to_string(&RpcRequestId::Null).unwrap(), "null");
        assert_eq!(
            serde_json::from_str::<RpcRequestId>("null").unwrap(),
            RpcRequestId::Null
        );

        // Unique top-level keys (including unknown keys) and unique nested keys in `params` (CR1-A-10)
        for dup_req in [
            r#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"system.health"}"#,
            r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"system.health"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"system.health","method":"system.version"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"system.health","params":{"a":1},"params":{"b":2}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"system.health","future":1,"future":2}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"policy.evaluate","params":{"a":1,"a":2}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"policy.evaluate","params":{"nested":{"k":1,"k":2}}}"#,
            r#"["2.0",1,"system.health",null]"#,
        ] {
            assert!(
                serde_json::from_str::<RpcRequest>(dup_req).is_err(),
                "expected duplicate/non-map rejection for RpcRequest {dup_req}"
            );
        }
        // Unique unknown N-1 top-level fields remain ignored
        let n_minus_1: RpcRequest = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":5,"method":"system.health","params":null,"future_meta":"ok"}"#,
        )
        .unwrap();
        assert_eq!(n_minus_1.id, RpcRequestId::Value(RpcId::Number(5)));
        assert!(n_minus_1.params.is_none());
    }

    #[test]
    fn rpc_request_validate_rejects_primitives_controls_and_whitespace() {
        let raw = r#"{"jsonrpc":"2.0","id":"req-99","method":"future.v2_method","params":{"x":1}}"#;
        let req: RpcRequest = serde_json::from_str(raw).unwrap();
        assert!(req.validate().is_ok());
        assert_eq!(req.known_method(), None);

        // Wire `"params": null` deserializes to None and remains accepted for no-param/defaultable methods
        let null_params: RpcRequest = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"system.health","params":null}"#,
        )
        .unwrap();
        assert!(null_params.params.is_none());
        assert!(null_params.validate().is_ok());

        for bad_method in ["", " system.health ", "sys\ntem", "sys\0tem", "a b", "a\tb"] {
            let r = RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcRequestId::Value(RpcId::Number(1)),
                method: bad_method.into(),
                params: None,
            };
            assert!(
                matches!(
                    r.validate(),
                    Err(RpcValidationError::EmptyMethod | RpcValidationError::InvalidMethod)
                ),
                "expected rejection for method {bad_method:?}"
            );
        }

        for bad_params in [
            serde_json::json!(123),
            serde_json::json!("x"),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            let r = RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcRequestId::Value(RpcId::Number(1)),
                method: "system.health".into(),
                params: Some(bad_params.clone()),
            };
            assert_eq!(
                r.validate(),
                Err(RpcValidationError::InvalidParamsType),
                "expected rejection for params {bad_params:?}"
            );
        }
    }

    #[test]
    fn rpc_response_enforces_strict_xor_map_only_and_unique_keys() {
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
        assert_eq!(
            serde_json::from_str::<RpcResponse>(&json).unwrap(),
            err_resp
        );

        let ok_null = r#"{"jsonrpc":"2.0","id":7,"result":null}"#;
        assert!(matches!(
            serde_json::from_str::<RpcResponse>(ok_null).unwrap(),
            RpcResponse::Ok(r) if r.result.is_null()
        ));

        for bad in [
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32603,"message":"boom"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","result":{"ok":true}}"#,
            r#"{"jsonrpc":"1.0","id":1,"result":true}"#,
            r#"[]"#,
            // Positional array for RpcErrorObject MUST fail
            r#"{"jsonrpc":"2.0","id":1,"error":[-32002,"paused",null]}"#,
            // Duplicate keys MUST fail at top level and nested
            r#"{"jsonrpc":"2.0","id":1,"result":{"ok":false},"result":{"ok":true}}"#,
            r#"{"jsonrpc":"2.0","id":1,"id":2,"result":{"ok":true}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"a":1,"a":2}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"code":-32002,"message":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"x","data":{"a":1,"a":2}}}"#,
        ] {
            assert!(
                serde_json::from_str::<RpcResponse>(bad).is_err(),
                "expected rejection for RpcResponse {bad}"
            );
        }

        // Direct RpcErrorObject rejects positional arrays and duplicate keys
        assert!(serde_json::from_str::<RpcErrorObject>(r#"[-32002,"paused",null]"#).is_err());
        assert!(serde_json::from_str::<RpcErrorObject>(
            r#"{"code":-32001,"message":"a","message":"b"}"#
        )
        .is_err());
        // Direct RpcSuccessResponse / RpcErrorResponse reject missing id and duplicate keys
        assert!(
            serde_json::from_str::<RpcSuccessResponse>(r#"{"jsonrpc":"2.0","result":true}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<RpcSuccessResponse>(
            r#"{"jsonrpc":"2.0","id":1,"result":1,"result":2}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RpcErrorResponse>(
            r#"{"jsonrpc":"2.0","error":{"code":-32603,"message":"x"}}"#
        )
        .is_err());
        assert!(
            serde_json::from_str::<RpcErrorResponse>(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"x"},"error":{"code":-32603,"message":"y"}}"#
            )
            .is_err()
        );

        // N-1 unknown extra fields remain ignored
        let extra = r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true},"future_meta":"ignored"}"#;
        assert!(matches!(
            serde_json::from_str::<RpcResponse>(extra),
            Ok(RpcResponse::Ok(_))
        ));
    }
}
