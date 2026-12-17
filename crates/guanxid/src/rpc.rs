//! JSON-RPC 2.0 NDJSON frame dispatcher for `guanxid --mock` (`Contract v0.9.0`, all 21 methods).
//!
//! Performs primary parsing into [`serde_json::Value`] so structural errors map cleanly to
//! `-32600 INVALID_REQUEST` (not `-32700 PARSE_ERROR`) and `"id"` key presence (Notification)
//! is strictly distinguished from explicit `"id": null` (JSON-RPC 2.0 §4.1).

use std::str::FromStr;

use guanxi_contract::agui::PanelActionCallback;
use guanxi_contract::capability::CapabilityInvocation;
use guanxi_contract::governor::PauseCommand;
use guanxi_contract::memory_otel::MemoryEntry;
use guanxi_contract::mesh_ops::PeerRevokeCommand;
use guanxi_contract::policy::ActionEnvelope;
use guanxi_contract::ports::{
    AgUiPort, CapabilityPort, GovernorPort, MemoryPort, MeshOpsPort, PolicyPort, PortError,
    TaskHandoffPort, VaultPort,
};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, ConfirmT2Request, MemoryQueryRequest, MintSubgrantParams,
    PollEventsRequest, RpcErrorCode, RpcErrorObject, RpcId, RpcMethod, RpcRequestId, RpcResponse,
    ShutdownAck, ShutdownRequest, TaskIdParams, JSONRPC_VERSION,
};
use guanxi_contract::task_handoff::{TaskJournalEntry, TaskSpec};
use guanxi_contract::vault_ipc::{
    DataSensitivityClass, VaultMode, VaultRef, VaultResolveRequest,
};

use crate::engine::MockEngine;

/// Outcome of dispatching a single NDJSON JSON-RPC 2.0 frame.
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchOutcome {
    /// Wire response to emit (`None` strictly for valid notifications without `"id"` key).
    pub response: Option<RpcResponse>,
    /// `true` when a valid `system.shutdown` call requested graceful daemon termination.
    pub shutdown_requested: bool,
}

impl DispatchOutcome {
    fn error(id: Option<RpcId>, code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            response: Some(RpcResponse::err(
                id,
                RpcErrorObject {
                    code,
                    message: message.into(),
                    data: None,
                },
            )),
            shutdown_requested: false,
        }
    }
}

/// Dispatches one raw NDJSON frame (with optional trailing `\n` / `\r\n`) against `engine`.
pub fn dispatch_frame(engine: &MockEngine, raw_frame: &[u8]) -> DispatchOutcome {
    let line = strip_crlf(raw_frame);

    let text = match std::str::from_utf8(line) {
        Ok(s) => s,
        Err(_) => {
            return DispatchOutcome::error(
                None,
                RpcErrorCode::PARSE_ERROR,
                "invalid UTF-8 sequence in JSON-RPC frame",
            );
        }
    };

    if text.trim().is_empty() {
        return DispatchOutcome::error(
            None,
            RpcErrorCode::PARSE_ERROR,
            "empty JSON-RPC frame",
        );
    }

    let value: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            return DispatchOutcome::error(
                None,
                RpcErrorCode::PARSE_ERROR,
                format!("JSON parse error: {err}"),
            );
        }
    };

    dispatch_value(engine, value)
}

/// Dispatches an already-parsed [`serde_json::Value`] according to JSON-RPC 2.0 rules.
pub fn dispatch_value(engine: &MockEngine, value: serde_json::Value) -> DispatchOutcome {
    let serde_json::Value::Object(mut obj) = value else {
        return DispatchOutcome::error(
            None,
            RpcErrorCode::INVALID_REQUEST,
            "JSON-RPC request must be a JSON object (batch arrays and primitives are rejected)",
        );
    };

    // Inspect `"id"` key BEFORE mapping to Option<RpcId> so Missing != Null.
    let req_id = match obj.remove("id") {
        None => RpcRequestId::Missing,
        Some(serde_json::Value::Null) => RpcRequestId::Null,
        Some(serde_json::Value::String(s)) => RpcRequestId::Value(RpcId::String(s)),
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(u) => RpcRequestId::Value(RpcId::Number(u)),
            None => {
                return DispatchOutcome::error(
                    None,
                    RpcErrorCode::INVALID_REQUEST,
                    "invalid JSON-RPC `id`: numeric id must be a non-negative integer (u64)",
                );
            }
        },
        Some(_) => {
            return DispatchOutcome::error(
                None,
                RpcErrorCode::INVALID_REQUEST,
                "invalid JSON-RPC `id`: must be a string, non-negative integer, or null",
            );
        }
    };

    // Validate `jsonrpc == "2.0"`. Errors -32600 are NEVER suppressed as notifications.
    match obj.remove("jsonrpc") {
        Some(serde_json::Value::String(ver)) if ver == JSONRPC_VERSION => {}
        _ => {
            return DispatchOutcome::error(
                req_id.as_response_id(),
                RpcErrorCode::INVALID_REQUEST,
                "invalid or missing `jsonrpc` field: expected \"2.0\"",
            );
        }
    }

    // Validate `method` is a non-empty trimmed string.
    let method_str = match obj.remove("method") {
        Some(serde_json::Value::String(m)) if !m.is_empty() && m.trim() == m => m,
        _ => {
            return DispatchOutcome::error(
                req_id.as_response_id(),
                RpcErrorCode::INVALID_REQUEST,
                "invalid or missing `method` field: expected non-empty trimmed string",
            );
        }
    };

    let params = obj.remove("params");
    let is_notification = req_id.is_missing();

    let Ok(method) = RpcMethod::from_str(&method_str) else {
        if is_notification {
            return DispatchOutcome {
                response: None,
                shutdown_requested: false,
            };
        }
        return DispatchOutcome::error(
            req_id.as_response_id(),
            RpcErrorCode::METHOD_NOT_FOUND,
            format!("method '{method_str}' not found"),
        );
    };

    let (result, shutdown_requested) = invoke_method(engine, method, params);

    if is_notification {
        return DispatchOutcome {
            response: None,
            shutdown_requested,
        };
    }

    let response = match result {
        Ok(val) => RpcResponse::ok(req_id.as_response_id(), val),
        Err(port_err) => RpcResponse::err(req_id.as_response_id(), port_err.into()),
    };

    DispatchOutcome {
        response: Some(response),
        shutdown_requested,
    }
}

macro_rules! parse_defaultable {
    ($ty:ty, $params:expr) => {
        match $params {
            None | Some(serde_json::Value::Null) => Ok(<$ty as Default>::default()),
            Some(val) => serde_json::from_value::<$ty>(val).map_err(|e| {
                PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    format!("invalid params: {e}"),
                )
            }),
        }
    };
}

macro_rules! parse_required {
    ($ty:ty, $params:expr) => {
        match $params {
            None => Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "missing required `params` object",
            )),
            Some(serde_json::Value::Null) => Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "missing required `params` object (got null)",
            )),
            Some(val) => serde_json::from_value::<$ty>(val).map_err(|e| {
                PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    format!("invalid params: {e}"),
                )
            }),
        }
    };
}

macro_rules! parse_optional_field {
    ($ty:ty, $map:expr, $key:expr) => {
        match $map.remove($key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => serde_json::from_value::<$ty>(v).map(Some).map_err(|e| {
                PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    format!("invalid `{}`: {e}", $key),
                )
            }),
        }
    };
}

macro_rules! to_json_value {
    ($val:expr) => {
        serde_json::to_value($val).map_err(|e| {
            PortError::new(
                RpcErrorCode::INTERNAL_ERROR,
                format!("failed to serialize RPC response: {e}"),
            )
        })
    };
}

fn invoke_method(
    engine: &MockEngine,
    method: RpcMethod,
    params: Option<serde_json::Value>,
) -> (Result<serde_json::Value, PortError>, bool) {
    match method {
        RpcMethod::SystemHealth => {
            if let Err(e) = expect_no_params(params) {
                return (Err(e), false);
            }
            (engine.system_health().and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::SystemVersion => {
            if let Err(e) = expect_no_params(params) {
                return (Err(e), false);
            }
            (to_json_value!(engine.system_version()), false)
        }
        RpcMethod::SystemShutdown => {
            let _req = match parse_defaultable!(ShutdownRequest, params) {
                Ok(r) => r,
                Err(e) => return (Err(e), false),
            };
            (to_json_value!(ShutdownAck { shutting_down: true }), true)
        }
        RpcMethod::PolicyEvaluate => {
            let env = match parse_required!(ActionEnvelope, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (engine.evaluate(&env).and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::PolicyMintSubgrant => {
            let req = match parse_required!(MintSubgrantParams, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.mint_subgrant(&req).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::VaultResolveRef => {
            let req = match parse_vault_resolve_params(params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.resolve_ref(&req).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::TaskCreate => {
            let spec = match parse_required!(TaskSpec, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.create_task(spec).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::TaskAppendJournal => {
            let entry = match parse_required!(TaskJournalEntry, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine
                    .append_journal(entry)
                    .and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::TaskGetHandoff => {
            let req = match parse_required!(TaskIdParams, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine
                    .get_handoff(&req.task_id)
                    .and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::TaskAcquireLease => {
            let req = match parse_required!(AcquireLeaseRequest, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.acquire_lease(&req).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::MemoryPut => {
            let entry = match parse_required!(MemoryEntry, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (engine.put(entry).and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::MemoryQueryPrompt => {
            let req = match parse_required!(MemoryQueryRequest, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.query_prompt(&req).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::MemoryConfirmT2 => {
            let req = match parse_required!(ConfirmT2Request, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.confirm_t2(&req).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::GovernorPauseAll => {
            let cmd = match parse_required!(PauseCommand, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.pause_all(&cmd).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::GovernorResume => {
            if let Err(e) = expect_no_params(params) {
                return (Err(e), false);
            }
            (engine.resume().and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::GovernorSnapshot => {
            if let Err(e) = expect_no_params(params) {
                return (Err(e), false);
            }
            (engine.snapshot().and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::CapabilityList => {
            if let Err(e) = expect_no_params(params) {
                return (Err(e), false);
            }
            (engine.list().and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::CapabilityInvoke => {
            let inv = match parse_required!(CapabilityInvocation, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (engine.invoke(&inv).and_then(|v| to_json_value!(v)), false)
        }
        RpcMethod::MeshRevokePeer => {
            let cmd = match parse_required!(PeerRevokeCommand, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.revoke_peer(&cmd).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::AgUiPollEvents => {
            let req = match parse_defaultable!(PollEventsRequest, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine.poll_events(&req).and_then(|v| to_json_value!(v)),
                false,
            )
        }
        RpcMethod::AgUiSubmitPanelAction => {
            let cb = match parse_required!(PanelActionCallback, params) {
                Ok(v) => v,
                Err(e) => return (Err(e), false),
            };
            (
                engine
                    .submit_panel_action(&cb)
                    .and_then(|v| to_json_value!(v)),
                false,
            )
        }
    }
}

fn strip_crlf(raw: &[u8]) -> &[u8] {
    let without_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn expect_no_params(params: Option<serde_json::Value>) -> Result<(), PortError> {
    match params {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::Object(map)) if map.is_empty() => Ok(()),
        Some(_) => Err(PortError::new(
            RpcErrorCode::INVALID_PARAMS,
            "method takes no parameters (expected omitted, null, or {})",
        )),
    }
}

/// Parses `vault.resolve_ref` parameters while preserving the exact error distinction:
/// - Structural/type errors (`params` not an object, missing/non-string `vault_ref`, missing or
///   invalid `requested_mode`, wrong types on optional fields) -> `-32602 INVALID_PARAMS`;
/// - String `vault_ref` failing `VaultRef::parse` (`vault://...`) -> `-32004 INVALID_VAULT_REF`.
fn parse_vault_resolve_params(
    params: Option<serde_json::Value>,
) -> Result<VaultResolveRequest, PortError> {
    let Some(serde_json::Value::Object(mut map)) = params else {
        return Err(PortError::new(
            RpcErrorCode::INVALID_PARAMS,
            "vault.resolve_ref requires a JSON object `params`",
        ));
    };

    let raw_vault_ref = match map.remove("vault_ref") {
        Some(serde_json::Value::String(s)) => s,
        _ => {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "missing or non-string `vault_ref` field",
            ));
        }
    };

    let requested_mode_val = map.remove("requested_mode").ok_or_else(|| {
        PortError::new(
            RpcErrorCode::INVALID_PARAMS,
            "missing required `requested_mode` field",
        )
    })?;
    let requested_mode: VaultMode = serde_json::from_value(requested_mode_val).map_err(|e| {
        PortError::new(
            RpcErrorCode::INVALID_PARAMS,
            format!("invalid `requested_mode`: {e}"),
        )
    })?;

    let target_host = parse_optional_field!(String, map, "target_host")?;
    let target_origin = parse_optional_field!(String, map, "target_origin")?;
    let sensitivity_class = parse_optional_field!(DataSensitivityClass, map, "sensitivity_class")?;

    let vault_ref = VaultRef::parse(&raw_vault_ref)
        .map_err(|e| PortError::new(RpcErrorCode::INVALID_VAULT_REF, e.to_string()))?;

    Ok(VaultResolveRequest {
        vault_ref,
        requested_mode,
        target_host,
        target_origin,
        sensitivity_class,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::MockServerConfig;

    fn new_engine() -> MockEngine {
        MockEngine::new(MockServerConfig::default())
    }

    #[test]
    fn explicit_null_id_vs_missing_id_notification_and_non_integer_ids() {
        let engine = new_engine();

        // 1. Explicit `"id": null` is NOT a notification -> MUST reply with `"id": null`.
        let out_null = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":null,"method":"system.health"}"#,
        );
        let resp = out_null.response.expect("explicit null id must receive reply");
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v.get("id"), Some(&serde_json::Value::Null));
        assert_eq!(v["result"]["mock_mode"], true);

        // 2. Notification without `"id"` key -> MUST NOT reply (even on unknown method or error).
        let out_notif = dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"system.health"}"#);
        assert!(out_notif.response.is_none());
        assert!(!out_notif.shutdown_requested);

        let out_notif_unknown =
            dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"does.not.exist"}"#);
        assert!(out_notif_unknown.response.is_none());

        let out_notif_bad_params =
            dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"task.create","params":{}}"#);
        assert!(out_notif_bad_params.response.is_none());

        // 3. Shutdown notification triggers shutdown_requested without replying.
        let out_notif_shutdown =
            dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"system.shutdown"}"#);
        assert!(out_notif_shutdown.response.is_none());
        assert!(out_notif_shutdown.shutdown_requested);

        // 4. Non-integer, negative, bool, array, object ids -> -32600 with "id": null.
        for raw in [
            br#"{"jsonrpc":"2.0","id":1.5,"method":"system.health"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":1.0,"method":"system.health"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":-1,"method":"system.health"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":true,"method":"system.health"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":[],"method":"system.health"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":{},"method":"system.health"}"#.as_slice(),
        ] {
            let out = dispatch_frame(&engine, raw);
            let resp = out.response.expect("-32600 must always reply");
            match resp {
                RpcResponse::Err(e) => {
                    assert_eq!(e.id, None);
                    assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
                }
                other => panic!("expected Err(-32600), got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_invalid_batch_utf8_crlf_and_unknown_method_preserve_semantics() {
        let engine = new_engine();

        // Empty / whitespace / invalid UTF-8 / malformed JSON -> -32700 with id: null.
        for bad in [
            b"\n".as_slice(),
            b"   \r\n".as_slice(),
            b"{broken".as_slice(),
            &[0xff, 0xfe, b'\n'],
        ] {
            let out = dispatch_frame(&engine, bad);
            match out.response.expect("parse error must reply") {
                RpcResponse::Err(e) => {
                    assert_eq!(e.id, None);
                    assert_eq!(e.error.code, RpcErrorCode::PARSE_ERROR);
                }
                other => panic!("expected Err(-32700), got {other:?}"),
            }
        }

        // Batch array and non-objects -> -32600 with id: null.
        for bad in [b"[]\n".as_slice(), b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}]".as_slice(), b"42".as_slice(), b"null".as_slice()] {
            let out = dispatch_frame(&engine, bad);
            match out.response.expect("invalid request must reply") {
                RpcResponse::Err(e) => {
                    assert_eq!(e.id, None);
                    assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
                }
                other => panic!("expected Err(-32600), got {other:?}"),
            }
        }

        // Wrong jsonrpc version keeps valid id and replies -32600.
        let out = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"1.0","id":"keep-me","method":"system.health"}"#,
        );
        match out.response.unwrap() {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::String("keep-me".to_owned())));
                assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
            }
            other => panic!("expected Err(-32600), got {other:?}"),
        }

        // Unknown method preserves string id and replies -32601.
        let out = dispatch_frame(
            &engine,
            b"{\"jsonrpc\":\"2.0\",\"id\":\"req-404\",\"method\":\"future.v2\"}\r\n",
        );
        match out.response.unwrap() {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::String("req-404".to_owned())));
                assert_eq!(e.error.code, RpcErrorCode::METHOD_NOT_FOUND);
            }
            other => panic!("expected Err(-32601), got {other:?}"),
        }
    }

    #[test]
    fn vault_resolve_ref_distinguishes_invalid_vault_ref_from_invalid_params() {
        let engine = new_engine();

        // Bad vault:// URI with valid structure -> -32004 INVALID_VAULT_REF.
        let out_bad_uri = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":10,"method":"vault.resolve_ref","params":{"vault_ref":"http://evil/key","requested_mode":"reverse_proxy_oauth2"}}"#,
        );
        match out_bad_uri.response.unwrap() {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::Number(10)));
                assert_eq!(e.error.code, RpcErrorCode::INVALID_VAULT_REF);
            }
            other => panic!("expected Err(-32004), got {other:?}"),
        }

        // Invalid requested_mode -> -32602 INVALID_PARAMS.
        let out_bad_mode = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":11,"method":"vault.resolve_ref","params":{"vault_ref":"http://evil/key","requested_mode":"invalid_mode"}}"#,
        );
        match out_bad_mode.response.unwrap() {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::Number(11)));
                assert_eq!(e.error.code, RpcErrorCode::INVALID_PARAMS);
            }
            other => panic!("expected Err(-32602), got {other:?}"),
        }

        // Non-string vault_ref -> -32602 INVALID_PARAMS.
        let out_non_str = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":12,"method":"vault.resolve_ref","params":{"vault_ref":123,"requested_mode":"reverse_proxy_oauth2"}}"#,
        );
        match out_non_str.response.unwrap() {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::Number(12)));
                assert_eq!(e.error.code, RpcErrorCode::INVALID_PARAMS);
            }
            other => panic!("expected Err(-32602), got {other:?}"),
        }
    }

    #[test]
    fn no_param_and_defaultable_methods_accept_omitted_null_and_empty_object() {
        let engine = new_engine();
        for method in [
            "system.health",
            "system.version",
            "governor.resume",
            "governor.snapshot",
            "capability.list",
            "agui.poll_events",
        ] {
            for params_frag in ["", r#","params":null"#, r#","params":{}"#] {
                let raw = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"{params_frag}}}"#
                );
                let out = dispatch_frame(&engine, raw.as_bytes());
                assert!(
                    matches!(out.response, Some(RpcResponse::Ok(_))),
                    "expected Ok for {method} with {params_frag:?}, got {:?}",
                    out.response
                );
            }
        }

        // Unexpected non-empty params on strictly no-param method -> -32602.
        let out = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":2,"method":"system.health","params":{"extra":1}}"#,
        );
        match out.response.unwrap() {
            RpcResponse::Err(e) => assert_eq!(e.error.code, RpcErrorCode::INVALID_PARAMS),
            other => panic!("expected Err(-32602), got {other:?}"),
        }
    }
}
