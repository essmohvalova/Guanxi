//! JSON-RPC 2.0 NDJSON frame dispatcher for `guanxid --mock` (`Contract v0.9.0`, all 21 methods).
//!
//! Performs primary parsing into [`serde_json::Value`] so structural errors map cleanly to
//! `-32600 INVALID_REQUEST` (not `-32700 PARSE_ERROR`) and `"id"` key presence (Notification)
//! is strictly distinguished from explicit `"id": null` (JSON-RPC 2.0 §4.1).

use std::str::FromStr;

use guanxi_contract::agui::{AgUiEnvelope, PanelActionCallback};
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
    PollEventsRequest, PollEventsResponse, RpcErrorCode, RpcErrorObject, RpcId, RpcMethod,
    RpcRequestId, RpcResponse, ShutdownAck, ShutdownRequest, TaskIdParams, JSONRPC_VERSION,
    MAX_FRAME_BYTES,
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
            response: Some(fit_error_response(id, code, message.into(), None)),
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

    let resp_id = req_id.as_response_id();

    if method == RpcMethod::AgUiPollEvents {
        let parsed = match params {
            None | Some(serde_json::Value::Null) => Ok(PollEventsRequest::default()),
            Some(val) => serde_json::from_value::<PollEventsRequest>(val).map_err(|e| {
                PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    format!("invalid params: {e}"),
                )
            }),
        };
        let poll_res = parsed.and_then(|req| engine.poll_events(&req));
        if is_notification {
            return DispatchOutcome {
                response: None,
                shutdown_requested: false,
            };
        }
        let response = match poll_res {
            Ok(poll_resp) => fit_poll_events_response(resp_id, poll_resp),
            Err(port_err) => enforce_response_frame_limit(
                resp_id.clone(),
                method,
                RpcResponse::err(resp_id, port_err.into()),
            ),
        };
        return DispatchOutcome {
            response: Some(response),
            shutdown_requested: false,
        };
    }

    let (result, shutdown_requested) = invoke_method(engine, method, params);

    if is_notification {
        return DispatchOutcome {
            response: None,
            shutdown_requested,
        };
    }

    let response = match result {
        Ok(val) => RpcResponse::ok(resp_id.clone(), val),
        Err(port_err) => RpcResponse::err(resp_id.clone(), port_err.into()),
    };
    let bounded_response = enforce_response_frame_limit(resp_id, method, response);

    DispatchOutcome {
        response: Some(bounded_response),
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

fn serialized_wire_len(resp: &RpcResponse) -> Result<usize, serde_json::Error> {
    serde_json::to_vec(resp).map(|v| v.len().saturating_add(1))
}

/// Worst-case numeric JSON-RPC `id` (`u64::MAX` = 20 ASCII digits) reserved when checking
/// whether a newly enqueued AG-UI event fits inside `MAX_FRAME_BYTES`.
pub(crate) const MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK: RpcId = RpcId::Number(u64::MAX);

/// Computes the exact serialized NDJSON wire length (including JSON-RPC 2.0 wrapper, `id`,
/// `PollEventsResponse { events: [envelope], next_seq: envelope.seq }`, and trailing `\n`)
/// for delivering a single AG-UI event.
pub(crate) fn single_event_poll_wire_len(
    id: Option<RpcId>,
    envelope: &AgUiEnvelope,
) -> Result<usize, serde_json::Error> {
    let page = PollEventsResponse {
        events: vec![envelope.clone()],
        next_seq: envelope.seq,
    };
    let val = serde_json::to_value(&page)?;
    serialized_wire_len(&RpcResponse::ok(id, val))
}

fn decimal_digits(mut n: u64) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0usize;
    while n > 0 {
        digits += 1;
        n /= 10;
    }
    digits
}

fn compact_error_message(code: RpcErrorCode) -> &'static str {
    match code {
        RpcErrorCode::PARSE_ERROR => "parse error",
        RpcErrorCode::INVALID_REQUEST => "invalid request",
        RpcErrorCode::METHOD_NOT_FOUND => "method not found",
        RpcErrorCode::INVALID_PARAMS => "invalid params",
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED => "response exceeds MAX_FRAME_BYTES",
        _ => "error response exceeds MAX_FRAME_BYTES",
    }
}

fn fit_error_response(
    id: Option<RpcId>,
    code: RpcErrorCode,
    message: String,
    data: Option<serde_json::Value>,
) -> RpcResponse {
    let full = RpcResponse::err(
        id.clone(),
        RpcErrorObject {
            code,
            message,
            data,
        },
    );
    if serialized_wire_len(&full).is_ok_and(|len| len <= MAX_FRAME_BYTES) {
        return full;
    }

    let compact_msg = compact_error_message(code);
    if id.is_some() {
        let compact_with_id = RpcResponse::err(
            id,
            RpcErrorObject {
                code,
                message: compact_msg.to_owned(),
                data: None,
            },
        );
        if serialized_wire_len(&compact_with_id).is_ok_and(|len| len <= MAX_FRAME_BYTES) {
            return compact_with_id;
        }
    }

    RpcResponse::err(
        None,
        RpcErrorObject {
            code,
            message: compact_msg.to_owned(),
            data: None,
        },
    )
}

fn build_oversized_response_error(
    id: Option<RpcId>,
    method: RpcMethod,
    message: String,
) -> RpcResponse {
    fit_error_response(
        id,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
        message,
        Some(serde_json::json!({
            "max_frame_bytes": MAX_FRAME_BYTES,
            "method": method.as_str(),
        })),
    )
}

fn enforce_response_frame_limit(
    id: Option<RpcId>,
    method: RpcMethod,
    resp: RpcResponse,
) -> RpcResponse {
    match serialized_wire_len(&resp) {
        Ok(len) if len <= MAX_FRAME_BYTES => resp,
        Ok(_) => match resp {
            RpcResponse::Err(err) => fit_error_response(
                id,
                err.error.code,
                compact_error_message(err.error.code).to_owned(),
                None,
            ),
            RpcResponse::Ok(_) => build_oversized_response_error(
                id,
                method,
                format!(
                    "serialized RPC response for '{}' exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) limit",
                    method.as_str()
                ),
            ),
        },
        Err(_) => build_oversized_response_error(
            id,
            method,
            format!(
                "failed to serialize RPC response for '{}'",
                method.as_str()
            ),
        ),
    }
}

/// Paginates `agui.poll_events` by exact serialized wire frame size (`<= MAX_FRAME_BYTES`,
/// including JSON-RPC wrapper, `id`, and trailing `\n`), advancing `next_seq` only up to the
/// last event that fits. Returns an explicit `CAPACITY_LIMIT_EXCEEDED` error if even a single
/// event cannot fit inside `MAX_FRAME_BYTES`.
fn fit_poll_events_response(id: Option<RpcId>, poll_resp: PollEventsResponse) -> RpcResponse {
    if poll_resp.events.is_empty() {
        let resp = match serde_json::to_value(&poll_resp) {
            Ok(v) => RpcResponse::ok(id.clone(), v),
            Err(_) => {
                return build_oversized_response_error(
                    id,
                    RpcMethod::AgUiPollEvents,
                    "failed to serialize agui.poll_events response".into(),
                );
            }
        };
        return enforce_response_frame_limit(id, RpcMethod::AgUiPollEvents, resp);
    }

    let shell = PollEventsResponse {
        events: Vec::new(),
        next_seq: 0,
    };
    let shell_val = match serde_json::to_value(&shell) {
        Ok(v) => v,
        Err(_) => {
            return build_oversized_response_error(
                id,
                RpcMethod::AgUiPollEvents,
                "failed to serialize agui.poll_events response shell".into(),
            );
        }
    };
    let base_len_zero = match serialized_wire_len(&RpcResponse::ok(id.clone(), shell_val)) {
        Ok(len) => len,
        Err(_) => {
            return build_oversized_response_error(
                id,
                RpcMethod::AgUiPollEvents,
                "failed to measure agui.poll_events response shell".into(),
            );
        }
    };

    let mut kept: Vec<AgUiEnvelope> = Vec::new();
    let mut running_events_bytes = 0usize;
    for ev in poll_resp.events {
        let ev_len = match serde_json::to_vec(&ev) {
            Ok(bytes) => bytes.len(),
            Err(_) => {
                return build_oversized_response_error(
                    id,
                    RpcMethod::AgUiPollEvents,
                    "failed to serialize AG-UI event".into(),
                );
            }
        };
        let comma = usize::from(!kept.is_empty());
        let seq_extra_digits = decimal_digits(ev.seq).saturating_sub(1);
        let candidate_wire_len = base_len_zero
            .saturating_add(seq_extra_digits)
            .saturating_add(running_events_bytes)
            .saturating_add(comma)
            .saturating_add(ev_len);
        if candidate_wire_len <= MAX_FRAME_BYTES {
            running_events_bytes = running_events_bytes
                .saturating_add(comma)
                .saturating_add(ev_len);
            kept.push(ev);
        } else {
            break;
        }
    }

    loop {
        let Some(last_seq) = kept.last().map(|e| e.seq) else {
            return build_oversized_response_error(
                id,
                RpcMethod::AgUiPollEvents,
                format!(
                    "agui.poll_events single event exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) limit"
                ),
            );
        };
        let page = PollEventsResponse {
            events: kept.clone(),
            next_seq: last_seq,
        };
        let resp = match serde_json::to_value(&page) {
            Ok(v) => RpcResponse::ok(id.clone(), v),
            Err(_) => {
                return build_oversized_response_error(
                    id,
                    RpcMethod::AgUiPollEvents,
                    "failed to serialize agui.poll_events page".into(),
                );
            }
        };
        if serialized_wire_len(&resp).is_ok_and(|len| len <= MAX_FRAME_BYTES) {
            return resp;
        }
        kept.pop();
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

    #[test]
    fn oversized_memory_query_and_handoff_return_compact_rpc_error_preserving_id() {
        let engine = new_engine();
        let big = "a".repeat(550_000);

        for (idx, mem_id) in ["mem-big-1", "mem-big-2"].into_iter().enumerate() {
            let entry = MemoryEntry {
                memory_id: mem_id.to_owned(),
                tier: guanxi_contract::memory_otel::MemoryTier::T1,
                decay_class: guanxi_contract::memory_otel::MemoryDecayClass::Semantic,
                content: big.clone(),
                source_task_id: None,
                confidence: 0.9,
                created_at_ms: 100 + idx as u64,
                confirmed_by: None,
            };
            engine.put(entry).expect("memory.put 550k");
        }

        // Aggregated query with limit=2 exceeds 1 MiB -> compact CAPACITY_LIMIT_EXCEEDED error preserving id.
        let out_over = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":"q-over","method":"memory.query_prompt","params":{"query":"","limit":2}}"#,
        );
        let resp_over = out_over.response.expect("must return error response");
        let wire_len = serialized_wire_len(&resp_over).expect("serialize err");
        assert!(wire_len <= MAX_FRAME_BYTES);
        match resp_over {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::String("q-over".to_owned())));
                assert_eq!(e.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            }
            other => panic!("expected Err(CAPACITY_LIMIT_EXCEEDED), got {other:?}"),
        }

        // limit=1 still fits within MAX_FRAME_BYTES -> Ok with 1 entry.
        let out_one = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":"q-one","method":"memory.query_prompt","params":{"query":"","limit":1}}"#,
        );
        let resp_one = out_one.response.expect("must return ok response");
        assert!(serialized_wire_len(&resp_one).expect("serialize ok") <= MAX_FRAME_BYTES);
        match resp_one {
            RpcResponse::Ok(ok) => {
                let parsed: guanxi_contract::rpc::MemoryQueryResponse =
                    serde_json::from_value(ok.result).expect("decode query resp");
                assert_eq!(parsed.entries.len(), 1);
                assert_eq!(parsed.entries[0].content.len(), 550_000);
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // Oversized task.get_handoff returns compact RPC error without silent truncation.
        let task_id = guanxi_contract::task_handoff::TaskId::new("task-big-handoff").unwrap();
        engine
            .create_task(TaskSpec {
                task_id: task_id.clone(),
                parent_task_id: None,
                goal: "big handoff".into(),
                acceptance_criteria: vec!["ok".into()],
                budget: guanxi_contract::policy::BudgetEnvelope {
                    max_usd_micros: 1_000_000,
                    max_tokens: 100_000,
                    max_wall_time_ms: 60_000,
                    max_steps: 50,
                },
                locality: guanxi_contract::mesh_ops::TaskLocality::LocalBound,
                lease_scope: guanxi_contract::mesh_ops::LeaseScope::LocalSingleNode,
                constraints: vec![],
            })
            .expect("create_task");
        for step in 1..=2u64 {
            engine
                .append_journal(TaskJournalEntry {
                    entry_id: format!("entry-{step}"),
                    task_id: task_id.clone(),
                    step_index: step,
                    fencing_epoch: guanxi_contract::mesh_ops::FencingEpoch::new(1),
                    actor_role: guanxi_contract::task_handoff::ActorRole::Verifier,
                    summary: big.clone(),
                    artifacts: vec![],
                    verdict: Some(guanxi_contract::task_handoff::VerifierVerdict {
                        outcome: guanxi_contract::task_handoff::VerifierOutcome::Pass,
                        reason: "passed".into(),
                        checks_passed: vec!["c1".into()],
                        checks_failed: vec![],
                        evidence_refs: vec![],
                    }),
                    timestamp_ms: 1000 + step,
                })
                .expect("append_journal");
        }
        let out_handoff = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":77,"method":"task.get_handoff","params":{"task_id":"task-big-handoff"}}"#,
        );
        let resp_handoff = out_handoff.response.expect("must return error response");
        assert!(serialized_wire_len(&resp_handoff).expect("serialize") <= MAX_FRAME_BYTES);
        match resp_handoff {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::Number(77)));
                assert_eq!(e.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            }
            other => panic!("expected Err(CAPACITY_LIMIT_EXCEEDED), got {other:?}"),
        }
    }

    #[test]
    fn agui_poll_events_paginates_by_wire_bytes_and_errors_when_single_event_exceeds_limit() {
        let engine = new_engine();
        let baseline = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(100),
            })
            .expect("baseline poll");
        let big = "b".repeat(550_000);
        for (idx, mem_id) in ["t2-big-1", "t2-big-2"].into_iter().enumerate() {
            engine
                .put(MemoryEntry {
                    memory_id: mem_id.to_owned(),
                    tier: guanxi_contract::memory_otel::MemoryTier::T2Proposed,
                    decay_class: guanxi_contract::memory_otel::MemoryDecayClass::Episodic,
                    content: big.clone(),
                    source_task_id: None,
                    confidence: 0.85,
                    created_at_ms: 200 + idx as u64,
                    confirmed_by: None,
                })
                .expect("memory.put T2Proposed 550k");
        }

        // Page 1 must fit <= MAX_FRAME_BYTES with 1 event and next_seq == events[0].seq.
        let req1 = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"agui.poll_events","params":{{"since_seq":{},"limit":10}}}}"#,
            baseline.next_seq
        );
        let out1 = dispatch_frame(&engine, req1.as_bytes());
        let resp1 = out1.response.expect("page 1 response");
        assert!(serialized_wire_len(&resp1).expect("len1") <= MAX_FRAME_BYTES);
        let page1: PollEventsResponse = match resp1 {
            RpcResponse::Ok(ok) => serde_json::from_value(ok.result).expect("decode page 1"),
            other => panic!("expected Ok page 1, got {other:?}"),
        };
        assert_eq!(page1.events.len(), 1);
        assert_eq!(page1.next_seq, page1.events[0].seq);

        // Page 2 resumes from page1.next_seq and delivers event 2.
        let req2 = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"agui.poll_events","params":{{"since_seq":{},"limit":10}}}}"#,
            page1.next_seq
        );
        let out2 = dispatch_frame(&engine, req2.as_bytes());
        let resp2 = out2.response.expect("page 2 response");
        assert!(serialized_wire_len(&resp2).expect("len2") <= MAX_FRAME_BYTES);
        let page2: PollEventsResponse = match resp2 {
            RpcResponse::Ok(ok) => serde_json::from_value(ok.result).expect("decode page 2"),
            other => panic!("expected Ok page 2, got {other:?}"),
        };
        assert_eq!(page2.events.len(), 1);
        assert!(page2.next_seq > page1.next_seq);

        // Page 3 has no remaining events.
        let req3 = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"agui.poll_events","params":{{"since_seq":{},"limit":10}}}}"#,
            page2.next_seq
        );
        let out3 = dispatch_frame(&engine, req3.as_bytes());
        let page3: PollEventsResponse = match out3.response.expect("page 3") {
            RpcResponse::Ok(ok) => serde_json::from_value(ok.result).expect("decode page 3"),
            other => panic!("expected Ok page 3, got {other:?}"),
        };
        assert!(page3.events.is_empty());
        assert_eq!(page3.next_seq, page2.next_seq);

        // Single event that fits under numeric u64::MAX id reserve at put-time, but exceeds
        // MAX_FRAME_BYTES when polled with a longer string id -> explicit CAPACITY_LIMIT_EXCEEDED.
        let engine_single = new_engine();
        let baseline_single = engine_single
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(100),
            })
            .expect("baseline single poll");
        let base_entry = MemoryEntry {
            memory_id: "t2-borderline-single".to_owned(),
            tier: guanxi_contract::memory_otel::MemoryTier::T2Proposed,
            decay_class: guanxi_contract::memory_otel::MemoryDecayClass::Episodic,
            content: String::new(),
            source_task_id: None,
            confidence: 0.9,
            created_at_ms: 500,
            confirmed_by: None,
        };
        let probe_env = AgUiEnvelope {
            seq: baseline_single.next_seq + 1,
            timestamp_ms: baseline_single.events.last().map_or(1_700_000_000_000, |e| e.timestamp_ms),
            event: guanxi_contract::agui::AgUiEvent::T2ProposalQueued {
                entry: base_entry.clone(),
            },
        };
        let base_wire = single_event_poll_wire_len(
            Some(MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK),
            &probe_env,
        )
        .expect("probe wire len");
        let mut borderline = base_entry;
        borderline.content = "z".repeat(MAX_FRAME_BYTES - base_wire);
        engine_single
            .put(borderline)
            .expect("exact MAX_FRAME_BYTES under u64::MAX reserve must be accepted by put");
        let long_str_id = "s".repeat(128);
        let req_single = format!(
            r#"{{"jsonrpc":"2.0","id":"{long_str_id}","method":"agui.poll_events","params":{{"since_seq":{},"limit":10}}}}"#,
            baseline_single.next_seq
        );
        let out_single = dispatch_frame(&engine_single, req_single.as_bytes());
        let resp_single = out_single.response.expect("single oversize err");
        assert!(serialized_wire_len(&resp_single).expect("len single") <= MAX_FRAME_BYTES);
        match resp_single {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::String(long_str_id)));
                assert_eq!(e.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            }
            other => panic!("expected Err(CAPACITY_LIMIT_EXCEEDED), got {other:?}"),
        }

        // Even a pathologically huge string id (~1 MiB) never emits an oversized wire frame.
        let huge_id = "x".repeat(MAX_FRAME_BYTES - 60);
        let huge_id_req = format!(
            r#"{{"jsonrpc":"2.0","id":"{huge_id}","method":"system.health"}}"#
        );
        let out_huge_id = dispatch_frame(&engine, huge_id_req.as_bytes());
        let resp_huge_id = out_huge_id.response.expect("huge id response");
        assert!(serialized_wire_len(&resp_huge_id).expect("len huge id") <= MAX_FRAME_BYTES);
        match resp_huge_id {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, None);
                assert_eq!(e.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            }
            other => panic!("expected fallback Err with id: null, got {other:?}"),
        }
    }

    #[test]
    fn oversized_error_responses_preserve_recoverable_request_ids() {
        let engine = new_engine();

        // Case 1: Unknown method ~1 MiB with id: 1 must return compact -32601 preserving id: 1.
        let huge_method = "m".repeat(MAX_FRAME_BYTES - 70);
        let req_unknown = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{huge_method}"}}"#
        );
        assert!(req_unknown.len() < MAX_FRAME_BYTES);
        let out_unknown = dispatch_frame(&engine, req_unknown.as_bytes());
        let resp_unknown = out_unknown.response.expect("unknown method error response");
        assert!(serialized_wire_len(&resp_unknown).expect("serialize") <= MAX_FRAME_BYTES);
        match resp_unknown {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::Number(1)));
                assert_eq!(e.error.code, RpcErrorCode::METHOD_NOT_FOUND);
                assert!(e.error.data.is_none());
            }
            other => panic!("expected compact Err(-32601) preserving id 1, got {other:?}"),
        }

        // Case 2: system.version with string id of MAX_FRAME_BYTES - 150 bytes must return
        // compact -32007 (data: None) preserving the original string id.
        let recoverable_id = "r".repeat(MAX_FRAME_BYTES - 150);
        let req_version = format!(
            r#"{{"jsonrpc":"2.0","id":"{recoverable_id}","method":"system.version"}}"#
        );
        assert!(req_version.len() < MAX_FRAME_BYTES);
        let out_version = dispatch_frame(&engine, req_version.as_bytes());
        let resp_version = out_version.response.expect("version oversize error response");
        assert!(serialized_wire_len(&resp_version).expect("serialize") <= MAX_FRAME_BYTES);
        match resp_version {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::String(recoverable_id)));
                assert_eq!(e.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
                assert!(e.error.data.is_none());
            }
            other => panic!("expected compact Err(-32007) preserving recoverable id, got {other:?}"),
        }
    }

    #[test]
    fn memory_put_t2_proposed_enforces_exact_single_event_agui_wire_boundary() {
        let engine = new_engine();
        let baseline = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(100),
            })
            .expect("baseline poll");
        let ts_sample = baseline
            .events
            .last()
            .map_or(1_700_000_000_000, |e| e.timestamp_ms);

        let template = MemoryEntry {
            memory_id: "t2-boundary".to_owned(),
            tier: guanxi_contract::memory_otel::MemoryTier::T2Proposed,
            decay_class: guanxi_contract::memory_otel::MemoryDecayClass::Episodic,
            content: String::new(),
            source_task_id: None,
            confidence: 0.9,
            created_at_ms: 1_734_437_200_000,
            confirmed_by: None,
        };
        let probe_env = AgUiEnvelope {
            seq: baseline.next_seq + 1,
            timestamp_ms: ts_sample,
            event: guanxi_contract::agui::AgUiEvent::T2ProposalQueued {
                entry: template.clone(),
            },
        };
        let overhead = single_event_poll_wire_len(
            Some(MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK),
            &probe_env,
        )
        .expect("probe overhead");
        let max_exact_content_len = MAX_FRAME_BYTES - overhead;

        // 1. MAX_FRAME_BYTES + 1 -> rejected BEFORE mutating memory, queue, or event seq.
        let mut over_entry = template.clone();
        over_entry.content = "x".repeat(max_exact_content_len + 1);
        let err = engine
            .put(over_entry)
            .expect_err("MAX_FRAME_BYTES + 1 T2_PROPOSED must be rejected at put");
        assert_eq!(err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);

        let after_reject = engine
            .poll_events(&PollEventsRequest {
                since_seq: baseline.next_seq,
                limit: Some(10),
            })
            .expect("poll after reject");
        assert!(after_reject.events.is_empty());
        assert_eq!(after_reject.next_seq, baseline.next_seq);

        // Retry with the SAME memory_id and smaller content succeeds with no seq gap.
        let mut retry_entry = template.clone();
        retry_entry.content = "smaller-retry".to_owned();
        engine
            .put(retry_entry)
            .expect("retry with same memory_id must succeed");
        let after_retry = engine
            .poll_events(&PollEventsRequest {
                since_seq: baseline.next_seq,
                limit: Some(10),
            })
            .expect("poll after retry");
        assert_eq!(after_retry.events.len(), 1);
        assert_eq!(after_retry.events[0].seq, baseline.next_seq + 1);

        // 2. Exact MAX_FRAME_BYTES (including LF under u64::MAX id reserve) -> accepted & delivered.
        let engine_exact = new_engine();
        let baseline_exact = engine_exact
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(100),
            })
            .expect("baseline exact");
        let mut exact_entry = template;
        exact_entry.content = "y".repeat(max_exact_content_len);
        engine_exact
            .put(exact_entry)
            .expect("exact MAX_FRAME_BYTES T2_PROPOSED must be accepted");

        let req_exact = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"agui.poll_events","params":{{"since_seq":{},"limit":1}}}}"#,
            u64::MAX,
            baseline_exact.next_seq
        );
        let out_exact = dispatch_frame(&engine_exact, req_exact.as_bytes());
        let resp_exact = out_exact.response.expect("exact boundary response");
        assert_eq!(
            serialized_wire_len(&resp_exact).expect("exact wire len"),
            MAX_FRAME_BYTES
        );
        match resp_exact {
            RpcResponse::Ok(ok) => {
                let page: PollEventsResponse =
                    serde_json::from_value(ok.result).expect("decode exact page");
                assert_eq!(page.events.len(), 1);
                assert_eq!(page.events[0].seq, baseline_exact.next_seq + 1);
            }
            other => panic!("expected Ok for exact MAX_FRAME_BYTES, got {other:?}"),
        }
    }
}
