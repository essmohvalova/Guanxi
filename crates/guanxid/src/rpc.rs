//! JSON-RPC 2.0 NDJSON frame dispatcher for `guanxid --mock` (`Contract v0.9.0`, all 21 methods).
//!
//! - Parses raw frames with [`guanxi_contract::parse_json_unique`] so duplicate object keys are
//!   rejected at every depth (`-32700 PARSE_ERROR`, `id: null`).
//! - Distinguishes missing `"id"` (Notification) from explicit `"id": null` (§4.1), short-circuits
//!   pure read-only notifications before locking [`MockEngine`], and validates method/params shapes
//!   via [`guanxi_contract::rpc::validate_method_params_shape`] while keeping `N-1` extra fields.
//! - Sanitizes all wire error messages (never quoting raw `serde_json::Error` text or caller
//!   strings) and encodes bounded NDJSON frames in a single pass via [`BoundedVecWriter`].

use std::io::{self, Write};
use std::str::FromStr;

use guanxi_contract::agui::PanelActionCallback;
use guanxi_contract::capability::CapabilityInvocation;
use guanxi_contract::governor::PauseCommand;
use guanxi_contract::memory_otel::MemoryEntry;
use guanxi_contract::mesh_ops::PeerRevokeCommand;
use guanxi_contract::parse_json_unique;
use guanxi_contract::policy::ActionEnvelope;
use guanxi_contract::ports::{
    AgUiPort, CapabilityPort, GovernorPort, MemoryPort, PortError, TaskHandoffPort,
};
use guanxi_contract::rpc::{
    validate_method_params_shape, AcquireLeaseRequest, ConfirmT2Request, MemoryQueryRequest,
    MintSubgrantParams, PollEventsRequest, RpcErrorCode, RpcId, RpcMethod, RpcRequestId,
    RpcResponse, ShutdownAck, ShutdownRequest, TaskIdParams, JSONRPC_VERSION, MAX_FRAME_BYTES,
};
use guanxi_contract::task_handoff::{TaskJournalEntry, TaskSpec};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultMode, VaultRef, VaultResolveRequest};

use crate::engine::MockEngine;

/// Worst-case numeric JSON-RPC `id` (`u64::MAX` = 20 ASCII digits) reserved when pre-checking
/// whether a response or newly enqueued AG-UI event fits inside `MAX_FRAME_BYTES`.
pub(crate) const MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK: RpcId = RpcId::Number(u64::MAX);

/// Outcome of dispatching a single NDJSON JSON-RPC 2.0 frame as a typed [`RpcResponse`].
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchOutcome {
    /// Wire response to emit (`None` strictly for valid notifications without `"id"` key).
    pub response: Option<RpcResponse>,
    /// `true` when a valid `system.shutdown` call requested graceful daemon termination.
    pub shutdown_requested: bool,
}

/// Outcome of dispatching a single NDJSON JSON-RPC 2.0 frame directly into bounded wire bytes
/// (including trailing `\n`, strictly `<= MAX_FRAME_BYTES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedDispatchOutcome {
    /// Ready-to-write NDJSON frame (`None` strictly for valid notifications without `"id"` key).
    pub frame: Option<Vec<u8>>,
    /// `true` when a valid `system.shutdown` call requested graceful daemon termination.
    pub shutdown_requested: bool,
}

impl EncodedDispatchOutcome {
    fn error(
        id: Option<RpcId>,
        code: RpcErrorCode,
        message: impl Into<String>,
        data: Option<serde_json::Value>,
    ) -> Self {
        Self {
            frame: Some(encode_error_frame(id, code, message.into(), data)),
            shutdown_requested: false,
        }
    }
}

/// Zero-allocation byte-counting [`Write`] sink that aborts with [`io::ErrorKind::WriteZero`] the
/// instant cumulative written bytes would exceed `limit`.
pub(crate) struct CountWriter {
    len: usize,
    limit: usize,
}

impl CountWriter {
    pub(crate) const fn new(limit: usize) -> Self {
        Self { len: 0, limit }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }
}

impl Write for CountWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.len.checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WriteZero, "bounded frame limit overflow")
        })?;
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "bounded frame limit exceeded",
            ));
        }
        self.len = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Bounded in-memory [`Write`] sink that aborts immediately with [`io::ErrorKind::WriteZero`] the
/// instant output would exceed `limit` (preventing oversized heap allocations).
pub(crate) struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl BoundedVecWriter {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.buf.len().checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WriteZero, "bounded frame limit overflow")
        })?;
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "bounded frame limit exceeded",
            ));
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes a JSON value via closure into a bounded `Vec<u8>` (`<= limit`), returning `None`
/// if it exceeds `limit` or fails serialization.
pub(crate) fn encode_bounded_json_with<F>(limit: usize, write_val: F) -> Option<Vec<u8>>
where
    F: FnOnce(&mut BoundedVecWriter) -> serde_json::Result<()>,
{
    let mut writer = BoundedVecWriter::new(limit);
    write_val(&mut writer).ok()?;
    Some(writer.into_vec())
}

/// Computes the exact remaining byte budget for the serialized JSON `"result"` value inside
/// `{"jsonrpc":"2.0","id":<id>,"result":<result>}\n` under [`MAX_FRAME_BYTES`].
///
/// Accounts for JSON-escaping of `RpcId::String`, the JSON-RPC 2.0 envelope, and trailing `\n`.
/// Returns `None` if the envelope alone already exceeds `MAX_FRAME_BYTES`.
pub(crate) fn ok_result_byte_budget(id: Option<&RpcId>) -> Option<usize> {
    let mut counter = CountWriter::new(MAX_FRAME_BYTES);
    counter.write_all(br#"{"jsonrpc":""#).ok()?;
    counter.write_all(JSONRPC_VERSION.as_bytes()).ok()?;
    counter.write_all(br#"","id":"#).ok()?;
    serde_json::to_writer(&mut counter, &id).ok()?;
    counter.write_all(br#","result":"#).ok()?;
    counter.write_all(b"}\n").ok()?;
    Some(MAX_FRAME_BYTES - counter.len())
}

/// Default `"result"` byte budget reserving worst-case numeric `id` (`u64::MAX`, 20 digits)
/// for direct Rust port trait calls, notifications, and future readback viability checks.
pub(crate) fn default_ok_result_byte_budget() -> Option<usize> {
    ok_result_byte_budget(Some(&MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK))
}

/// Returns `true` iff `write_result` serializes into at most `result_budget` bytes
/// (zero heap allocation via [`CountWriter`]).
pub(crate) fn fits_result_budget_with<F>(result_budget: Option<usize>, write_result: F) -> bool
where
    F: FnOnce(&mut CountWriter) -> serde_json::Result<()>,
{
    let Some(limit) = result_budget else {
        return false;
    };
    let mut writer = CountWriter::new(limit);
    write_result(&mut writer).is_ok()
}

/// Returns the decimal digit count of `n` (`>= 1`).
pub(crate) fn decimal_digits(mut n: u64) -> usize {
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

/// Builds the JSON-RPC 2.0 prefix `{"jsonrpc":"2.0","id":<id>,"result":{"events":[` bounded by
/// `MAX_FRAME_BYTES`.
pub(crate) fn poll_events_shell_prefix(id: Option<&RpcId>) -> Option<Vec<u8>> {
    let mut writer = BoundedVecWriter::new(MAX_FRAME_BYTES);
    writer.write_all(br#"{"jsonrpc":"2.0","id":"#).ok()?;
    serde_json::to_writer(&mut writer, &id).ok()?;
    writer.write_all(br#","result":{"events":["#).ok()?;
    Some(writer.into_vec())
}

/// Computes the exact NDJSON wire length for delivering one pre-encoded `AgUiEnvelope` in
/// `agui.poll_events` with correlation `id` and `next_seq == seq`.
pub(crate) fn poll_events_wire_len_for_single(
    id: Option<&RpcId>,
    event_json_len: usize,
    seq: u64,
) -> Option<usize> {
    let mut counter = CountWriter::new(MAX_FRAME_BYTES);
    counter.write_all(br#"{"jsonrpc":"2.0","id":"#).ok()?;
    serde_json::to_writer(&mut counter, &id).ok()?;
    counter.write_all(br#","result":{"events":["#).ok()?;
    let middle = br#"],"next_seq":"#;
    let suffix = b"}}\n";
    counter
        .len()
        .checked_add(event_json_len)?
        .checked_add(middle.len())?
        .checked_add(decimal_digits(seq))?
        .checked_add(suffix.len())
}

/// Assembles a bounded `agui.poll_events` NDJSON wire frame directly from raw pre-serialized
/// `AgUiEnvelope` JSON slices in one pass.
pub(crate) fn assemble_poll_events_frame(
    prefix: Vec<u8>,
    events: &[&[u8]],
    last_seq: u64,
) -> Option<Vec<u8>> {
    let middle = br#"],"next_seq":"#;
    let suffix = b"}}\n";
    let mut seq_buf = last_seq.to_string();
    let total = events.iter().try_fold(
        prefix
            .len()
            .checked_add(middle.len())?
            .checked_add(seq_buf.len())?
            .checked_add(suffix.len())?,
        |acc, ev| acc.checked_add(ev.len()),
    )?;
    let commas = events.len().saturating_sub(1);
    let total = total.checked_add(commas)?;
    if total > MAX_FRAME_BYTES {
        return None;
    }

    let mut out = prefix;
    out.reserve(total.saturating_sub(out.len()));
    for (idx, ev) in events.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.extend_from_slice(ev);
    }
    out.extend_from_slice(middle);
    out.extend_from_slice(seq_buf.as_bytes());
    out.extend_from_slice(suffix);
    seq_buf.clear();
    debug_assert_eq!(out.len(), total);
    Some(out)
}

/// Maps every [`RpcErrorCode`] constant to a concise static wire-safe fallback message so domain
/// error codes (especially `BANK_CARD_DENY` and `POLICY_DENIED`) are never clobbered.
pub(crate) fn compact_error_message(code: RpcErrorCode) -> &'static str {
    match code {
        RpcErrorCode::PARSE_ERROR => "parse error",
        RpcErrorCode::INVALID_REQUEST => "invalid request",
        RpcErrorCode::METHOD_NOT_FOUND => "method not found",
        RpcErrorCode::INVALID_PARAMS => "invalid params",
        RpcErrorCode::INTERNAL_ERROR => "internal error",
        RpcErrorCode::POLICY_DENIED => "policy denied",
        RpcErrorCode::GOVERNOR_PAUSED => "governor paused",
        RpcErrorCode::FENCING_CONFLICT => "fencing conflict",
        RpcErrorCode::INVALID_VAULT_REF => "invalid vault ref",
        RpcErrorCode::BANK_CARD_DENY => "bank card denied",
        RpcErrorCode::NOT_FOUND => "not found",
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED => "response exceeds MAX_FRAME_BYTES",
        _ => "error response exceeds MAX_FRAME_BYTES",
    }
}

/// Produces a sanitized parameter error message without echoing raw `serde_json::Error` text.
fn sanitize_serde_error(field: Option<&str>) -> String {
    match field {
        Some(name) => format!("invalid `{name}` field"),
        None => "invalid params".to_owned(),
    }
}

fn try_encode_err_frame(
    id: Option<&RpcId>,
    code: RpcErrorCode,
    message: &str,
    data: Option<&serde_json::Value>,
) -> Option<Vec<u8>> {
    let mut writer = BoundedVecWriter::new(MAX_FRAME_BYTES);
    writer.write_all(br#"{"jsonrpc":""#).ok()?;
    writer.write_all(JSONRPC_VERSION.as_bytes()).ok()?;
    writer.write_all(br#"","id":"#).ok()?;
    serde_json::to_writer(&mut writer, &id).ok()?;
    writer.write_all(br#","error":{"code":"#).ok()?;
    write!(writer, "{}", code.code()).ok()?;
    writer.write_all(br#","message":"#).ok()?;
    serde_json::to_writer(&mut writer, message).ok()?;
    if let Some(d) = data {
        writer.write_all(br#","data":"#).ok()?;
        serde_json::to_writer(&mut writer, d).ok()?;
    }
    writer.write_all(b"}}\n").ok()?;
    Some(writer.into_vec())
}

/// Unified bounded NDJSON encoder for all JSON-RPC 2.0 error frames (`<= MAX_FRAME_BYTES`).
pub(crate) fn encode_error_frame(
    id: Option<RpcId>,
    code: RpcErrorCode,
    message: String,
    data: Option<serde_json::Value>,
) -> Vec<u8> {
    if let Some(frame) = try_encode_err_frame(id.as_ref(), code, &message, data.as_ref()) {
        return frame;
    }

    let compact_msg = compact_error_message(code);
    if id.is_some() {
        if let Some(frame) = try_encode_err_frame(id.as_ref(), code, compact_msg, None) {
            return frame;
        }
    }

    // Last resort: drop oversized id to null. The static payload is ~80 bytes (<< MAX_FRAME_BYTES).
    try_encode_err_frame(None, code, compact_msg, None).unwrap_or_else(|| {
        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}\n"
            .to_vec()
    })
}

fn encode_ok_frame_with<F>(id: Option<RpcId>, method: RpcMethod, write_result: F) -> Vec<u8>
where
    F: FnOnce(&mut BoundedVecWriter) -> serde_json::Result<()>,
{
    let mut writer = BoundedVecWriter::new(MAX_FRAME_BYTES);
    let ok = writer.write_all(br#"{"jsonrpc":""#).is_ok()
        && writer.write_all(JSONRPC_VERSION.as_bytes()).is_ok()
        && writer.write_all(br#"","id":"#).is_ok()
        && serde_json::to_writer(&mut writer, &id).is_ok()
        && writer.write_all(br#","result":"#).is_ok()
        && write_result(&mut writer).is_ok()
        && writer.write_all(b"}\n").is_ok();
    if ok {
        return writer.into_vec();
    }

    encode_error_frame(
        id,
        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
        format!(
            "serialized RPC response for '{}' exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) limit",
            method.as_str()
        ),
        Some(serde_json::json!({
            "max_frame_bytes": MAX_FRAME_BYTES,
            "method": method.as_str(),
        })),
    )
}

fn encode_port_result_with<F>(
    id: Option<RpcId>,
    method: RpcMethod,
    res: Result<F, PortError>,
) -> Vec<u8>
where
    F: FnOnce(&mut BoundedVecWriter) -> serde_json::Result<()>,
{
    match res {
        Ok(write_fn) => encode_ok_frame_with(id, method, write_fn),
        Err(port_err) => encode_error_frame(id, port_err.code, port_err.message, port_err.data),
    }
}

/// Dispatches one raw NDJSON frame directly into bounded wire bytes (`<= MAX_FRAME_BYTES`,
/// single-pass encoding for transport loops).
pub fn dispatch_frame_encoded(engine: &MockEngine, raw_frame: &[u8]) -> EncodedDispatchOutcome {
    let line = strip_crlf(raw_frame);

    let text = match std::str::from_utf8(line) {
        Ok(s) => s,
        Err(_) => {
            return EncodedDispatchOutcome::error(
                None,
                RpcErrorCode::PARSE_ERROR,
                "invalid UTF-8 sequence in JSON-RPC frame",
                None,
            );
        }
    };

    if text.trim().is_empty() {
        return EncodedDispatchOutcome::error(
            None,
            RpcErrorCode::PARSE_ERROR,
            "empty JSON-RPC frame",
            None,
        );
    }

    let value = match parse_json_unique(text) {
        Ok(v) => v,
        Err(_) => {
            return EncodedDispatchOutcome::error(
                None,
                RpcErrorCode::PARSE_ERROR,
                "JSON parse error",
                None,
            );
        }
    };

    dispatch_value_encoded(engine, value)
}

/// Dispatches an already-parsed [`serde_json::Value`] into bounded NDJSON wire bytes.
pub fn dispatch_value_encoded(
    engine: &MockEngine,
    value: serde_json::Value,
) -> EncodedDispatchOutcome {
    let serde_json::Value::Object(mut obj) = value else {
        return EncodedDispatchOutcome::error(
            None,
            RpcErrorCode::INVALID_REQUEST,
            "JSON-RPC request must be a JSON object (batch arrays and primitives are rejected)",
            None,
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
                return EncodedDispatchOutcome::error(
                    None,
                    RpcErrorCode::INVALID_REQUEST,
                    "invalid JSON-RPC `id`: numeric id must be a non-negative integer (u64)",
                    None,
                );
            }
        },
        Some(_) => {
            return EncodedDispatchOutcome::error(
                None,
                RpcErrorCode::INVALID_REQUEST,
                "invalid JSON-RPC `id`: must be a string, non-negative integer, or null",
                None,
            );
        }
    };

    // Validate `jsonrpc == "2.0"`. Errors -32600 are NEVER suppressed as notifications.
    match obj.remove("jsonrpc") {
        Some(serde_json::Value::String(ver)) if ver == JSONRPC_VERSION => {}
        _ => {
            return EncodedDispatchOutcome::error(
                req_id.as_response_id(),
                RpcErrorCode::INVALID_REQUEST,
                "invalid or missing `jsonrpc` field: expected \"2.0\"",
                None,
            );
        }
    }

    // Validate `method` is a non-empty trimmed string without control chars or interior whitespace.
    let method_str = match obj.remove("method") {
        Some(serde_json::Value::String(m))
            if !m.is_empty()
                && m.trim() == m
                && !m
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_ascii_whitespace()) =>
        {
            m
        }
        _ => {
            return EncodedDispatchOutcome::error(
                req_id.as_response_id(),
                RpcErrorCode::INVALID_REQUEST,
                "invalid or missing `method` field",
                None,
            );
        }
    };

    let params = obj.remove("params");

    // Reject primitive `params` (`123`/`"x"`/`true`) per JSON-RPC 2.0 §4.2 while preserving
    // `"params": null` on the 6 no-param/defaultable methods (+ `system.shutdown`).
    if matches!(
        params,
        Some(
            serde_json::Value::Bool(_)
                | serde_json::Value::Number(_)
                | serde_json::Value::String(_)
        )
    ) {
        return EncodedDispatchOutcome::error(
            req_id.as_response_id(),
            RpcErrorCode::INVALID_REQUEST,
            "invalid `params` field: expected JSON object, array, or null",
            None,
        );
    }

    let is_notification = req_id.is_missing();

    let Ok(method) = RpcMethod::from_str(&method_str) else {
        if is_notification {
            return EncodedDispatchOutcome {
                frame: None,
                shutdown_requested: false,
            };
        }
        return EncodedDispatchOutcome::error(
            req_id.as_response_id(),
            RpcErrorCode::METHOD_NOT_FOUND,
            "method not found",
            None,
        );
    };

    // Short-circuit pure read-only notifications BEFORE locking MockEngine or parsing DTOs.
    // `system.shutdown.is_read_only()` is `false`, so shutdown notifications remain active.
    if is_notification && method.is_read_only() {
        return EncodedDispatchOutcome {
            frame: None,
            shutdown_requested: false,
        };
    }

    let resp_id = req_id.as_response_id();

    // Enforce strict object/string-enum wire shapes (rejecting positional arrays and map-encoded
    // unit enums while preserving additive N-1 fields) before deserializing DTOs.
    if let Err(shape_err) = validate_method_params_shape(method, params.as_ref()) {
        if is_notification {
            return EncodedDispatchOutcome {
                frame: None,
                shutdown_requested: false,
            };
        }
        return EncodedDispatchOutcome::error(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            shape_err,
            None,
        );
    }

    let (frame, shutdown_requested) =
        dispatch_method_encoded(engine, method, params, resp_id, is_notification);

    if is_notification {
        return EncodedDispatchOutcome {
            frame: None,
            shutdown_requested,
        };
    }

    EncodedDispatchOutcome {
        frame: Some(frame),
        shutdown_requested,
    }
}

/// Dispatches one raw NDJSON frame and returns a typed [`DispatchOutcome`].
pub fn dispatch_frame(engine: &MockEngine, raw_frame: &[u8]) -> DispatchOutcome {
    let encoded = dispatch_frame_encoded(engine, raw_frame);
    let response = encoded.frame.and_then(|bytes| {
        let line = strip_crlf(&bytes);
        serde_json::from_slice::<RpcResponse>(line).ok()
    });
    DispatchOutcome {
        response,
        shutdown_requested: encoded.shutdown_requested,
    }
}

/// Dispatches an already-parsed [`serde_json::Value`] and returns a typed [`DispatchOutcome`].
pub fn dispatch_value(engine: &MockEngine, value: serde_json::Value) -> DispatchOutcome {
    let encoded = dispatch_value_encoded(engine, value);
    let response = encoded.frame.and_then(|bytes| {
        let line = strip_crlf(&bytes);
        serde_json::from_slice::<RpcResponse>(line).ok()
    });
    DispatchOutcome {
        response,
        shutdown_requested: encoded.shutdown_requested,
    }
}

macro_rules! parse_defaultable {
    ($ty:ty, $params:expr) => {
        match $params {
            None | Some(serde_json::Value::Null) => Ok(<$ty as Default>::default()),
            Some(val) => serde_json::from_value::<$ty>(val).map_err(|_| {
                PortError::new(RpcErrorCode::INVALID_PARAMS, sanitize_serde_error(None))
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
            Some(val) => serde_json::from_value::<$ty>(val).map_err(|_| {
                PortError::new(RpcErrorCode::INVALID_PARAMS, sanitize_serde_error(None))
            }),
        }
    };
}

macro_rules! parse_optional_field {
    ($ty:ty, $map:expr, $key:expr) => {
        match $map.remove($key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => serde_json::from_value::<$ty>(v).map(Some).map_err(|_| {
                PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    sanitize_serde_error(Some($key)),
                )
            }),
        }
    };
}

fn dispatch_method_encoded(
    engine: &MockEngine,
    method: RpcMethod,
    params: Option<serde_json::Value>,
    resp_id: Option<RpcId>,
    is_notification: bool,
) -> (Vec<u8>, bool) {
    // Notifications emit no wire response, so reserve the default numeric-ID budget; normal
    // requests use the exact serialized `resp_id` budget so pre-commit size checks match
    // `encode_ok_frame_with` byte-for-byte (including long or JSON-escaped string IDs).
    let result_budget = if is_notification {
        default_ok_result_byte_budget()
    } else {
        ok_result_byte_budget(resp_id.as_ref())
    };
    match method {
        RpcMethod::SystemHealth => (
            encode_port_result_with(
                resp_id,
                method,
                engine
                    .system_health()
                    .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
            ),
            false,
        ),
        RpcMethod::SystemVersion => {
            let v = engine.system_version();
            (
                encode_ok_frame_with(resp_id, method, |w| serde_json::to_writer(w, &v)),
                false,
            )
        }
        RpcMethod::SystemShutdown => match parse_defaultable!(ShutdownRequest, params) {
            Ok(_req) => {
                let ack = ShutdownAck {
                    shutting_down: true,
                };
                if is_notification
                    || fits_result_budget_with(result_budget, |w| serde_json::to_writer(w, &ack))
                {
                    (
                        encode_ok_frame_with(resp_id, method, |w| serde_json::to_writer(w, &ack)),
                        true,
                    )
                } else {
                    (
                        encode_error_frame(
                            resp_id,
                            RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                            "system.shutdown response exceeds MAX_FRAME_BYTES".to_owned(),
                            None,
                        ),
                        false,
                    )
                }
            }
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::PolicyEvaluate => match parse_required!(ActionEnvelope, params) {
            Ok(env) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .evaluate_with_budget(&env, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::PolicyMintSubgrant => match parse_required!(MintSubgrantParams, params) {
            Ok(req) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .mint_subgrant_with_budget(&req, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::VaultResolveRef => match parse_vault_resolve_params(params) {
            Ok(req) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .resolve_ref_with_budget(&req, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::TaskCreate => match parse_required!(TaskSpec, params) {
            Ok(spec) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .create_task_with_budget(spec, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::TaskAppendJournal => match parse_required!(TaskJournalEntry, params) {
            Ok(entry) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .append_journal_with_budget(entry, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::TaskGetHandoff => match parse_required!(TaskIdParams, params) {
            Ok(req) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .get_handoff(&req.task_id)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::TaskAcquireLease => match parse_required!(AcquireLeaseRequest, params) {
            Ok(req) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .acquire_lease_with_budget(&req, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::MemoryPut => match parse_required!(MemoryEntry, params) {
            Ok(entry) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .put_with_budget(entry, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::MemoryQueryPrompt => match parse_required!(MemoryQueryRequest, params) {
            Ok(req) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .query_prompt(&req)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::MemoryConfirmT2 => match parse_required!(ConfirmT2Request, params) {
            Ok(req) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .confirm_t2_with_budget(&req, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::GovernorPauseAll => match parse_required!(PauseCommand, params) {
            Ok(cmd) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .pause_all_with_budget(&cmd, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::GovernorResume => (
            encode_port_result_with(
                resp_id,
                method,
                engine
                    .resume_with_budget(result_budget)
                    .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
            ),
            false,
        ),
        RpcMethod::GovernorSnapshot => (
            encode_port_result_with(
                resp_id,
                method,
                engine
                    .snapshot()
                    .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
            ),
            false,
        ),
        RpcMethod::CapabilityList => (
            encode_port_result_with(
                resp_id,
                method,
                engine
                    .list()
                    .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
            ),
            false,
        ),
        RpcMethod::CapabilityInvoke => match parse_required!(CapabilityInvocation, params) {
            Ok(inv) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .invoke_with_budget(&inv, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::MeshRevokePeer => match parse_required!(PeerRevokeCommand, params) {
            Ok(cmd) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .revoke_peer_with_budget(&cmd, result_budget)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::AgUiPollEvents => match parse_defaultable!(PollEventsRequest, params) {
            Ok(req) => match engine.poll_events_wire(resp_id.as_ref(), &req) {
                Ok(frame) => (frame, false),
                Err(e) => (
                    encode_error_frame(resp_id, e.code, e.message, e.data),
                    false,
                ),
            },
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
        RpcMethod::AgUiSubmitPanelAction => match parse_required!(PanelActionCallback, params) {
            Ok(cb) => (
                encode_port_result_with(
                    resp_id,
                    method,
                    engine
                        .submit_panel_action(&cb)
                        .map(|v| move |w: &mut BoundedVecWriter| serde_json::to_writer(w, &v)),
                ),
                false,
            ),
            Err(e) => (
                encode_error_frame(resp_id, e.code, e.message, e.data),
                false,
            ),
        },
    }
}

fn strip_crlf(raw: &[u8]) -> &[u8] {
    let without_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

/// Parses `vault.resolve_ref` parameters while preserving the exact error distinction:
/// - Structural/type errors -> `-32602 INVALID_PARAMS` (sanitized message);
/// - String `vault_ref` failing `VaultRef::parse` -> `-32004 INVALID_VAULT_REF`.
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
    let requested_mode: VaultMode = serde_json::from_value(requested_mode_val).map_err(|_| {
        PortError::new(
            RpcErrorCode::INVALID_PARAMS,
            sanitize_serde_error(Some("requested_mode")),
        )
    })?;

    let target_host = parse_optional_field!(String, map, "target_host")?;
    let target_origin = parse_optional_field!(String, map, "target_origin")?;
    let sensitivity_class = parse_optional_field!(DataSensitivityClass, map, "sensitivity_class")?;

    let vault_ref = VaultRef::parse(&raw_vault_ref)
        .map_err(|_| PortError::new(RpcErrorCode::INVALID_VAULT_REF, "invalid vault_ref format"))?;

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
    use guanxi_contract::agui::{AgUiEnvelope, AgUiEvent};
    use guanxi_contract::ports::{PolicyPort, VaultPort};
    use guanxi_contract::rpc::PollEventsResponse;

    fn new_engine() -> MockEngine {
        MockEngine::new(MockServerConfig::default())
    }

    fn serialized_wire_len(resp: &RpcResponse) -> Result<usize, serde_json::Error> {
        serde_json::to_vec(resp).map(|v| v.len().saturating_add(1))
    }

    #[test]
    fn explicit_null_id_vs_missing_id_notification_and_non_integer_ids() {
        let engine = new_engine();

        let out_null = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","id":null,"method":"system.health"}"#,
        );
        let resp = out_null
            .response
            .expect("explicit null id must receive reply");
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v.get("id"), Some(&serde_json::Value::Null));
        assert_eq!(v["result"]["mock_mode"], true);

        let out_notif = dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"system.health"}"#);
        assert!(out_notif.response.is_none());
        assert!(!out_notif.shutdown_requested);

        let out_notif_unknown =
            dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"does.not.exist"}"#);
        assert!(out_notif_unknown.response.is_none());

        let out_notif_bad_params = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","method":"task.create","params":{}}"#,
        );
        assert!(out_notif_bad_params.response.is_none());

        let out_notif_shutdown =
            dispatch_frame(&engine, br#"{"jsonrpc":"2.0","method":"system.shutdown"}"#);
        assert!(out_notif_shutdown.response.is_none());
        assert!(out_notif_shutdown.shutdown_requested);

        // Read-only notification with invalid params short-circuits cleanly (F-24).
        let out_notif_ro = dispatch_frame(
            &engine,
            br#"{"jsonrpc":"2.0","method":"agui.poll_events","params":{"since_seq":"bad"}}"#,
        );
        assert!(out_notif_ro.response.is_none());
        assert!(!out_notif_ro.shutdown_requested);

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

        // Deep JSON nesting (> 128) rejected with -32700.
        let deep = format!("{}{}", "[".repeat(130), "]".repeat(130));
        match dispatch_frame(&engine, deep.as_bytes()).response.unwrap() {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, None);
                assert_eq!(e.error.code, RpcErrorCode::PARSE_ERROR);
            }
            other => panic!("expected Err(-32700) on deep JSON, got {other:?}"),
        }

        for bad in [
            b"[]\n".as_slice(),
            br#"[{"jsonrpc":"2.0","id":1,"method":"system.health"}]"#.as_slice(),
            b"42".as_slice(),
            b"null".as_slice(),
        ] {
            let out = dispatch_frame(&engine, bad);
            match out.response.expect("invalid request must reply") {
                RpcResponse::Err(e) => {
                    assert_eq!(e.id, None);
                    assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
                }
                other => panic!("expected Err(-32600), got {other:?}"),
            }
        }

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
    fn f08_f12_f14_duplicate_keys_shapes_controls_primitives_and_error_redaction() {
        let engine = new_engine();
        let canary = "4111-1111-1111-1111";

        // F-12: Duplicate keys at top-level or nested MUST fail with -32700 (id: null).
        for dup in [
            r#"{"jsonrpc":"2.0","id":1,"method":"system.health","method":"system.shutdown"}"#,
            r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"system.health"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"memory.query_prompt","params":{"query":"a","query":"b"}}"#,
        ] {
            let out = dispatch_frame(&engine, dup.as_bytes());
            assert!(!out.shutdown_requested);
            match out.response.expect("dup key must reply") {
                RpcResponse::Err(e) => {
                    assert_eq!(e.id, None);
                    assert_eq!(e.error.code, RpcErrorCode::PARSE_ERROR);
                }
                other => panic!("expected Err(-32700) for {dup}, got {other:?}"),
            }
        }

        // F-14: Control chars / interior whitespace in method and primitive params -> -32600.
        for bad_req in [
            r#"{"jsonrpc":"2.0","id":1,"method":"system.\nhealth"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"system.\u0000health"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"system health"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"system.health","params":123}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"agui.poll_events","params":"x"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"unknown.m","params":true}"#,
        ] {
            match dispatch_frame(&engine, bad_req.as_bytes())
                .response
                .unwrap()
            {
                RpcResponse::Err(e) => assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST),
                other => panic!("expected Err(-32600) for {bad_req}, got {other:?}"),
            }
        }

        // F-12: Positional array params and map-encoded unit enums -> -32602.
        for bad_shape in [
            r#"{"jsonrpc":"2.0","id":1,"method":"memory.query_prompt","params":["",10]}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"vault.resolve_ref","params":{"vault_ref":"vault://a/b","requested_mode":{"reverse_proxy_oauth2":null}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"policy.evaluate","params":{"action_id":"a","task_id":"t","action_class":{"read_only":null},"required_trust":"L0","target_resource":"/workspace/a","context":{"egress_zone":"zero_egress"},"action_sha256":"abc"}}"#,
        ] {
            match dispatch_frame(&engine, bad_shape.as_bytes())
                .response
                .unwrap()
            {
                RpcResponse::Err(e) => assert_eq!(e.error.code, RpcErrorCode::INVALID_PARAMS),
                other => panic!("expected Err(-32602) for {bad_shape}, got {other:?}"),
            }
        }

        // F-08: Zero PAN / secret echo across serde, method, and engine error paths.
        let leak_probes = [
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{canary}"}}"#),
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"vault.resolve_ref","params":{{"vault_ref":"vault://a/b","requested_mode":"{canary}"}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"vault.resolve_ref","params":{{"vault_ref":"vault://a/b","requested_mode":"reverse_proxy_oauth2","sensitivity_class":"{canary}"}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"agui.poll_events","params":{{"since_seq":"{canary}"}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"task.get_handoff","params":{{"task_id":"{canary}"}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"capability.invoke","params":{{"kind":"typed_invoke","capability_id":"{canary}","payload":{{}}}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"memory.confirm_t2","params":{{"memory_id":"{canary}","confirmed_by":"ok"}}}}"#
            ),
        ];
        for probe in leak_probes {
            let encoded = dispatch_frame_encoded(&engine, probe.as_bytes());
            let frame_text = String::from_utf8(encoded.frame.expect("error frame")).unwrap();
            assert!(
                !frame_text.contains(canary),
                "wire error leaked canary for {probe}: {frame_text}"
            );
        }

        // F-55: Every RpcErrorCode constant has an explicit non-clobbered compact message.
        for (code, expected) in [
            (RpcErrorCode::PARSE_ERROR, "parse error"),
            (RpcErrorCode::INVALID_REQUEST, "invalid request"),
            (RpcErrorCode::METHOD_NOT_FOUND, "method not found"),
            (RpcErrorCode::INVALID_PARAMS, "invalid params"),
            (RpcErrorCode::INTERNAL_ERROR, "internal error"),
            (RpcErrorCode::POLICY_DENIED, "policy denied"),
            (RpcErrorCode::GOVERNOR_PAUSED, "governor paused"),
            (RpcErrorCode::FENCING_CONFLICT, "fencing conflict"),
            (RpcErrorCode::INVALID_VAULT_REF, "invalid vault ref"),
            (RpcErrorCode::BANK_CARD_DENY, "bank card denied"),
            (RpcErrorCode::NOT_FOUND, "not found"),
            (
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "response exceeds MAX_FRAME_BYTES",
            ),
        ] {
            assert_eq!(compact_error_message(code), expected);
        }
    }

    #[test]
    fn vault_resolve_ref_distinguishes_invalid_vault_ref_from_invalid_params() {
        let engine = new_engine();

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
                let raw = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"{params_frag}}}"#);
                let out = dispatch_frame(&engine, raw.as_bytes());
                assert!(
                    matches!(out.response, Some(RpcResponse::Ok(_))),
                    "expected Ok for {method} with {params_frag:?}, got {:?}",
                    out.response
                );
            }
        }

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
    fn agui_poll_events_paginates_by_wire_bytes_and_handles_seq_digit_transition() {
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

        // Single event borderline under u64::MAX numeric id reserve (including worst-case
        // JSON-escaped 256-byte confirmed_by = 512 wire bytes for confirm_t2/query_prompt),
        // oversized when polled with a 1024-byte string id.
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
        let worst_confirmed_by = "\"".repeat(256);
        let mut confirmed_probe = base_entry.clone();
        confirmed_probe.tier = guanxi_contract::memory_otel::MemoryTier::T2Confirmed;
        confirmed_probe.confirmed_by = Some(worst_confirmed_by.clone());
        let query_prefix = format!(
            r#"{{"jsonrpc":"2.0","id":{},"result":{{"entries":["#,
            u64::MAX
        );
        let query_base_wire = query_prefix.len()
            + serde_json::to_vec(&confirmed_probe).unwrap().len()
            + "]}}\n".len();
        let mut over_by_one = base_entry.clone();
        over_by_one.content = "z".repeat(MAX_FRAME_BYTES - query_base_wire + 1);
        assert_eq!(
            engine_single
                .put(over_by_one)
                .expect_err("borderline + 1 byte must be rejected atomically by memory.put")
                .code,
            RpcErrorCode::CAPACITY_LIMIT_EXCEEDED
        );
        let mut borderline = base_entry;
        borderline.content = "z".repeat(MAX_FRAME_BYTES - query_base_wire);
        engine_single
            .put(borderline)
            .expect("exact MAX_FRAME_BYTES under u64::MAX + 512-byte escaped confirmed_by reserve must be accepted by put");
        let long_str_id = "s".repeat(1024);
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
        let confirmed_ok = engine_single
            .confirm_t2(&guanxi_contract::rpc::ConfirmT2Request {
                memory_id: "t2-borderline-single".to_owned(),
                confirmed_by: worst_confirmed_by.clone(),
            })
            .expect("max-accepted T2_PROPOSED must confirm with 256 quotes (512 wire bytes)");
        assert_eq!(
            confirmed_ok.tier,
            guanxi_contract::memory_otel::MemoryTier::T2Confirmed
        );
        assert_eq!(
            confirmed_ok.confirmed_by.as_deref(),
            Some(worst_confirmed_by.as_str())
        );
        let query_ok = engine_single
            .query_prompt(&guanxi_contract::rpc::MemoryQueryRequest {
                query: "t2-borderline-single".to_owned(),
                limit: Some(1),
            })
            .expect("confirmed borderline entry must remain readable via memory.query_prompt");
        assert_eq!(query_ok.entries.len(), 1);
        let query_wire = dispatch_frame_encoded(
            &engine_single,
            br#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"memory.query_prompt","params":{"query":"t2-borderline-single","limit":1}}"#,
        )
        .frame
        .expect("query wire frame");
        assert_eq!(query_wire.len(), MAX_FRAME_BYTES);

        // Pathologically huge string id (~1 MiB) never emits an oversized wire frame.
        let huge_id = "x".repeat(MAX_FRAME_BYTES - 60);
        let huge_id_req =
            format!(r#"{{"jsonrpc":"2.0","id":"{huge_id}","method":"system.health"}}"#);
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

        // F-24: 100 x 256 KiB events with poll_events(limit: 1000) stays bounded <= MAX_FRAME_BYTES.
        let engine_many = new_engine();
        let chunk = "m".repeat(256 * 1024);
        for i in 0..100u64 {
            engine_many
                .put(MemoryEntry {
                    memory_id: format!("m-{i}"),
                    tier: guanxi_contract::memory_otel::MemoryTier::T2Proposed,
                    decay_class: guanxi_contract::memory_otel::MemoryDecayClass::Episodic,
                    content: chunk.clone(),
                    source_task_id: None,
                    confidence: 0.8,
                    created_at_ms: 1_700_000_000_000 + i,
                    confirmed_by: None,
                })
                .unwrap();
        }
        let encoded_page = dispatch_frame_encoded(
            &engine_many,
            br#"{"jsonrpc":"2.0","id":9,"method":"agui.poll_events","params":{"since_seq":0,"limit":1000}}"#,
        )
        .frame
        .unwrap();
        assert!(encoded_page.len() <= MAX_FRAME_BYTES);
        let parsed: RpcResponse = serde_json::from_slice(strip_crlf(&encoded_page)).unwrap();
        match parsed {
            RpcResponse::Ok(ok) => {
                let p: PollEventsResponse = serde_json::from_value(ok.result).unwrap();
                assert!((1..=3).contains(&p.events.len()));
                assert_eq!(p.next_seq, p.events.last().unwrap().seq);
            }
            other => panic!("expected Ok bounded page, got {other:?}"),
        }
    }

    #[test]
    fn oversized_error_responses_preserve_recoverable_request_ids() {
        let engine = new_engine();

        let huge_method = "m".repeat(MAX_FRAME_BYTES - 70);
        let req_unknown = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{huge_method}"}}"#);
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

        let recoverable_id = "r".repeat(MAX_FRAME_BYTES - 150);
        let req_version =
            format!(r#"{{"jsonrpc":"2.0","id":"{recoverable_id}","method":"system.version"}}"#);
        assert!(req_version.len() < MAX_FRAME_BYTES);
        let out_version = dispatch_frame(&engine, req_version.as_bytes());
        let resp_version = out_version
            .response
            .expect("version oversize error response");
        assert!(serialized_wire_len(&resp_version).expect("serialize") <= MAX_FRAME_BYTES);
        match resp_version {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, Some(RpcId::String(recoverable_id)));
                assert_eq!(e.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
                assert!(e.error.data.is_none());
            }
            other => {
                panic!("expected compact Err(-32007) preserving recoverable id, got {other:?}")
            }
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
            event: AgUiEvent::T2ProposalQueued {
                entry: template.clone(),
            },
        };
        let probe_json = serde_json::to_vec(&probe_env).unwrap();
        let agui_overhead = poll_events_wire_len_for_single(
            Some(&MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK),
            probe_json.len(),
            probe_env.seq,
        )
        .expect("agui probe overhead");
        let max_confirmed_by = "\"".repeat(256);
        let mut confirmed_probe = template.clone();
        confirmed_probe.tier = guanxi_contract::memory_otel::MemoryTier::T2Confirmed;
        confirmed_probe.confirmed_by = Some(max_confirmed_by.clone());
        let confirmed_json = serde_json::to_vec(&confirmed_probe).unwrap();
        let rpc_prefix_len = format!(r#"{{"jsonrpc":"2.0","id":{},"result":"#, u64::MAX).len();
        let confirm_overhead = rpc_prefix_len + confirmed_json.len() + "}\n".len();
        let query_overhead =
            rpc_prefix_len + r#"{"entries":["#.len() + confirmed_json.len() + "]}}\n".len();
        // query_prompt with a worst-case JSON-escaped 256-byte confirmed_by (512 wire bytes) is
        // the tightest of the three wire limits.
        let binding_overhead = agui_overhead.max(confirm_overhead).max(query_overhead);
        assert_eq!(binding_overhead, query_overhead);
        let max_exact_content_len = MAX_FRAME_BYTES - binding_overhead;

        let mut over_entry = template.clone();
        over_entry.content = "x".repeat(max_exact_content_len + 1);
        let err = engine
            .put(over_entry)
            .expect_err("MAX_FRAME_BYTES + 1 confirmed T2 entry must be rejected at put");
        assert_eq!(err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);

        let after_reject = engine
            .poll_events(&PollEventsRequest {
                since_seq: baseline.next_seq,
                limit: Some(10),
            })
            .expect("poll after reject");
        assert!(after_reject.events.is_empty());
        assert_eq!(after_reject.next_seq, baseline.next_seq);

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
            .expect("exact MAX_FRAME_BYTES T2_PROPOSED (with 512-byte escaped confirmed_by reserve) must be accepted");

        // 1. Poll queued T2_PROPOSED via agui.poll_events (must fit <= MAX_FRAME_BYTES).
        let req_exact = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"agui.poll_events","params":{{"since_seq":{},"limit":1}}}}"#,
            u64::MAX,
            baseline_exact.next_seq
        );
        let out_exact = dispatch_frame_encoded(&engine_exact, req_exact.as_bytes());
        let wire_exact = out_exact.frame.expect("exact boundary wire frame");
        assert!(wire_exact.len() <= MAX_FRAME_BYTES);
        let resp_exact: RpcResponse = serde_json::from_slice(strip_crlf(&wire_exact)).unwrap();
        match resp_exact {
            RpcResponse::Ok(ok) => {
                let page: PollEventsResponse =
                    serde_json::from_value(ok.result).expect("decode exact page");
                assert_eq!(page.events.len(), 1);
                assert_eq!(page.events[0].seq, baseline_exact.next_seq + 1);
            }
            other => panic!("expected Ok for exact MAX_FRAME_BYTES poll, got {other:?}"),
        }

        // 2. Confirm with a worst-case JSON-escaped 256-byte confirmed_by (512 wire bytes).
        let max_confirmed_by_json = serde_json::to_string(&max_confirmed_by).unwrap();
        let req_confirm = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"memory.confirm_t2","params":{{"memory_id":"t2-boundary","confirmed_by":{max_confirmed_by_json}}}}}"#,
            u64::MAX
        );
        let wire_confirm = dispatch_frame_encoded(&engine_exact, req_confirm.as_bytes())
            .frame
            .expect("confirm wire frame");
        assert!(wire_confirm.len() <= MAX_FRAME_BYTES);
        assert!(matches!(
            serde_json::from_slice::<RpcResponse>(strip_crlf(&wire_confirm)).unwrap(),
            RpcResponse::Ok(_)
        ));

        // 3. Query back via memory.query_prompt (must hit exact MAX_FRAME_BYTES).
        let req_query = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"memory.query_prompt","params":{{"query":"t2-boundary","limit":1}}}}"#,
            u64::MAX
        );
        let wire_query = dispatch_frame_encoded(&engine_exact, req_query.as_bytes())
            .frame
            .expect("query wire frame");
        assert_eq!(wire_query.len(), MAX_FRAME_BYTES);
        match serde_json::from_slice::<RpcResponse>(strip_crlf(&wire_query)).unwrap() {
            RpcResponse::Ok(ok) => {
                let q: guanxi_contract::rpc::MemoryQueryResponse =
                    serde_json::from_value(ok.result).expect("decode exact query");
                assert_eq!(q.entries.len(), 1);
                assert_eq!(
                    q.entries[0].confirmed_by.as_deref(),
                    Some(max_confirmed_by.as_str())
                );
            }
            other => panic!("expected Ok for exact MAX_FRAME_BYTES query, got {other:?}"),
        }

        // Verify seq 9 -> 10 digit transition produces byte-exact MAX_FRAME_BYTES framing.
        let engine_seq = new_engine();
        for i in 1..=8 {
            engine_seq
                .create_task(TaskSpec {
                    task_id: guanxi_contract::task_handoff::TaskId::new(format!("seq-t-{i}"))
                        .unwrap(),
                    parent_task_id: None,
                    goal: "bump seq".into(),
                    acceptance_criteria: vec![],
                    budget: guanxi_contract::policy::BudgetEnvelope {
                        max_usd_micros: 1_000,
                        max_tokens: 1_000,
                        max_wall_time_ms: 1_000,
                        max_steps: 2,
                    },
                    locality: guanxi_contract::mesh_ops::TaskLocality::LocalBound,
                    lease_scope: guanxi_contract::mesh_ops::LeaseScope::LocalSingleNode,
                    constraints: vec![],
                })
                .unwrap();
        }
        // Now seq 1..=9 exist; next event is seq = 10 (2 digits!).
        let encoded_9_10 = dispatch_frame_encoded(
            &engine_seq,
            br#"{"jsonrpc":"2.0","id":1,"method":"agui.poll_events","params":{"since_seq":8,"limit":2}}"#,
        )
        .frame
        .unwrap();
        let parsed: RpcResponse = serde_json::from_slice(strip_crlf(&encoded_9_10)).unwrap();
        match parsed {
            RpcResponse::Ok(ok) => {
                let p: PollEventsResponse = serde_json::from_value(ok.result).unwrap();
                assert_eq!(p.events.len(), 1);
                assert_eq!(p.events[0].seq, 9);
                assert_eq!(p.next_seq, 9);
            }
            other => panic!("expected Ok at seq 9, got {other:?}"),
        }
        engine_seq
            .create_task(TaskSpec {
                task_id: guanxi_contract::task_handoff::TaskId::new("seq-t-9").unwrap(),
                parent_task_id: None,
                goal: "bump seq 10".into(),
                acceptance_criteria: vec![],
                budget: guanxi_contract::policy::BudgetEnvelope {
                    max_usd_micros: 1_000,
                    max_tokens: 1_000,
                    max_wall_time_ms: 1_000,
                    max_steps: 2,
                },
                locality: guanxi_contract::mesh_ops::TaskLocality::LocalBound,
                lease_scope: guanxi_contract::mesh_ops::LeaseScope::LocalSingleNode,
                constraints: vec![],
            })
            .unwrap();
        let encoded_10 = dispatch_frame_encoded(
            &engine_seq,
            br#"{"jsonrpc":"2.0","id":1,"method":"agui.poll_events","params":{"since_seq":8,"limit":2}}"#,
        )
        .frame
        .unwrap();
        let expected_10 = {
            let p = engine_seq
                .poll_events(&PollEventsRequest {
                    since_seq: 8,
                    limit: Some(2),
                })
                .unwrap();
            let mut v = br#"{"jsonrpc":"2.0","id":1,"result":"#.to_vec();
            v.extend_from_slice(&serde_json::to_vec(&p).unwrap());
            v.extend_from_slice(b"}\n");
            v
        };
        assert_eq!(encoded_10, expected_10);
    }

    #[test]
    fn confirm_t2_with_long_and_escaped_string_ids_is_atomic_at_exact_max_frame_bytes_boundary() {
        use guanxi_contract::memory_otel::{MemoryDecayClass, MemoryEntry, MemoryTier};
        use guanxi_contract::rpc::MemoryQueryRequest;

        let make_t2_entry = |id: &str, content_len: usize| MemoryEntry {
            memory_id: id.to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Episodic,
            content: "a".repeat(content_len),
            confidence: 0.9,
            source_task_id: None,
            created_at_ms: 1_734_437_202_000,
            confirmed_by: None,
        };

        // 1. Katya's repro: 600 KB T2_PROPOSED entry + 500 KB string RPC ID -> pre-commit check
        //    must reject with -32007 and leave the entry in T2_PROPOSED (invisible to query_prompt).
        let engine = new_engine();
        engine
            .put(make_t2_entry("t2-big-id", 600_000))
            .expect("600 KB T2_PROPOSED entry must fit under normal numeric ID");
        let long_id = "k".repeat(500_000);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": long_id,
            "method": "memory.confirm_t2",
            "params": {
                "memory_id": "t2-big-id",
                "confirmed_by": "owner"
            }
        });
        let out = dispatch_value_encoded(&engine, req);
        let frame = out.frame.expect("error frame");
        assert!(frame.len() <= MAX_FRAME_BYTES);
        match serde_json::from_slice::<RpcResponse>(strip_crlf(&frame)).unwrap() {
            RpcResponse::Err(err) => {
                assert_eq!(err.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            }
            other => panic!("expected CAPACITY_LIMIT_EXCEEDED, got {other:?}"),
        }
        // Entry MUST still be T2_PROPOSED (not visible in prompt queries).
        let q_after_fail = engine
            .query_prompt(&MemoryQueryRequest {
                query: "t2-big-id".into(),
                limit: Some(5),
            })
            .unwrap();
        assert!(
            q_after_fail.entries.is_empty(),
            "rejected memory.confirm_t2 must not mutate entry to T2_CONFIRMED"
        );
        // Subsequent confirmation with a normal numeric ID succeeds cleanly.
        let confirmed = engine
            .confirm_t2(&ConfirmT2Request {
                memory_id: "t2-big-id".into(),
                confirmed_by: "owner".into(),
            })
            .expect("confirm_t2 with normal ID must succeed after rejected oversized-ID attempt");
        assert_eq!(confirmed.tier, MemoryTier::T2Confirmed);

        // 2. JSON-escaped string ID (`"`, `\`, `\u{0001}` expanding 2x/6x on wire) at exact
        //    MAX_FRAME_BYTES - 1, MAX_FRAME_BYTES, and MAX_FRAME_BYTES + 1.
        let probe_entry = make_t2_entry("t2-esc", 10_000);
        let mut expected_confirmed = probe_entry.clone();
        expected_confirmed.tier = MemoryTier::T2Confirmed;
        expected_confirmed.confirmed_by = Some("owner".into());
        let confirmed_json_len = serde_json::to_vec(&expected_confirmed).unwrap().len();

        // Build a string ID containing quotes, backslashes, and control characters so raw byte
        // length is far smaller than JSON-serialized byte length:
        // each `\"` is 2 bytes, `\\` is 2 bytes, `\u0001` is 6 bytes -> 10 bytes per 3-char block.
        let esc_unit = "\"\\\u{0001}";
        assert_eq!(esc_unit.len(), 3);
        assert_eq!(serde_json::to_string(esc_unit).unwrap().len(), 2 + 10);

        // Compute exact overhead for empty string id `""`:
        // `{"jsonrpc":"2.0","id":"","result":}\n`
        let base_budget = ok_result_byte_budget(Some(&RpcId::String(String::new()))).unwrap();
        let target_escaped_id_inner_bytes = base_budget - confirmed_json_len;
        let blocks = target_escaped_id_inner_bytes / 10;
        let rem = target_escaped_id_inner_bytes % 10;
        let exact_id = format!("{}{}", esc_unit.repeat(blocks), "x".repeat(rem));
        assert!(
            exact_id.len() < target_escaped_id_inner_bytes / 2,
            "escaped ID must expand significantly when JSON-serialized"
        );
        assert_eq!(
            ok_result_byte_budget(Some(&RpcId::String(exact_id.clone()))),
            Some(confirmed_json_len)
        );

        // MAX_FRAME_BYTES + 1: fails atomically with -32007 and preserves T2_PROPOSED.
        let over_id = format!("{exact_id}z");
        let engine_over = new_engine();
        engine_over.put(probe_entry.clone()).unwrap();
        let over_out = dispatch_value_encoded(
            &engine_over,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": over_id,
                "method": "memory.confirm_t2",
                "params": {"memory_id": "t2-esc", "confirmed_by": "owner"}
            }),
        );
        let over_frame = over_out.frame.expect("over frame");
        assert!(over_frame.len() <= MAX_FRAME_BYTES);
        match serde_json::from_slice::<RpcResponse>(strip_crlf(&over_frame)).unwrap() {
            RpcResponse::Err(err) => {
                assert_eq!(err.error.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            }
            other => panic!("MAX_FRAME_BYTES + 1 must fail with -32007, got {other:?}"),
        }
        assert!(
            engine_over
                .query_prompt(&MemoryQueryRequest {
                    query: "t2-esc".into(),
                    limit: Some(5),
                })
                .unwrap()
                .entries
                .is_empty(),
            "MAX_FRAME_BYTES + 1 must preserve T2_PROPOSED"
        );

        // Exact MAX_FRAME_BYTES: succeeds and emits an exact MAX_FRAME_BYTES wire frame.
        let exact_out = dispatch_value_encoded(
            &engine_over,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": exact_id,
                "method": "memory.confirm_t2",
                "params": {"memory_id": "t2-esc", "confirmed_by": "owner"}
            }),
        );
        let exact_frame = exact_out.frame.expect("exact frame");
        assert_eq!(exact_frame.len(), MAX_FRAME_BYTES);
        assert!(matches!(
            serde_json::from_slice::<RpcResponse>(strip_crlf(&exact_frame)).unwrap(),
            RpcResponse::Ok(_)
        ));
        assert_eq!(
            engine_over
                .query_prompt(&MemoryQueryRequest {
                    query: "t2-esc".into(),
                    limit: Some(5),
                })
                .unwrap()
                .entries
                .len(),
            1
        );

        // MAX_FRAME_BYTES - 1: succeeds and emits an exact MAX_FRAME_BYTES - 1 wire frame.
        let under_id = if rem > 0 {
            format!("{}{}", esc_unit.repeat(blocks), "x".repeat(rem - 1))
        } else {
            format!("{}{}", esc_unit.repeat(blocks - 1), "x".repeat(9))
        };
        let engine_under = new_engine();
        engine_under.put(probe_entry).unwrap();
        let under_out = dispatch_value_encoded(
            &engine_under,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": under_id,
                "method": "memory.confirm_t2",
                "params": {"memory_id": "t2-esc", "confirmed_by": "owner"}
            }),
        );
        let under_frame = under_out.frame.expect("under frame");
        assert_eq!(under_frame.len(), MAX_FRAME_BYTES - 1);
        assert!(matches!(
            serde_json::from_slice::<RpcResponse>(strip_crlf(&under_frame)).unwrap(),
            RpcResponse::Ok(_)
        ));
    }

    #[test]
    fn all_mutating_rpc_methods_are_atomic_under_oversized_string_rpc_ids() {
        use guanxi_contract::mesh_ops::{LeaseScope, TaskLocality};
        use guanxi_contract::policy::BudgetEnvelope;
        use guanxi_contract::rpc::MemoryQueryRequest;
        use guanxi_contract::task_handoff::TaskId;

        let engine = new_engine();
        // Seed one task so task.append_journal and task.acquire_lease have a target.
        let seeded_task = TaskId::new("t-seed").unwrap();
        engine
            .create_task(TaskSpec {
                task_id: seeded_task.clone(),
                parent_task_id: None,
                goal: "seed".into(),
                acceptance_criteria: vec![],
                budget: BudgetEnvelope {
                    max_usd_micros: 1_000,
                    max_tokens: 1_000,
                    max_wall_time_ms: 1_000,
                    max_steps: 4,
                },
                locality: TaskLocality::LocalBound,
                lease_scope: LeaseScope::FleetLinearizable,
                constraints: vec![],
            })
            .unwrap();
        let events_before = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(100),
            })
            .unwrap()
            .next_seq;

        // Huge string ID leaving only 8 bytes for `"result"` (smaller than any mutator ACK).
        let huge_id = "i".repeat(MAX_FRAME_BYTES - 46);
        assert!(
            ok_result_byte_budget(Some(&RpcId::String(huge_id.clone()))).is_some_and(|b| b < 20)
        );

        let assert_err_32007 = |out: EncodedDispatchOutcome, label: &str| {
            let frame = out.frame.expect("error frame");
            assert!(frame.len() <= MAX_FRAME_BYTES, "{label}: frame > MAX");
            match serde_json::from_slice::<RpcResponse>(strip_crlf(&frame)).unwrap() {
                RpcResponse::Err(err) => {
                    assert_eq!(
                        err.error.code,
                        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                        "{label}: expected -32007"
                    );
                }
                other => panic!("{label}: expected Err(-32007), got {other:?}"),
            }
            assert!(!out.shutdown_requested, "{label}: unexpected shutdown");
        };

        // 1. memory.put
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "memory.put",
                    "params": {
                        "memory_id": "m-atomic",
                        "tier": "T1",
                        "decay_class": "semantic",
                        "content": "hello",
                        "confidence": 0.9,
                        "created_at_ms": 100
                    }
                }),
            ),
            "memory.put",
        );
        assert!(engine
            .query_prompt(&MemoryQueryRequest {
                query: "m-atomic".into(),
                limit: Some(5)
            })
            .unwrap()
            .entries
            .is_empty());

        // 2. task.create
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "task.create",
                    "params": {
                        "task_id": "t-atomic",
                        "goal": "g",
                        "locality": "local_bound",
                        "lease_scope": "LocalSingleNode",
                        "budget": {"max_usd_micros": 1, "max_tokens": 1, "max_wall_time_ms": 1, "max_steps": 1}
                    }
                }),
            ),
            "task.create",
        );
        assert_eq!(
            engine
                .get_handoff(&TaskId::new("t-atomic").unwrap())
                .unwrap_err()
                .code,
            RpcErrorCode::NOT_FOUND
        );

        // 3. task.append_journal
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "task.append_journal",
                    "params": {
                        "entry_id": "e-atomic",
                        "task_id": "t-seed",
                        "step_index": 1,
                        "fencing_epoch": 1,
                        "actor_role": "executor",
                        "summary": "step",
                        "timestamp_ms": 100
                    }
                }),
            ),
            "task.append_journal",
        );
        assert_eq!(engine.get_handoff(&seeded_task).unwrap().from_cycle, 0);

        // 4. task.acquire_lease (FleetLinearizable must not bump epoch on rejection)
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "task.acquire_lease",
                    "params": {
                        "task_id": "t-seed",
                        "scope": "FleetLinearizable",
                        "expected_epoch": 1
                    }
                }),
            ),
            "task.acquire_lease",
        );
        assert_eq!(
            engine
                .get_handoff(&seeded_task)
                .unwrap()
                .fencing_epoch
                .get(),
            1
        );

        // 5. policy.mint_subgrant
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "policy.mint_subgrant",
                    "params": {
                        "parent_grant_id": "root",
                        "request": {
                            "requested_grant_id": "g-atomic",
                            "max_trust": "L1",
                            "allowed_paths": ["/workspace"],
                            "budget": {"max_usd_micros": 1, "max_tokens": 1, "max_wall_time_ms": 1, "max_steps": 1}
                        }
                    }
                }),
            ),
            "policy.mint_subgrant",
        );
        // Grant was not inserted, so a valid normal call with the same ID still succeeds.
        assert!(engine
            .mint_subgrant(&MintSubgrantParams {
                parent_grant_id: "root".into(),
                request: guanxi_contract::policy::SubgrantRequest {
                    requested_grant_id: "g-atomic".into(),
                    max_trust: guanxi_contract::policy::TrustLevel::L1,
                    allowed_paths: vec!["/workspace".into()],
                    budget: BudgetEnvelope {
                        max_usd_micros: 1,
                        max_tokens: 1,
                        max_wall_time_ms: 1,
                        max_steps: 1,
                    },
                    expires_at_ms: None,
                },
            })
            .is_ok());

        // 6. policy.evaluate (L4 SecUI must not enqueue ApprovalRequested on rejection)
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "policy.evaluate",
                    "params": {
                        "action_id": "act-l4-atomic",
                        "task_id": "t-seed",
                        "action_class": "critical_biometric",
                        "required_trust": "L4",
                        "target_resource": "/workspace/file",
                        "context": {"egress_zone": "zero_egress"},
                        "action_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    }
                }),
            ),
            "policy.evaluate L4",
        );

        // 7. vault.resolve_ref (must not bump mock_handle_seq on rejection)
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "vault.resolve_ref",
                    "params": {
                        "vault_ref": "vault://github/pat",
                        "requested_mode": "reverse_proxy_oauth2"
                    }
                }),
            ),
            "vault.resolve_ref",
        );
        let first_handle = engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: None,
                target_origin: None,
                sensitivity_class: None,
            })
            .unwrap();
        assert_eq!(first_handle.handle_id, "mock_handle_1");

        // Verify none of the rejected non-governor mutators emitted stray AG-UI events.
        let events_after_non_gov = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(100),
            })
            .unwrap()
            .next_seq;
        assert_eq!(
            events_after_non_gov, events_before,
            "rejected mutators must not enqueue AG-UI events"
        );

        // 8. governor.pause_all & governor.resume
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "governor.pause_all",
                    "params": {"reason": "r", "requested_by": "u", "unload_vram": false, "issued_at_ms": 1}
                }),
            ),
            "governor.pause_all",
        );
        assert!(!engine.system_health().unwrap().governor_paused);

        engine
            .pause_all(&PauseCommand {
                reason: "r".into(),
                requested_by: "u".into(),
                unload_vram: false,
                issued_at_ms: 1,
            })
            .unwrap();
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "governor.resume"
                }),
            ),
            "governor.resume",
        );
        assert!(engine.system_health().unwrap().governor_paused);
        engine.resume().unwrap();

        // 9. system.shutdown with oversized string ID must not flip shutdown_requested.
        assert_err_32007(
            dispatch_value_encoded(
                &engine,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": huge_id,
                    "method": "system.shutdown"
                }),
            ),
            "system.shutdown",
        );

        // 10. mesh.revoke_peer: 600 KB peer_id + 500 KB string ID falls back cleanly to bounded
        //     display_id using the actual RPC ID budget and succeeds without -32007.
        let long_peer = "p".repeat(600_000);
        let half_meg_id = "r".repeat(500_000);
        let rev_out = dispatch_value_encoded(
            &engine,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": half_meg_id,
                "method": "mesh.revoke_peer",
                "params": {
                    "peer_endpoint_id": long_peer,
                    "reason": "compromised",
                    "issued_at_ms": 100
                }
            }),
        );
        let rev_frame = rev_out.frame.expect("revoke ok frame");
        assert!(rev_frame.len() <= MAX_FRAME_BYTES);
        match serde_json::from_slice::<RpcResponse>(strip_crlf(&rev_frame)).unwrap() {
            RpcResponse::Ok(ok) => {
                let ack: guanxi_contract::mesh_ops::PeerRevokeAck =
                    serde_json::from_value(ok.result).unwrap();
                assert!(ack.revoked);
                assert!(ack.peer_endpoint_id.contains("#h:"));
            }
            other => panic!("mesh.revoke_peer must fall back to display_id, got {other:?}"),
        }
    }
}
