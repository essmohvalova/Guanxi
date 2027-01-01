//! Redacted client error type and transport I/O error mapping.

use std::fmt;
use std::io;

use guanxi_contract::rpc::RpcErrorObject;

/// Error returned by [`super::GuanxidRpcClient`] operations.
///
/// Both [`fmt::Debug`] and [`fmt::Display`] redact untrusted wire error messages and payload data
/// so caller-interpolated or sensitive values cannot leak into diagnostic logs. Callers that need
/// structured error details can still match on [`ClientError::Rpc`] directly.
pub enum ClientError {
    /// Invalid client configuration or call argument (e.g., zero/overflowing timeout,
    /// non-loopback address, canonical `SUN_LEN` overflow, or invalid `MemoryEntry`).
    InvalidConfig(String),
    /// Connect, read, or write timed out (`TimedOut` or `WouldBlock`).
    Timeout,
    /// Peer closed or reset the connection before completing the exchange.
    Disconnected(String),
    /// Other transport-level I/O error.
    Io(io::Error),
    /// Framing, UTF-8, duplicate-key/JSON-RPC 2.0 envelope, XOR `result`/`error`, or `id`
    /// mismatch error (also returned for outbound requests exceeding `MAX_FRAME_BYTES`).
    Protocol(String),
    /// Application-level JSON-RPC 2.0 error returned by `guanxid` (connection remains usable).
    Rpc(RpcErrorObject),
    /// Failed to serialize request parameters, decode a typed response DTO, or satisfy response
    /// tier/quarantine/limit/correlation-ID invariants (connection remains usable).
    Serialization(String),
    /// Connection was closed via [`super::GuanxidRpcClient::shutdown`], exhausted its `u64`
    /// request ID sequence, or was poisoned by a prior fatal error.
    Closed(String),
}

impl fmt::Debug for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => f.debug_tuple("InvalidConfig").field(msg).finish(),
            Self::Timeout => f.write_str("Timeout"),
            Self::Disconnected(msg) => f.debug_tuple("Disconnected").field(msg).finish(),
            Self::Io(err) => f.debug_tuple("Io").field(err).finish(),
            Self::Protocol(msg) => f.debug_tuple("Protocol").field(msg).finish(),
            Self::Rpc(err) => f
                .debug_struct("Rpc")
                .field("code", &err.code)
                .field("message", &"<redacted>")
                .field("data", &err.data.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Serialization(msg) => f.debug_tuple("Serialization").field(msg).finish(),
            Self::Closed(msg) => f.debug_tuple("Closed").field(msg).finish(),
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid RPC client configuration: {msg}"),
            Self::Timeout => f.write_str("RPC transport operation timed out"),
            Self::Disconnected(msg) => write!(f, "RPC peer disconnected: {msg}"),
            Self::Io(err) => write!(f, "RPC transport I/O error: {err}"),
            Self::Protocol(msg) => write!(f, "JSON-RPC protocol error: {msg}"),
            Self::Rpc(err) => write!(f, "JSON-RPC error [{}] (<redacted>)", err.code),
            Self::Serialization(msg) => write!(f, "RPC DTO serialization error: {msg}"),
            Self::Closed(msg) => write!(f, "RPC client connection is closed: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

pub(crate) fn map_connect_io_error(err: io::Error) -> ClientError {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ClientError::Timeout
    } else {
        ClientError::Io(err)
    }
}

pub(crate) fn map_transport_io_error(err: io::Error) -> ClientError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ClientError::Timeout,
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof => ClientError::Disconnected(err.to_string()),
        _ => ClientError::Io(err),
    }
}
