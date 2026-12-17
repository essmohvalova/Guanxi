//! Thin synchronous NDJSON JSON-RPC 2.0 client for `guanxid` (`Contract v0.9.0`).
//!
//! Strictly depends only on `guanxi-contract` and `serde_json` (zero `guanxid` or async runtime
//! dependencies), enforces bounded `<= 1 MiB` streaming frame reads and deadline-bounded writes,
//! maps `WouldBlock`/`TimedOut` consistently across macOS and Linux `SO_RCVTIMEO`/`SO_SNDTIMEO`,
//! and poisons the connection on unrecoverable transport or protocol desynchronization while
//! keeping it reusable after application-level [`ClientError::Rpc`] responses.

#[cfg(unix)]
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::{mpsc, Mutex, OnceLock};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
const MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH: usize = 2;
#[cfg(unix)]
const MAX_CONCURRENT_UNIX_CONNECTS_TOTAL: usize = 32;

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum UnixConnectKey {
    Inode { dev: u64, ino: u64 },
}

#[cfg(unix)]
fn resolve_canonical_unix_target(path: &Path) -> io::Result<(PathBuf, UnixConnectKey)> {
    let canonical = std::fs::canonicalize(path)?;
    let meta = std::fs::symlink_metadata(&canonical)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket target changed to a symlink during connect",
        ));
    }
    Ok((
        canonical,
        UnixConnectKey::Inode {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    ))
}

#[cfg(unix)]
#[derive(Default)]
struct UnixConnectTracker {
    total: usize,
    per_raw_path: BTreeMap<PathBuf, usize>,
    per_target: BTreeMap<UnixConnectKey, usize>,
}

#[cfg(unix)]
fn unix_connect_tracker() -> &'static Mutex<UnixConnectTracker> {
    static TRACKER: OnceLock<Mutex<UnixConnectTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(UnixConnectTracker::default()))
}

#[cfg(unix)]
struct UnixConnectPermit {
    raw_path: PathBuf,
    target: Option<UnixConnectKey>,
}

#[cfg(unix)]
impl UnixConnectPermit {
    fn try_acquire_raw(path: &Path) -> Option<Self> {
        let mut guard = match unix_connect_tracker().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.total >= MAX_CONCURRENT_UNIX_CONNECTS_TOTAL {
            return None;
        }
        let raw_path = path.to_path_buf();
        let entry = guard.per_raw_path.entry(raw_path.clone()).or_insert(0);
        if *entry >= MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH {
            if *entry == 0 {
                guard.per_raw_path.remove(&raw_path);
            }
            return None;
        }
        *entry += 1;
        guard.total += 1;
        Some(Self {
            raw_path,
            target: None,
        })
    }

    fn try_claim_target(&mut self, key: UnixConnectKey) -> bool {
        let mut guard = match unix_connect_tracker().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.per_target.entry(key).or_insert(0);
        if *entry >= MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH {
            if *entry == 0 {
                guard.per_target.remove(&key);
            }
            return false;
        }
        *entry += 1;
        self.target = Some(key);
        true
    }
}

#[cfg(unix)]
impl Drop for UnixConnectPermit {
    fn drop(&mut self) {
        let mut guard = match unix_connect_tracker().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.total = guard.total.saturating_sub(1);
        if let Some(count) = guard.per_raw_path.get_mut(&self.raw_path) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_raw_path.remove(&self.raw_path);
            }
        }
        if let Some(ref target) = self.target {
            if let Some(count) = guard.per_target.get_mut(target) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.per_target.remove(target);
                }
            }
        }
    }
}

use guanxi_contract::agui::{
    AgUiEvent, PanelActionAck, PanelActionCallback, StructuredPanel, StructuredPanelNode,
    MAX_FIELD_OPTIONS, MAX_FORM_FIELDS, MAX_KV_ITEMS, MAX_MARKDOWN_BYTES, MAX_PANEL_DEPTH,
    MAX_PANEL_NODES, MAX_PANEL_TEXT_BYTES, MAX_TABLE_CELLS, MAX_TABLE_COLS, MAX_TABLE_ROWS,
};
use guanxi_contract::capability::{CapabilityInvocation, CapabilityInvocationResult};
use guanxi_contract::governor::{PauseAck, PauseCommand, ResourceSnapshot, ResumeAck};
use guanxi_contract::memory_otel::MemoryEntry;
use guanxi_contract::mesh_ops::{PeerRevokeAck, PeerRevokeCommand};
use guanxi_contract::policy::{ActionEnvelope, GrantToken, PolicyDecision};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, AppendJournalAck, CapabilityListResponse, ConfirmT2Request,
    HealthResponse, LeaseGrant, MemoryPutAck, MemoryQueryRequest, MemoryQueryResponse,
    MintSubgrantParams, PollEventsRequest, PollEventsResponse, RpcErrorObject, RpcId, RpcMethod,
    RpcRequest, RpcRequestId, RpcResponse, ShutdownAck, ShutdownRequest, TaskIdParams, TaskRecord,
    VersionResponse, JSONRPC_VERSION, MAX_FRAME_BYTES,
};
use guanxi_contract::task_handoff::{HandoffEnvelope, TaskId, TaskJournalEntry, TaskSpec};
use guanxi_contract::vault_ipc::{VaultResolveRequest, VaultResolveResult};

/// Error returned by [`GuanxidRpcClient`] operations.
///
/// Both [`fmt::Debug`] and [`fmt::Display`] redact untrusted wire error messages and payload data
/// so caller-interpolated or sensitive values cannot leak into diagnostic logs. Callers that need
/// structured error details can still match on [`ClientError::Rpc`] directly.
pub enum ClientError {
    /// Invalid client configuration or call argument (e.g., zero/overflowing timeout or non-loopback address).
    InvalidConfig(String),
    /// Connect, read, or write timed out (`TimedOut` or `WouldBlock`).
    Timeout,
    /// Peer closed or reset the connection before completing the exchange.
    Disconnected(String),
    /// Other transport-level I/O error.
    Io(io::Error),
    /// Framing, UTF-8, JSON-RPC 2.0 envelope, XOR `result`/`error`, or `id` mismatch error.
    Protocol(String),
    /// Application-level JSON-RPC 2.0 error returned by `guanxid` (connection remains usable).
    Rpc(RpcErrorObject),
    /// Failed to serialize request parameters or deserialize a typed response DTO.
    Serialization(String),
    /// Connection was closed via [`GuanxidRpcClient::shutdown`] or poisoned by a prior fatal error.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    Open,
    Closed,
    Poisoned,
}

enum TransportStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl TransportStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_read_timeout(timeout),
            Self::Tcp(s) => s.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_write_timeout(timeout),
            Self::Tcp(s) => s.set_write_timeout(timeout),
        }
    }

    fn shutdown_both(&self) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

/// Typed synchronous NDJSON JSON-RPC 2.0 client for `guanxid`.
pub struct GuanxidRpcClient {
    reader: BufReader<TransportStream>,
    writer: TransportStream,
    next_id: u64,
    timeout: Duration,
    state: ClientState,
}

impl fmt::Debug for GuanxidRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuanxidRpcClient")
            .field("next_id", &self.next_id)
            .field("timeout", &self.timeout)
            .field("state", &self.state)
            .finish()
    }
}

fn require_string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> Result<(), ClientError> {
    let Some(val) = obj.get(key) else {
        return Ok(());
    };
    if !val.is_string() {
        return Err(ClientError::Serialization(format!(
            "expected JSON string for {ctx}.{key}"
        )));
    }
    Ok(())
}

fn require_object_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<&'a serde_json::Map<String, serde_json::Value>>, ClientError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    val.as_object().map(Some).ok_or_else(|| {
        ClientError::Serialization(format!("expected JSON object for {ctx}.{key}"))
    })
}

fn require_opt_object_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<&'a serde_json::Map<String, serde_json::Value>>, ClientError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_object().map(Some).ok_or_else(|| {
        ClientError::Serialization(format!("expected JSON object or null for {ctx}.{key}"))
    })
}

fn require_array_of_objects_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<&'a [serde_json::Value]>, ClientError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    let Some(items) = val.as_array() else {
        return Ok(None);
    };
    for item in items {
        if !item.is_object() {
            return Err(ClientError::Serialization(format!(
                "expected JSON object elements in {ctx}.{key}"
            )));
        }
    }
    Ok(Some(items.as_slice()))
}

fn validate_panel_nodes(nodes: &[serde_json::Value]) -> Result<(), ClientError> {
    let mut stack: Vec<&serde_json::Value> = nodes.iter().collect();
    while let Some(node_val) = stack.pop() {
        let Some(node) = node_val.as_object() else {
            return Err(ClientError::Serialization(
                "expected JSON object for StructuredPanelNode".into(),
            ));
        };
        match node.get("node_type").and_then(serde_json::Value::as_str) {
            Some("card") => {
                if let Some(children) =
                    require_array_of_objects_field(node, "children", "StructuredPanelNode::Card")?
                {
                    stack.extend(children.iter());
                }
            }
            Some("key_value") => {
                require_array_of_objects_field(node, "items", "StructuredPanelNode::KeyValue")?;
            }
            Some("form") => {
                if let Some(fields) =
                    require_array_of_objects_field(node, "fields", "StructuredPanelNode::Form")?
                {
                    for field in fields {
                        if let Some(fobj) = field.as_object() {
                            require_string_field(fobj, "field_type", "FormField")?;
                        }
                    }
                }
            }
            Some("action_button") => {
                require_string_field(node, "style", "StructuredPanelNode::ActionButton")?;
            }
            Some("markdown") | Some("table") => {}
            _ => {}
        }
    }
    Ok(())
}

/// Validates that the top-level JSON value, every schema-defined nested struct field (including
/// recursive `Card.children`), and every string-valued wire enum for `method` match their JSON
/// Schema types (rejecting positional arrays for structs and map-encoded unit enums such as
/// `{"allow": null}`), dispatching strictly by `event_type`/`node_type` so additive unknown
/// fields on any variant remain `N-1` forward compatible.
fn validate_typed_dto_shape(
    method: RpcMethod,
    raw: &serde_json::Value,
) -> Result<(), ClientError> {
    let Some(obj) = raw.as_object() else {
        return Err(ClientError::Serialization(format!(
            "expected JSON object for {}",
            method.as_str()
        )));
    };
    match method {
        RpcMethod::PolicyEvaluate => {
            require_string_field(obj, "effect", "PolicyDecision")?;
        }
        RpcMethod::PolicyMintSubgrant => {
            require_string_field(obj, "max_trust", "GrantToken")?;
            require_object_field(obj, "budget", "GrantToken")?;
        }
        RpcMethod::VaultResolveRef => {
            require_string_field(obj, "mode", "VaultResolveResult")?;
        }
        RpcMethod::TaskCreate => {
            require_string_field(obj, "state", "TaskRecord")?;
            if let Some(spec) = require_object_field(obj, "spec", "TaskRecord")? {
                require_string_field(spec, "locality", "TaskSpec")?;
                require_string_field(spec, "lease_scope", "TaskSpec")?;
                require_object_field(spec, "budget", "TaskSpec")?;
            }
        }
        RpcMethod::TaskGetHandoff => {
            require_opt_object_field(obj, "compaction", "HandoffEnvelope")?;
        }
        RpcMethod::TaskAcquireLease => {
            require_string_field(obj, "scope", "LeaseGrant")?;
        }
        RpcMethod::MemoryPut => {
            require_string_field(obj, "tier", "MemoryPutAck")?;
        }
        RpcMethod::MemoryQueryPrompt => {
            if let Some(entries) =
                require_array_of_objects_field(obj, "entries", "MemoryQueryResponse")?
            {
                for entry in entries {
                    if let Some(eobj) = entry.as_object() {
                        require_string_field(eobj, "tier", "MemoryEntry")?;
                        require_string_field(eobj, "decay_class", "MemoryEntry")?;
                    }
                }
            }
        }
        RpcMethod::MemoryConfirmT2 => {
            require_string_field(obj, "tier", "MemoryEntry")?;
            require_string_field(obj, "decay_class", "MemoryEntry")?;
        }
        RpcMethod::GovernorPauseAll => {
            require_string_field(obj, "phase_reached", "PauseAck")?;
        }
        RpcMethod::CapabilityList => {
            if let Some(caps) =
                require_array_of_objects_field(obj, "capabilities", "CapabilityListResponse")?
            {
                for cap in caps {
                    if let Some(cobj) = cap.as_object() {
                        require_string_field(cobj, "required_trust", "CapabilityManifest")?;
                        require_string_field(cobj, "scope", "CapabilityManifest")?;
                    }
                }
            }
        }
        RpcMethod::AgUiPollEvents => {
            if let Some(events) =
                require_array_of_objects_field(obj, "events", "PollEventsResponse")?
            {
                for env_val in events {
                    let Some(env) = env_val.as_object() else {
                        continue;
                    };
                    if let Some(event) = require_object_field(env, "event", "AgUiEnvelope")? {
                        match event.get("event_type").and_then(serde_json::Value::as_str) {
                            Some("task_status_updated") => {
                                require_string_field(event, "state", "AgUiEvent::TaskStatusUpdated")?;
                            }
                            Some("agent_action_logged") => {
                                if let Some(entry) = require_object_field(
                                    event,
                                    "entry",
                                    "AgUiEvent::AgentActionLogged",
                                )? {
                                    require_string_field(entry, "actor_role", "TaskJournalEntry")?;
                                    if let Some(verdict) =
                                        require_opt_object_field(entry, "verdict", "TaskJournalEntry")?
                                    {
                                        require_string_field(verdict, "outcome", "VerifierVerdict")?;
                                    }
                                }
                            }
                            Some("verifier_verdict_emitted") => {
                                if let Some(verdict) = require_object_field(
                                    event,
                                    "verdict",
                                    "AgUiEvent::VerifierVerdictEmitted",
                                )? {
                                    require_string_field(verdict, "outcome", "VerifierVerdict")?;
                                }
                            }
                            Some("resource_snapshot_updated") => {
                                require_object_field(
                                    event,
                                    "snapshot",
                                    "AgUiEvent::ResourceSnapshotUpdated",
                                )?;
                            }
                            Some("structured_panel_rendered") => {
                                if let Some(panel) = require_object_field(
                                    event,
                                    "panel",
                                    "AgUiEvent::StructuredPanelRendered",
                                )? {
                                    if let Some(nodes) = require_array_of_objects_field(
                                        panel,
                                        "nodes",
                                        "StructuredPanel",
                                    )? {
                                        validate_panel_nodes(nodes)?;
                                    }
                                }
                            }
                            Some("approval_requested") => {
                                require_string_field(
                                    event,
                                    "trust_level",
                                    "AgUiEvent::ApprovalRequested",
                                )?;
                            }
                            Some("t2_proposal_queued") => {
                                if let Some(entry) = require_object_field(
                                    event,
                                    "entry",
                                    "AgUiEvent::T2ProposalQueued",
                                )? {
                                    require_string_field(entry, "tier", "MemoryEntry")?;
                                    require_string_field(entry, "decay_class", "MemoryEntry")?;
                                }
                            }
                            Some("peer_quota_updated") => {
                                if let Some(entry) = require_object_field(
                                    event,
                                    "entry",
                                    "AgUiEvent::PeerQuotaUpdated",
                                )? {
                                    require_string_field(entry, "state", "PeerQuotaLedgerEntry")?;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        RpcMethod::SystemHealth
        | RpcMethod::SystemVersion
        | RpcMethod::SystemShutdown
        | RpcMethod::TaskAppendJournal
        | RpcMethod::GovernorResume
        | RpcMethod::GovernorSnapshot
        | RpcMethod::CapabilityInvoke
        | RpcMethod::MeshRevokePeer
        | RpcMethod::AgUiSubmitPanelAction => {}
    }
    Ok(())
}

macro_rules! call_typed_no_params {
    ($self:expr, $method:expr, $resp_ty:ty) => {{
        let raw = $self.call_method($method, None)?;
        validate_typed_dto_shape($method, &raw)?;
        serde_json::from_value::<$resp_ty>(raw)
            .map_err(|_| ClientError::Serialization(concat!("failed to decode ", stringify!($resp_ty)).into()))
    }};
}

macro_rules! call_typed_with_params {
    ($self:expr, $method:expr, $params:expr, $resp_ty:ty) => {{
        let params_val = serde_json::to_value($params)
            .map_err(|_| ClientError::Serialization(concat!("failed to encode params for ", stringify!($method)).into()))?;
        let raw = $self.call_method($method, Some(params_val))?;
        validate_typed_dto_shape($method, &raw)?;
        serde_json::from_value::<$resp_ty>(raw)
            .map_err(|_| ClientError::Serialization(concat!("failed to decode ", stringify!($resp_ty)).into()))
    }};
}

impl GuanxidRpcClient {
    /// Connects to a local `guanxid` Unix domain socket (`#[cfg(unix)]`).
    ///
    /// Rejects `timeout.is_zero()` and overflowing durations strictly before opening any socket,
    /// canonicalizes symlink aliases once inside the deadline-bounded helper, checks `(st_dev, st_ino)`
    /// via `symlink_metadata`, re-checks the absolute deadline before initiating `UnixStream::connect`
    /// on the canonicalized path, and caps concurrent helpers per target and globally.
    /// Note: without OS fd-pinned or interruptible `connect(2)` in safe Rust stdlib, concurrent
    /// rename/replacement of the canonical path itself and an already-blocking kernel `connect(2)`
    /// syscall remain best-effort POSIX kernel boundaries.
    #[cfg(unix)]
    pub fn connect_unix(path: impl AsRef<Path>, timeout: Duration) -> Result<Self, ClientError> {
        validate_timeout(timeout)?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| ClientError::InvalidConfig("timeout overflows monotonic clock".into()))?;
        let path_owned = path.as_ref().to_path_buf();
        let mut permit =
            UnixConnectPermit::try_acquire_raw(&path_owned).ok_or(ClientError::Timeout)?;
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name("guanxid-unix-connect".into())
            .spawn(move || {
                if Instant::now() >= deadline {
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Unix connect deadline expired before path resolution",
                    )));
                    return;
                }
                let (connect_path, target_key) = match resolve_canonical_unix_target(&path_owned) {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = tx.send(Err(err));
                        return;
                    }
                };
                if Instant::now() >= deadline {
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Unix connect deadline expired after path resolution",
                    )));
                    return;
                }
                if !permit.try_claim_target(target_key) {
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "too many concurrent Unix connects to target socket",
                    )));
                    return;
                }
                if Instant::now() >= deadline {
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Unix connect deadline expired before socket connect",
                    )));
                    return;
                }
                let res = UnixStream::connect(&connect_path);
                if Instant::now() >= deadline {
                    drop(res);
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Unix connect completed after deadline",
                    )));
                    return;
                }
                // If the caller already timed out, dropping the SendError closes the socket.
                let _ = tx.send(res);
                drop(permit);
            })
            .map_err(ClientError::Io)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::Timeout);
        }
        let stream = match rx.recv_timeout(remaining) {
            Ok(res) => {
                if Instant::now() >= deadline {
                    drop(res);
                    return Err(ClientError::Timeout);
                }
                res.map_err(map_connect_io_error)?
            }
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(ClientError::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(ClientError::Io(io::Error::other(
                    "Unix connect helper thread terminated unexpectedly",
                )));
            }
        };
        stream
            .set_read_timeout(Some(timeout))
            .map_err(ClientError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(ClientError::Io)?;
        let writer = stream.try_clone().map_err(ClientError::Io)?;
        if Instant::now() >= deadline {
            return Err(ClientError::Timeout);
        }
        Ok(Self {
            reader: BufReader::new(TransportStream::Unix(stream)),
            writer: TransportStream::Unix(writer),
            next_id: 1,
            timeout,
            state: ClientState::Open,
        })
    }

    /// Connects to a local loopback `guanxid` TCP endpoint (e.g. `127.0.0.1:<port>` or `[::1]:<port>`).
    ///
    /// Rejects `timeout.is_zero()`, overflowing durations, and any non-loopback IP strictly before
    /// opening any socket.
    pub fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<Self, ClientError> {
        validate_timeout(timeout)?;
        if !addr.ip().is_loopback() {
            return Err(ClientError::InvalidConfig(format!(
                "refusing non-loopback TCP address {addr}: only loopback addresses are permitted"
            )));
        }
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(map_connect_io_error)?;
        stream.set_nodelay(true).map_err(ClientError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(ClientError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(ClientError::Io)?;
        let writer = stream.try_clone().map_err(ClientError::Io)?;
        Ok(Self {
            reader: BufReader::new(TransportStream::Tcp(stream)),
            writer: TransportStream::Tcp(writer),
            next_id: 1,
            timeout,
            state: ClientState::Open,
        })
    }

    /// Returns `true` when the underlying connection is still open and usable.
    pub fn is_open(&self) -> bool {
        self.state == ClientState::Open
    }

    /// Sends a raw JSON-RPC 2.0 request for `method` with optional `params` and returns the
    /// decoded `result` value.
    ///
    /// Useful for negative wire-protocol tests (such as bypassing client-side `VaultRef::parse`).
    pub fn call_raw(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        if method.is_empty() || method.trim() != method {
            return Err(ClientError::InvalidConfig(
                "RPC method name must be non-empty and trimmed".into(),
            ));
        }
        self.send_request(method, params)
    }

    fn call_method(
        &mut self,
        method: RpcMethod,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        self.send_request(method.as_str(), params)
    }

    fn poison(&mut self) {
        self.state = ClientState::Poisoned;
        self.writer.shutdown_both();
    }

    fn compute_deadline(&self) -> Result<Instant, ClientError> {
        Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| ClientError::InvalidConfig("timeout overflows monotonic clock".into()))
    }

    fn send_request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        match self.state {
            ClientState::Open => {}
            ClientState::Closed => {
                return Err(ClientError::Closed("connection was closed by shutdown".into()));
            }
            ClientState::Poisoned => {
                return Err(ClientError::Closed(
                    "connection was poisoned after an earlier transport or protocol error".into(),
                ));
            }
        }

        let request_id_num = self.next_id;
        let next_id = request_id_num.checked_add(1).ok_or_else(|| {
            ClientError::Closed("JSON-RPC request id sequence exhausted".into())
        })?;

        let expected_id = RpcId::Number(request_id_num);
        let req = RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcRequestId::Value(expected_id.clone()),
            method: method.to_owned(),
            params,
        };

        let mut wire = serde_json::to_vec(&req)
            .map_err(|_| ClientError::Serialization("failed to serialize JSON-RPC request".into()))?;
        wire.push(b'\n');
        if wire.len() > MAX_FRAME_BYTES {
            return Err(ClientError::Protocol(format!(
                "outgoing JSON-RPC request exceeds {MAX_FRAME_BYTES} byte frame limit"
            )));
        }

        let deadline = self.compute_deadline()?;
        self.next_id = next_id;

        self.write_bounded_frame(&wire, deadline)?;

        let raw_frame = self.read_bounded_frame(deadline)?;
        let line = strip_crlf(&raw_frame);

        let text = match std::str::from_utf8(line) {
            Ok(s) => s,
            Err(_) => {
                self.poison();
                return Err(ClientError::Protocol(
                    "invalid UTF-8 sequence in JSON-RPC response frame".into(),
                ));
            }
        };

        if text.trim().is_empty() {
            self.poison();
            return Err(ClientError::Protocol("empty JSON-RPC response frame".into()));
        }

        let raw_val: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => {
                self.poison();
                return Err(ClientError::Protocol(
                    "invalid JSON-RPC 2.0 response envelope".into(),
                ));
            }
        };

        // JSON-RPC 2.0 §5.1 strictly requires `error` to be a JSON object (rejecting positional
        // arrays that derived serde structs would otherwise accept).
        let Some(raw_obj) = raw_val.as_object() else {
            self.poison();
            return Err(ClientError::Protocol(
                "JSON-RPC 2.0 response must be a JSON object".into(),
            ));
        };
        if let Some(err_val) = raw_obj.get("error") {
            if !err_val.is_object() {
                self.poison();
                return Err(ClientError::Protocol(
                    "JSON-RPC 2.0 response `error` field must be a JSON object".into(),
                ));
            }
        }

        let response: RpcResponse = match serde_json::from_value(raw_val) {
            Ok(resp) => resp,
            Err(_) => {
                self.poison();
                return Err(ClientError::Protocol(
                    "invalid JSON-RPC 2.0 response envelope".into(),
                ));
            }
        };

        let (resp_version, resp_id) = match &response {
            RpcResponse::Ok(ok) => (ok.jsonrpc.as_str(), &ok.id),
            RpcResponse::Err(err) => (err.jsonrpc.as_str(), &err.id),
        };

        if resp_version != JSONRPC_VERSION {
            self.poison();
            return Err(ClientError::Protocol(
                "JSON-RPC response has invalid jsonrpc version (expected \"2.0\")".into(),
            ));
        }

        if resp_id.as_ref() != Some(&expected_id) {
            self.poison();
            return Err(ClientError::Protocol(
                "JSON-RPC response id does not match request id".into(),
            ));
        }

        match response {
            RpcResponse::Ok(ok) => Ok(ok.result),
            RpcResponse::Err(err) => Err(ClientError::Rpc(err.error)),
        }
    }

    fn write_bounded_frame(&mut self, mut remaining: &[u8], deadline: Instant) -> Result<(), ClientError> {
        while !remaining.is_empty() {
            let rem_time = deadline.saturating_duration_since(Instant::now());
            if rem_time.is_zero() {
                self.poison();
                return Err(ClientError::Timeout);
            }
            if let Err(err) = self.writer.set_write_timeout(Some(rem_time)) {
                self.poison();
                return Err(ClientError::Io(err));
            }

            match self.writer.write(remaining) {
                Ok(0) => {
                    self.poison();
                    return Err(ClientError::Disconnected(
                        "socket closed while writing JSON-RPC request".into(),
                    ));
                }
                Ok(n) => {
                    remaining = &remaining[n..];
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.poison();
                    return Err(map_transport_io_error(err));
                }
            }
        }

        loop {
            let rem_time = deadline.saturating_duration_since(Instant::now());
            if rem_time.is_zero() {
                self.poison();
                return Err(ClientError::Timeout);
            }
            if let Err(err) = self.writer.set_write_timeout(Some(rem_time)) {
                self.poison();
                return Err(ClientError::Io(err));
            }

            match self.writer.flush() {
                Ok(()) => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.poison();
                    return Err(map_transport_io_error(err));
                }
            }
        }

        Ok(())
    }

    fn read_bounded_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, ClientError> {
        let mut buf = Vec::new();

        loop {
            let rem_time = deadline.saturating_duration_since(Instant::now());
            if rem_time.is_zero() {
                self.poison();
                return Err(ClientError::Timeout);
            }

            let remaining_budget = (MAX_FRAME_BYTES + 1).saturating_sub(buf.len());
            if remaining_budget == 0 {
                self.poison();
                return Err(ClientError::Protocol(format!(
                    "JSON-RPC response frame exceeds {MAX_FRAME_BYTES} byte limit"
                )));
            }

            if self.reader.buffer().is_empty() {
                if let Err(err) = self.reader.get_ref().set_read_timeout(Some(rem_time)) {
                    self.poison();
                    return Err(ClientError::Io(err));
                }
            }

            let available = match self.reader.fill_buf() {
                Ok(chunk) => chunk,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.poison();
                    return Err(map_transport_io_error(err));
                }
            };

            if Instant::now() >= deadline {
                self.poison();
                return Err(ClientError::Timeout);
            }

            if available.is_empty() {
                self.poison();
                if buf.is_empty() {
                    return Err(ClientError::Disconnected(
                        "peer closed connection before sending JSON-RPC response".into(),
                    ));
                }
                return Err(ClientError::Protocol(
                    "unexpected EOF before trailing newline in JSON-RPC response".into(),
                ));
            }

            let window = &available[..available.len().min(remaining_budget)];
            if let Some(nl_pos) = window.iter().position(|&b| b == b'\n') {
                let used = nl_pos + 1;
                buf.extend_from_slice(&window[..used]);
                self.reader.consume(used);
                if buf.len() > MAX_FRAME_BYTES {
                    self.poison();
                    return Err(ClientError::Protocol(format!(
                        "JSON-RPC response frame exceeds {MAX_FRAME_BYTES} byte limit"
                    )));
                }
                break;
            }

            let used = window.len();
            buf.extend_from_slice(window);
            self.reader.consume(used);
            if buf.len() > MAX_FRAME_BYTES {
                self.poison();
                return Err(ClientError::Protocol(format!(
                    "JSON-RPC response frame exceeds {MAX_FRAME_BYTES} byte limit"
                )));
            }
        }

        Ok(buf)
    }

    // -------------------------------------------------------------------------
    // System introspection & lifecycle (3 methods)
    // -------------------------------------------------------------------------

    /// Calls `system.health`.
    pub fn health(&mut self) -> Result<HealthResponse, ClientError> {
        call_typed_no_params!(self, RpcMethod::SystemHealth, HealthResponse)
    }

    /// Calls `system.version`.
    pub fn version(&mut self) -> Result<VersionResponse, ClientError> {
        call_typed_no_params!(self, RpcMethod::SystemVersion, VersionResponse)
    }

    /// Calls `system.shutdown`, then best-effort closes the socket and marks the client closed.
    pub fn shutdown(&mut self, req: &ShutdownRequest) -> Result<ShutdownAck, ClientError> {
        let ack: ShutdownAck =
            call_typed_with_params!(self, RpcMethod::SystemShutdown, req, ShutdownAck)?;
        self.writer.shutdown_both();
        self.state = ClientState::Closed;
        Ok(ack)
    }

    // -------------------------------------------------------------------------
    // Policy port (2 methods)
    // -------------------------------------------------------------------------

    /// Calls `policy.evaluate`.
    pub fn evaluate_policy(
        &mut self,
        envelope: &ActionEnvelope,
    ) -> Result<PolicyDecision, ClientError> {
        call_typed_with_params!(self, RpcMethod::PolicyEvaluate, envelope, PolicyDecision)
    }

    /// Calls `policy.mint_subgrant`.
    pub fn mint_subgrant(
        &mut self,
        params: &MintSubgrantParams,
    ) -> Result<GrantToken, ClientError> {
        call_typed_with_params!(self, RpcMethod::PolicyMintSubgrant, params, GrantToken)
    }

    // -------------------------------------------------------------------------
    // Vault port (1 method)
    // -------------------------------------------------------------------------

    /// Calls `vault.resolve_ref`.
    pub fn resolve_vault_ref(
        &mut self,
        req: &VaultResolveRequest,
    ) -> Result<VaultResolveResult, ClientError> {
        call_typed_with_params!(self, RpcMethod::VaultResolveRef, req, VaultResolveResult)
    }

    // -------------------------------------------------------------------------
    // Task & Handoff port (4 methods)
    // -------------------------------------------------------------------------

    /// Calls `task.create`.
    pub fn create_task(&mut self, spec: &TaskSpec) -> Result<TaskRecord, ClientError> {
        call_typed_with_params!(self, RpcMethod::TaskCreate, spec, TaskRecord)
    }

    /// Calls `task.append_journal`.
    pub fn append_journal(
        &mut self,
        entry: &TaskJournalEntry,
    ) -> Result<AppendJournalAck, ClientError> {
        call_typed_with_params!(self, RpcMethod::TaskAppendJournal, entry, AppendJournalAck)
    }

    /// Calls `task.get_handoff`.
    pub fn get_handoff(&mut self, task_id: &TaskId) -> Result<HandoffEnvelope, ClientError> {
        let params = TaskIdParams {
            task_id: task_id.clone(),
        };
        call_typed_with_params!(self, RpcMethod::TaskGetHandoff, &params, HandoffEnvelope)
    }

    /// Calls `task.acquire_lease`.
    pub fn acquire_lease(
        &mut self,
        req: &AcquireLeaseRequest,
    ) -> Result<LeaseGrant, ClientError> {
        call_typed_with_params!(self, RpcMethod::TaskAcquireLease, req, LeaseGrant)
    }

    // -------------------------------------------------------------------------
    // Memory port (3 methods)
    // -------------------------------------------------------------------------

    /// Calls `memory.put`.
    pub fn put_memory(&mut self, entry: &MemoryEntry) -> Result<MemoryPutAck, ClientError> {
        call_typed_with_params!(self, RpcMethod::MemoryPut, entry, MemoryPutAck)
    }

    /// Calls `memory.query_prompt`, enforcing [`MemoryEntry::validate`] and prompt-context
    /// quarantine (`T2_PROPOSED` entries are never returned to the orchestrator prompt loop).
    pub fn query_prompt_memory(
        &mut self,
        req: &MemoryQueryRequest,
    ) -> Result<MemoryQueryResponse, ClientError> {
        let resp: MemoryQueryResponse = call_typed_with_params!(
            self,
            RpcMethod::MemoryQueryPrompt,
            req,
            MemoryQueryResponse
        )?;
        for entry in &resp.entries {
            entry.validate().map_err(|_| {
                ClientError::Serialization("MemoryEntry failed contract validation".into())
            })?;
            if !crate::include_in_context(entry.tier) {
                return Err(ClientError::Serialization(
                    "MemoryQueryResponse contains quarantined memory entry not eligible for prompt context"
                        .into(),
                ));
            }
        }
        Ok(resp)
    }

    /// Calls `memory.confirm_t2` and enforces [`MemoryEntry::validate`] on the returned entry.
    pub fn confirm_t2_memory(
        &mut self,
        req: &ConfirmT2Request,
    ) -> Result<MemoryEntry, ClientError> {
        let entry: MemoryEntry =
            call_typed_with_params!(self, RpcMethod::MemoryConfirmT2, req, MemoryEntry)?;
        entry.validate().map_err(|_| {
            ClientError::Serialization("MemoryEntry failed contract validation".into())
        })?;
        Ok(entry)
    }

    // -------------------------------------------------------------------------
    // Governor port (3 methods)
    // -------------------------------------------------------------------------

    /// Calls `governor.pause_all`.
    pub fn pause_all(&mut self, cmd: &PauseCommand) -> Result<PauseAck, ClientError> {
        call_typed_with_params!(self, RpcMethod::GovernorPauseAll, cmd, PauseAck)
    }

    /// Calls `governor.resume`.
    pub fn resume(&mut self) -> Result<ResumeAck, ClientError> {
        call_typed_no_params!(self, RpcMethod::GovernorResume, ResumeAck)
    }

    /// Calls `governor.snapshot` and enforces [`ResourceSnapshot::validate`].
    pub fn resource_snapshot(&mut self) -> Result<ResourceSnapshot, ClientError> {
        let snap: ResourceSnapshot =
            call_typed_no_params!(self, RpcMethod::GovernorSnapshot, ResourceSnapshot)?;
        snap.validate().map_err(|_| {
            ClientError::Serialization("ResourceSnapshot failed contract validation".into())
        })?;
        Ok(snap)
    }

    // -------------------------------------------------------------------------
    // Capability port (2 methods)
    // -------------------------------------------------------------------------

    /// Calls `capability.list`.
    pub fn list_capabilities(&mut self) -> Result<CapabilityListResponse, ClientError> {
        call_typed_no_params!(self, RpcMethod::CapabilityList, CapabilityListResponse)
    }

    /// Calls `capability.invoke`.
    pub fn invoke_capability(
        &mut self,
        invocation: &CapabilityInvocation,
    ) -> Result<CapabilityInvocationResult, ClientError> {
        call_typed_with_params!(
            self,
            RpcMethod::CapabilityInvoke,
            invocation,
            CapabilityInvocationResult
        )
    }

    // -------------------------------------------------------------------------
    // Mesh port (1 method)
    // -------------------------------------------------------------------------

    /// Calls `mesh.revoke_peer`.
    pub fn revoke_peer(&mut self, cmd: &PeerRevokeCommand) -> Result<PeerRevokeAck, ClientError> {
        call_typed_with_params!(self, RpcMethod::MeshRevokePeer, cmd, PeerRevokeAck)
    }

    // -------------------------------------------------------------------------
    // AG-UI port (2 methods)
    // -------------------------------------------------------------------------

    /// Calls `agui.poll_events` and enforces a linear-time HTML scan budget precheck followed by
    /// [`guanxi_contract::agui::StructuredPanel::validate`] on all decoded
    /// `StructuredPanelRendered` events (ADR-0004 node-count/depth/text safety bounds).
    pub fn poll_agui_events(
        &mut self,
        req: &PollEventsRequest,
    ) -> Result<PollEventsResponse, ClientError> {
        let resp: PollEventsResponse =
            call_typed_with_params!(self, RpcMethod::AgUiPollEvents, req, PollEventsResponse)?;
        let mut remaining_html_scan_steps = MAX_RESPONSE_HTML_SCAN_STEPS;
        for env in &resp.events {
            match &env.event {
                AgUiEvent::StructuredPanelRendered { panel } => {
                    precheck_panel_html_scan_budget(panel, &mut remaining_html_scan_steps)?;
                    panel.validate().map_err(|_| {
                        ClientError::Serialization(
                            "StructuredPanel failed contract safety validation".into(),
                        )
                    })?;
                }
                AgUiEvent::T2ProposalQueued { entry } => {
                    entry.validate().map_err(|_| {
                        ClientError::Serialization(
                            "T2ProposalQueued MemoryEntry failed contract validation".into(),
                        )
                    })?;
                }
                AgUiEvent::ResourceSnapshotUpdated { snapshot } => {
                    snapshot.validate().map_err(|_| {
                        ClientError::Serialization(
                            "ResourceSnapshotUpdated snapshot failed contract validation".into(),
                        )
                    })?;
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    /// Calls `agui.submit_panel_action`.
    pub fn submit_panel_action(
        &mut self,
        callback: &PanelActionCallback,
    ) -> Result<PanelActionAck, ClientError> {
        call_typed_with_params!(
            self,
            RpcMethod::AgUiSubmitPanelAction,
            callback,
            PanelActionAck
        )
    }
}

fn validate_timeout(timeout: Duration) -> Result<(), ClientError> {
    if timeout.is_zero() {
        return Err(ClientError::InvalidConfig(
            "timeout must be non-zero".into(),
        ));
    }
    if Instant::now().checked_add(timeout).is_none() {
        return Err(ClientError::InvalidConfig(
            "timeout is too large and overflows monotonic clock".into(),
        ));
    }
    Ok(())
}

fn map_connect_io_error(err: io::Error) -> ClientError {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ClientError::Timeout
    } else {
        ClientError::Io(err)
    }
}

fn map_transport_io_error(err: io::Error) -> ClientError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ClientError::Timeout,
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof => ClientError::Disconnected(err.to_string()),
        _ => ClientError::Io(err),
    }
}

fn strip_crlf(raw: &[u8]) -> &[u8] {
    let without_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

const MAX_RESPONSE_HTML_SCAN_STEPS: usize = MAX_FRAME_BYTES;

fn consume_html_scan_step(remaining: &mut usize) -> Result<(), ClientError> {
    if *remaining == 0 {
        return Err(ClientError::Serialization(
            "StructuredPanel text exceeds safe HTML scan budget".into(),
        ));
    }
    *remaining -= 1;
    Ok(())
}

fn precheck_text_html_scan_budget(
    text: &str,
    total_text_bytes: &mut usize,
    remaining_steps: &mut usize,
) -> Result<(), ClientError> {
    *total_text_bytes = total_text_bytes.saturating_add(text.len());
    if *total_text_bytes > MAX_PANEL_TEXT_BYTES {
        return Err(ClientError::Serialization(
            "StructuredPanel failed contract safety validation".into(),
        ));
    }

    // Mirror the exact cursor state machine of `guanxi_contract::agui`'s HTML tag event-handler
    // scanner (which operates on `text.to_ascii_lowercase()`, preserving byte length and ASCII
    // character classes) with a response-wide inner-loop step ceiling so unclosed/malformed tag
    // sequences cannot trigger quadratic backtracking inside `StructuredPanel::validate()`.
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let mut pos = i + 2;
            while pos < bytes.len()
                && (bytes[pos].is_ascii_alphanumeric()
                    || bytes[pos] == b'-'
                    || bytes[pos] == b':')
            {
                pos += 1;
            }
            if pos >= bytes.len() || (!bytes[pos].is_ascii_whitespace() && bytes[pos] != b'/') {
                i += 1;
                continue;
            }

            let mut cursor = pos;
            while cursor < bytes.len() {
                while cursor < bytes.len()
                    && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] == b'/')
                {
                    consume_html_scan_step(remaining_steps)?;
                    cursor += 1;
                }
                if cursor >= bytes.len() || bytes[cursor] == b'>' {
                    consume_html_scan_step(remaining_steps)?;
                    break;
                }
                if bytes[cursor] == b'<'
                    && cursor + 1 < bytes.len()
                    && (bytes[cursor + 1].is_ascii_alphabetic() || bytes[cursor + 1] == b'/')
                {
                    consume_html_scan_step(remaining_steps)?;
                    break;
                }

                while cursor < bytes.len()
                    && !bytes[cursor].is_ascii_whitespace()
                    && !matches!(bytes[cursor], b'/' | b'=' | b'>')
                {
                    consume_html_scan_step(remaining_steps)?;
                    cursor += 1;
                }

                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    consume_html_scan_step(remaining_steps)?;
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'=' {
                    consume_html_scan_step(remaining_steps)?;
                    cursor += 1;
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        consume_html_scan_step(remaining_steps)?;
                        cursor += 1;
                    }
                    if cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'') {
                        let quote = bytes[cursor];
                        consume_html_scan_step(remaining_steps)?;
                        cursor += 1;
                        while cursor < bytes.len() && bytes[cursor] != quote {
                            consume_html_scan_step(remaining_steps)?;
                            cursor += 1;
                        }
                        if cursor < bytes.len() {
                            consume_html_scan_step(remaining_steps)?;
                            cursor += 1;
                        }
                    } else {
                        while cursor < bytes.len()
                            && !bytes[cursor].is_ascii_whitespace()
                            && bytes[cursor] != b'>'
                        {
                            consume_html_scan_step(remaining_steps)?;
                            cursor += 1;
                        }
                    }
                }
            }

            i = if cursor < bytes.len() && bytes[cursor] == b'>' {
                cursor + 1
            } else {
                pos
            };
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn precheck_panel_html_scan_budget(
    panel: &StructuredPanel,
    remaining_steps: &mut usize,
) -> Result<(), ClientError> {
    let mut total_nodes = 0usize;
    let mut total_text_bytes = 0usize;

    precheck_text_html_scan_budget(&panel.panel_id, &mut total_text_bytes, remaining_steps)?;
    precheck_text_html_scan_budget(&panel.title, &mut total_text_bytes, remaining_steps)?;

    if panel.nodes.len() > MAX_PANEL_NODES {
        return Err(ClientError::Serialization(
            "StructuredPanel failed contract safety validation".into(),
        ));
    }

    let mut stack: Vec<(&StructuredPanelNode, usize)> = Vec::with_capacity(panel.nodes.len());
    for node in panel.nodes.iter().rev() {
        stack.push((node, 1));
    }

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_PANEL_DEPTH {
            return Err(ClientError::Serialization(
                "StructuredPanel failed contract safety validation".into(),
            ));
        }
        total_nodes = total_nodes.saturating_add(1);
        if total_nodes > MAX_PANEL_NODES {
            return Err(ClientError::Serialization(
                "StructuredPanel failed contract safety validation".into(),
            ));
        }

        match node {
            StructuredPanelNode::Card { title, children } => {
                precheck_text_html_scan_budget(title, &mut total_text_bytes, remaining_steps)?;
                if children.len() > MAX_PANEL_NODES {
                    return Err(ClientError::Serialization(
                        "StructuredPanel failed contract safety validation".into(),
                    ));
                }
                for child in children.iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
            StructuredPanelNode::Markdown { text } => {
                if text.len() > MAX_MARKDOWN_BYTES {
                    return Err(ClientError::Serialization(
                        "StructuredPanel failed contract safety validation".into(),
                    ));
                }
                precheck_text_html_scan_budget(text, &mut total_text_bytes, remaining_steps)?;
            }
            StructuredPanelNode::Table { columns, rows } => {
                if columns.len() > MAX_TABLE_COLS || rows.len() > MAX_TABLE_ROWS {
                    return Err(ClientError::Serialization(
                        "StructuredPanel failed contract safety validation".into(),
                    ));
                }
                let mut cells = columns.len();
                for col in columns {
                    precheck_text_html_scan_budget(col, &mut total_text_bytes, remaining_steps)?;
                }
                for row in rows {
                    if row.len() > MAX_TABLE_COLS {
                        return Err(ClientError::Serialization(
                            "StructuredPanel failed contract safety validation".into(),
                        ));
                    }
                    cells = cells.saturating_add(row.len());
                    if cells > MAX_TABLE_CELLS {
                        return Err(ClientError::Serialization(
                            "StructuredPanel failed contract safety validation".into(),
                        ));
                    }
                    for cell in row {
                        precheck_text_html_scan_budget(
                            cell,
                            &mut total_text_bytes,
                            remaining_steps,
                        )?;
                    }
                }
            }
            StructuredPanelNode::KeyValue { items } => {
                if items.len() > MAX_KV_ITEMS {
                    return Err(ClientError::Serialization(
                        "StructuredPanel failed contract safety validation".into(),
                    ));
                }
                for item in items {
                    precheck_text_html_scan_budget(
                        &item.key,
                        &mut total_text_bytes,
                        remaining_steps,
                    )?;
                    precheck_text_html_scan_budget(
                        &item.value,
                        &mut total_text_bytes,
                        remaining_steps,
                    )?;
                }
            }
            StructuredPanelNode::Form {
                form_id,
                fields,
                submit_label,
            } => {
                if fields.len() > MAX_FORM_FIELDS {
                    return Err(ClientError::Serialization(
                        "StructuredPanel failed contract safety validation".into(),
                    ));
                }
                precheck_text_html_scan_budget(form_id, &mut total_text_bytes, remaining_steps)?;
                precheck_text_html_scan_budget(
                    submit_label,
                    &mut total_text_bytes,
                    remaining_steps,
                )?;
                for field in fields {
                    if field.options.len() > MAX_FIELD_OPTIONS {
                        return Err(ClientError::Serialization(
                            "StructuredPanel failed contract safety validation".into(),
                        ));
                    }
                    precheck_text_html_scan_budget(
                        &field.name,
                        &mut total_text_bytes,
                        remaining_steps,
                    )?;
                    precheck_text_html_scan_budget(
                        &field.label,
                        &mut total_text_bytes,
                        remaining_steps,
                    )?;
                    if let Some(ref ph) = field.placeholder {
                        precheck_text_html_scan_budget(
                            ph,
                            &mut total_text_bytes,
                            remaining_steps,
                        )?;
                    }
                    if let Some(ref dv) = field.default_value {
                        precheck_text_html_scan_budget(
                            dv,
                            &mut total_text_bytes,
                            remaining_steps,
                        )?;
                    }
                    for opt in &field.options {
                        precheck_text_html_scan_budget(
                            opt,
                            &mut total_text_bytes,
                            remaining_steps,
                        )?;
                    }
                }
            }
            StructuredPanelNode::ActionButton {
                action_id, label, ..
            } => {
                precheck_text_html_scan_budget(action_id, &mut total_text_bytes, remaining_steps)?;
                precheck_text_html_scan_budget(label, &mut total_text_bytes, remaining_steps)?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use guanxi_contract::rpc::RpcErrorCode;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_scripted_tcp_server<F>(handler: F) -> (SocketAddr, thread::JoinHandle<()>)
    where
        F: FnOnce(TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            handler(stream);
        });
        (addr, handle)
    }

    fn read_one_line(stream: &mut TcpStream) -> String {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read request line");
        line
    }

    #[test]
    fn rejects_non_loopback_tcp_before_opening_socket() {
        for raw in ["0.0.0.0:9000", "192.0.2.1:9000", "[::]:9000"] {
            let addr: SocketAddr = raw.parse().expect("valid SocketAddr");
            let err = GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(200))
                .expect_err("non-loopback address must be rejected");
            assert!(
                matches!(err, ClientError::InvalidConfig(_)),
                "expected InvalidConfig for {raw}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_zero_and_overflowing_timeout_before_opening_socket() {
        let addr: SocketAddr = "127.0.0.1:9".parse().expect("valid loopback addr");
        for bad_timeout in [Duration::ZERO, Duration::MAX] {
            let err = GuanxidRpcClient::connect_tcp(addr, bad_timeout)
                .expect_err("invalid TCP timeout must be rejected");
            assert!(matches!(err, ClientError::InvalidConfig(_)));

            #[cfg(unix)]
            {
                let err_unix =
                    GuanxidRpcClient::connect_unix("/tmp/nonexistent-gx.sock", bad_timeout)
                        .expect_err("invalid Unix timeout must be rejected");
                assert!(matches!(err_unix, ClientError::InvalidConfig(_)));
            }
        }
    }

    #[test]
    fn maps_socket_timeout_to_client_timeout_and_poisons_connection() {
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            // Intentionally hold connection open past client timeout without replying.
            thread::sleep(Duration::from_millis(300));
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(80)).expect("connect tcp");
        let err = client
            .call_raw("system.health", None)
            .expect_err("must time out");
        assert!(
            matches!(err, ClientError::Timeout),
            "expected Timeout, got {err:?}"
        );
        assert!(!client.is_open());

        let second = client
            .call_raw("system.health", None)
            .expect_err("poisoned client must fail closed");
        assert!(matches!(second, ClientError::Closed(_)));

        handle.join().expect("server thread join");
    }

    #[test]
    fn enforces_overall_deadline_against_slow_drip_peer_and_poisons() {
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            // Dribble 1 byte every 35 ms (well below the 100 ms per-call timeout) so a naive
            // SO_RCVTIMEO-only loop would reset on every chunk and never time out.
            for _ in 0..20 {
                if stream.write_all(b"{").is_err() {
                    break;
                }
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(35));
            }
        });

        let start = Instant::now();
        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(100)).expect("connect tcp");
        let err = client
            .call_raw("system.health", None)
            .expect_err("slow-drip peer must time out within overall deadline");
        assert!(
            matches!(err, ClientError::Timeout),
            "expected Timeout on slow-drip peer, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "slow-drip timeout took too long: {:?}",
            start.elapsed()
        );
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));

        handle.join().expect("server thread join");
    }

    #[test]
    fn enforces_shared_deadline_across_write_and_read_on_first_fill() {
        let (addr, handle) = spawn_scripted_tcp_server(|_stream| {
            // Keep connection open without replying so read_bounded_frame blocks on first fill.
            thread::sleep(Duration::from_millis(600));
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(250)).expect("connect tcp");
        // Simulate write phase having already consumed ~180ms of the shared 250ms deadline:
        // read_bounded_frame must bound its very first fill_buf() to the remaining ~70ms,
        // NOT a fresh 250ms SO_RCVTIMEO.
        let narrowed_deadline = Instant::now() + Duration::from_millis(70);
        let start = Instant::now();
        let err = client
            .read_bounded_frame(narrowed_deadline)
            .expect_err("first fill must obey remaining shared deadline");
        assert!(
            matches!(err, ClientError::Timeout),
            "expected Timeout, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "read_bounded_frame ignored remaining shared deadline: elapsed {:?}",
            start.elapsed()
        );
        assert!(!client.is_open());

        handle.join().expect("server thread join");
    }

    #[test]
    fn poisons_connection_on_write_failure() {
        let (addr, handle) = spawn_scripted_tcp_server(|stream| {
            // Immediately drop accepted socket so the client encounters a write/broken-pipe or
            // reset failure when pushing a large payload.
            let _ = stream.shutdown(Shutdown::Both);
            drop(stream);
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(200)).expect("connect tcp");
        handle.join().expect("server thread join");

        // Give the kernel loopback stack a brief moment to process FIN/RST before writing a
        // payload large enough to trigger BrokenPipe/ConnectionReset on write_bounded_frame.
        thread::sleep(Duration::from_millis(20));
        let big_payload = serde_json::json!({ "pad": "x".repeat(512 * 1024) });
        let err = client
            .call_raw("system.health", Some(big_payload))
            .expect_err("write to closed peer must fail");
        assert!(
            matches!(err, ClientError::Disconnected(_) | ClientError::Io(_)),
            "expected Disconnected or Io on write failure, got {err:?}"
        );
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));
    }

    #[test]
    fn rejects_wrong_jsonrpc_version_and_poisons() {
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            stream
                .write_all(br#"{"jsonrpc":"1.0","id":1,"result":{"ok":true}}"#)
                .expect("write");
            stream.write_all(b"\n").expect("write nl");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("wrong jsonrpc version must fail");
        assert!(matches!(err, ClientError::Protocol(_)));
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));

        handle.join().expect("server thread join");
    }

    #[test]
    fn rejects_mismatched_or_null_response_id_and_poisons() {
        for bad_resp in [
            r#"{"jsonrpc":"2.0","id":99,"result":{"ok":true}}"#,
            r#"{"jsonrpc":"2.0","id":"1","result":{"ok":true}}"#,
            r#"{"jsonrpc":"2.0","id":null,"result":{"ok":true}}"#,
        ] {
            let payload = format!("{bad_resp}\n");
            let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
                let _ = read_one_line(&mut stream);
                stream.write_all(payload.as_bytes()).expect("write");
                stream.flush().expect("flush");
            });

            let mut client =
                GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
            let err = client
                .call_raw("system.health", None)
                .expect_err("mismatched id must fail");
            assert!(
                matches!(err, ClientError::Protocol(_)),
                "expected Protocol for {bad_resp}, got {err:?}"
            );
            assert!(!client.is_open());
            assert!(matches!(
                client.call_raw("system.health", None),
                Err(ClientError::Closed(_))
            ));
            handle.join().expect("server thread join");
        }
    }

    #[test]
    fn rejects_invalid_utf8_as_protocol_error_not_io_and_poisons() {
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(&[0xff, 0xfe, 0xfd, b'\n']).expect("write");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("invalid UTF-8 must fail");
        assert!(
            matches!(err, ClientError::Protocol(_)),
            "invalid UTF-8 must map to ClientError::Protocol, got {err:?}"
        );
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));
        handle.join().expect("server thread join");
    }

    #[test]
    fn enforces_expired_deadline_even_for_prebuffered_response() {
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            stream
                .write_all(
                    concat!(
                        r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
                        "\n",
                        r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#,
                        "\n"
                    )
                    .as_bytes(),
                )
                .expect("write coalesced frames");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        // First read consumes frame 1; then explicitly populate BufReader with frame 2 so this
        // test does not rely on TCP segment coalescing.
        let first = client
            .read_bounded_frame(Instant::now() + Duration::from_secs(2))
            .expect("first frame");
        assert!(!first.is_empty());
        let prebuffered = client.reader.fill_buf().expect("prebuffer second frame");
        assert!(!prebuffered.is_empty());

        // Second read with an already-expired deadline MUST fail with Timeout and poison.
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let err = client
            .read_bounded_frame(expired)
            .expect_err("expired deadline must fail even with prebuffered bytes");
        assert!(matches!(err, ClientError::Timeout));
        assert!(!client.is_open());

        handle.join().expect("server thread join");
    }

    #[cfg(unix)]
    #[test]
    fn unix_connect_permit_isolates_stalled_path_and_releases_on_drop() {
        let stalled = Path::new("/tmp/nonexistent-gx-stalled-isolation.sock");
        let healthy = Path::new("/tmp/nonexistent-gx-healthy-isolation.sock");

        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH {
            held.push(
                UnixConnectPermit::try_acquire_raw(stalled).expect("acquire per-path permit"),
            );
        }

        // Saturated stalled path fails closed immediately with Timeout...
        let err = GuanxidRpcClient::connect_unix(stalled, Duration::from_millis(50))
            .expect_err("saturated stalled path must fail closed");
        assert!(matches!(err, ClientError::Timeout));

        // ...while an unrelated healthy path is NOT starved by the stalled path.
        let other_permit = UnixConnectPermit::try_acquire_raw(healthy)
            .expect("unrelated path must remain unblocked");
        drop(other_permit);

        drop(held);
        assert!(UnixConnectPermit::try_acquire_raw(stalled).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn unix_connect_permit_isolates_symlink_aliases_by_inode() {
        use std::os::unix::fs::{symlink, DirBuilderExt};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct TempSockDir(PathBuf);
        impl Drop for TempSockDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir_path = loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate =
                PathBuf::from(format!("/tmp/gx-rc-{}-{n}", std::process::id()));
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => break candidate,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create temp socket dir: {err}"),
            }
        };
        let _tmp = TempSockDir(dir_path.clone());

        let stalled_sock = dir_path.join("st.sock");
        let healthy_sock = dir_path.join("ok.sock");
        let alias1 = dir_path.join("a1.sock");
        let alias2 = dir_path.join("a2.sock");
        let alias3 = dir_path.join("a3.sock");

        let stalled_listener = UnixListener::bind(&stalled_sock).expect("bind stalled");
        let healthy_listener = UnixListener::bind(&healthy_sock).expect("bind healthy");
        symlink(&stalled_sock, &alias1).expect("symlink alias1");
        symlink(&stalled_sock, &alias2).expect("symlink alias2");
        symlink(&stalled_sock, &alias3).expect("symlink alias3");

        // Hold per-target permits via alias1 and alias2 (distinct raw paths, same socket inode).
        let mut p1 = UnixConnectPermit::try_acquire_raw(&alias1).expect("raw p1");
        let (_, key1) = resolve_canonical_unix_target(&alias1).expect("resolve alias1");
        assert!(p1.try_claim_target(key1));
        let mut p2 = UnixConnectPermit::try_acquire_raw(&alias2).expect("raw p2");
        let (_, key2) = resolve_canonical_unix_target(&alias2).expect("resolve alias2");
        assert!(p2.try_claim_target(key2));

        // A brand-new symlink alias to the same socket inode MUST be rejected immediately.
        let err = GuanxidRpcClient::connect_unix(&alias3, Duration::from_millis(200))
            .expect_err("third alias to same saturated socket inode must fail closed");
        assert!(matches!(err, ClientError::Timeout));

        // Meanwhile, an unrelated healthy socket connects cleanly.
        let (healthy_done_tx, healthy_done_rx) = mpsc::channel();
        let healthy_accept = thread::spawn(move || {
            let _accepted = healthy_listener.accept();
            let _ = healthy_done_rx.recv();
        });
        let healthy_client = GuanxidRpcClient::connect_unix(&healthy_sock, Duration::from_secs(1))
            .expect("unrelated healthy socket must not be starved by saturated aliases");
        drop(healthy_client);
        let _ = healthy_done_tx.send(());
        healthy_accept.join().expect("healthy accept join");

        // Releasing held permits allows alias3 to connect again.
        drop(p1);
        drop(p2);
        let (stalled_done_tx, stalled_done_rx) = mpsc::channel();
        let stalled_accept = thread::spawn(move || {
            let _accepted = stalled_listener.accept();
            let _ = stalled_done_rx.recv();
        });
        let recovered_client = GuanxidRpcClient::connect_unix(&alias3, Duration::from_secs(1))
            .expect("alias3 must succeed once permits are released");
        drop(recovered_client);
        let _ = stalled_done_tx.send(());
        stalled_accept.join().expect("stalled accept join");
    }

    #[cfg(unix)]
    #[test]
    fn unix_connect_canonical_target_resists_symlink_retargeting() {
        use std::os::unix::fs::{symlink, DirBuilderExt};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct TempSockDir(PathBuf);
        impl Drop for TempSockDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir_path = loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = PathBuf::from(format!("/tmp/gx-rt-{}-{n}", std::process::id()));
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => break candidate,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create temp socket dir: {err}"),
            }
        };
        let _tmp = TempSockDir(dir_path.clone());

        let sock_a = dir_path.join("a.sock");
        let sock_b = dir_path.join("b.sock");
        let alias = dir_path.join("alias.sock");

        let listener_a = UnixListener::bind(&sock_a).expect("bind sock_a");
        let listener_b = UnixListener::bind(&sock_b).expect("bind sock_b");
        symlink(&sock_a, &alias).expect("symlink alias -> sock_a");

        // Resolve canonical target while alias points to sock_a.
        let (connect_path, key_a) =
            resolve_canonical_unix_target(&alias).expect("resolve canonical sock_a");

        // Deterministically retarget alias -> sock_b before connecting.
        std::fs::remove_file(&alias).expect("remove old alias");
        symlink(&sock_b, &alias).expect("retarget alias -> sock_b");

        // Connecting to the resolved canonical path STILL reaches sock_a (not sock_b).
        let (a_done_tx, a_done_rx) = mpsc::channel();
        let accept_a = thread::spawn(move || {
            let _accepted = listener_a.accept().expect("sock_a must receive connect");
            let _ = a_done_rx.recv();
        });
        let stream_a = UnixStream::connect(&connect_path).expect("connect to canonical sock_a");
        drop(stream_a);
        let _ = a_done_tx.send(());
        accept_a.join().expect("accept_a join");

        // Meanwhile, saturating sock_a's inode does not block a fresh connect_unix(&alias)
        // now that alias resolves to sock_b's distinct inode.
        let mut p1 = UnixConnectPermit::try_acquire_raw(&sock_a).expect("p1");
        assert!(p1.try_claim_target(key_a));
        let mut p2 = UnixConnectPermit::try_acquire_raw(&sock_a).expect("p2");
        assert!(p2.try_claim_target(key_a));

        let (b_done_tx, b_done_rx) = mpsc::channel();
        let accept_b = thread::spawn(move || {
            let _accepted = listener_b.accept().expect("sock_b must receive connect");
            let _ = b_done_rx.recv();
        });
        let client_b = GuanxidRpcClient::connect_unix(&alias, Duration::from_secs(1))
            .expect("retargeted alias must resolve to sock_b and connect cleanly");
        drop(client_b);
        let _ = b_done_tx.send(());
        accept_b.join().expect("accept_b join");
        drop(p1);
        drop(p2);
    }

    #[test]
    fn rejects_malformed_jsonrpc_error_array_and_poisons() {
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            stream
                .write_all(br#"{"jsonrpc":"2.0","id":1,"error":[-32002,"paused",null]}"#)
                .expect("write");
            stream.write_all(b"\n").expect("write nl");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("array-shaped JSON-RPC error must be rejected as Protocol");
        assert!(
            matches!(err, ClientError::Protocol(_)),
            "expected Protocol for array error, got {err:?}"
        );
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));

        handle.join().expect("server thread join");
    }

    #[test]
    fn redacts_rpc_error_message_and_data_in_debug_and_display() {
        let msg_canary = "RPC_MSG_CANARY_DO_NOT_LOG_919";
        let data_canary = "RPC_DATA_CANARY_DO_NOT_LOG_929";
        let payload = format!(
            r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-32001,"message":"{msg_canary}","data":{{"secret":"{data_canary}"}}}}}}"#
        );
        let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(payload.as_bytes()).expect("write");
            stream.write_all(b"\n").expect("write nl");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("policy.evaluate", None)
            .expect_err("expected RPC error");
        let dbg = format!("{err:?}");
        let disp = format!("{err}");
        assert!(!dbg.contains(msg_canary));
        assert!(!dbg.contains(data_canary));
        assert!(!disp.contains(msg_canary));
        assert!(!disp.contains(data_canary));
        assert!(dbg.contains("<redacted>"));
        assert!(disp.contains("-32001"));
        assert!(client.is_open());

        // Structured fields remain accessible to callers matching ClientError::Rpc.
        match err {
            ClientError::Rpc(obj) => {
                assert_eq!(obj.code, RpcErrorCode::POLICY_DENIED);
                assert_eq!(obj.message, msg_canary);
            }
            other => panic!("expected ClientError::Rpc, got {other:?}"),
        }

        handle.join().expect("server thread join");
    }

    #[test]
    fn rejects_non_xor_result_and_error_envelopes_and_redacts_canary() {
        let canary = "SECRET_WIRE_CANARY_DO_NOT_ECHO_42";
        let cases = [
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"leak":"{canary}"}},"error":{{"code":-32603,"message":"boom"}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"leak":"{canary}"}},"error":null}}"#
            ),
            format!(r#"{{"jsonrpc":"2.0","id":1,"extra":"{canary}"}}"#),
        ];

        for bad in cases {
            let payload = format!("{bad}\n");
            let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
                let _ = read_one_line(&mut stream);
                stream.write_all(payload.as_bytes()).expect("write");
                stream.flush().expect("flush");
            });

            let mut client =
                GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
            let err = client
                .call_raw("system.health", None)
                .expect_err("non-XOR response must fail");
            assert!(matches!(err, ClientError::Protocol(_)));
            assert!(!format!("{err:?}").contains(canary));
            assert!(!format!("{err}").contains(canary));
            assert!(!client.is_open());
            handle.join().expect("server thread join");
        }
    }

    #[test]
    fn enforces_max_frame_bytes_limit_and_poisons_on_oversize() {
        // 1. Oversize frame (> MAX_FRAME_BYTES) without newline -> Protocol + poison.
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            let chunk = vec![b'a'; 8192];
            let mut written = 0;
            while written <= MAX_FRAME_BYTES + 16 {
                if stream.write_all(&chunk).is_err() {
                    break;
                }
                written += chunk.len();
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("oversize frame must fail");
        assert!(matches!(err, ClientError::Protocol(_)));
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));
        handle.join().expect("server thread join");

        // 2. Exact MAX_FRAME_BYTES + 1 frame WITH trailing '\n' -> Protocol + poison.
        let prefix = r#"{"jsonrpc":"2.0","id":1,"result":""#;
        let suffix = "\"}\n";
        let over_pad_len = MAX_FRAME_BYTES + 1 - prefix.len() - suffix.len();
        let over_frame = format!("{prefix}{}{suffix}", "x".repeat(over_pad_len));
        assert_eq!(over_frame.len(), MAX_FRAME_BYTES + 1);

        let (addr_over, handle_over) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            let _ = stream.write_all(over_frame.as_bytes());
            let _ = stream.flush();
        });

        let mut client_over =
            GuanxidRpcClient::connect_tcp(addr_over, Duration::from_secs(2)).expect("connect");
        let err_over = client_over
            .call_raw("system.health", None)
            .expect_err("MAX_FRAME_BYTES + 1 frame with newline must fail");
        assert!(matches!(err_over, ClientError::Protocol(_)));
        assert!(!client_over.is_open());
        handle_over.join().expect("server thread join");

        // 3. Exact MAX_FRAME_BYTES frame (including '\n') succeeds.
        let pad_len = MAX_FRAME_BYTES - prefix.len() - suffix.len();
        let exact_frame = format!("{prefix}{}{suffix}", "x".repeat(pad_len));
        assert_eq!(exact_frame.len(), MAX_FRAME_BYTES);

        let (addr2, handle2) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(exact_frame.as_bytes()).expect("write exact");
            stream.flush().expect("flush");
        });

        let mut client2 =
            GuanxidRpcClient::connect_tcp(addr2, Duration::from_secs(2)).expect("connect");
        let val = client2
            .call_raw("system.health", None)
            .expect("exact MAX_FRAME_BYTES frame must succeed");
        assert_eq!(val.as_str().map(str::len), Some(pad_len));
        assert!(client2.is_open());
        handle2.join().expect("server thread join");
    }

    #[test]
    fn distinguishes_clean_eof_from_partial_frame_eof_and_poisons() {
        // 1. Clean EOF (0 bytes) -> Disconnected + poison.
        let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            // Drop stream immediately without sending anything.
        });
        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("clean EOF must fail");
        assert!(matches!(err, ClientError::Disconnected(_)));
        assert!(!client.is_open());
        handle.join().expect("server thread join");

        // 2. Partial frame EOF without trailing '\n' -> Protocol + poison.
        let (addr2, handle2) = spawn_scripted_tcp_server(|mut stream| {
            let _ = read_one_line(&mut stream);
            stream
                .write_all(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#)
                .expect("write without newline");
            stream.flush().expect("flush");
        });
        let mut client2 =
            GuanxidRpcClient::connect_tcp(addr2, Duration::from_secs(2)).expect("connect");
        let err2 = client2
            .call_raw("system.health", None)
            .expect_err("missing newline before EOF must fail");
        assert!(matches!(err2, ClientError::Protocol(_)));
        assert!(!client2.is_open());
        handle2.join().expect("server thread join");
    }

    #[test]
    fn preserves_connection_after_rpc_error_and_retains_buffered_bytes() {
        let (addr, handle) = spawn_scripted_tcp_server(|stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;

            // Request 1 -> application-level RpcError (-32002)
            let mut line1 = String::new();
            reader.read_line(&mut line1).expect("read req 1");
            // Coalesce response 1 and response 2 in one write to prove persistent BufReader
            // does not drop buffered bytes across sequential calls.
            writer
                .write_all(
                    concat!(
                        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"paused"}}"#,
                        "\n",
                        r#"{"jsonrpc":"2.0","id":2,"result":{"step":2}}"#,
                        "\n"
                    )
                    .as_bytes(),
                )
                .expect("write coalesced responses");
            writer.flush().expect("flush");

            // Request 2 (already buffered on client side) + Request 3 (shutdown)
            let mut line2 = String::new();
            reader.read_line(&mut line2).expect("read req 2");

            let mut line3 = String::new();
            reader.read_line(&mut line3).expect("read req 3");
            writer
                .write_all(
                    concat!(
                        r#"{"jsonrpc":"2.0","id":3,"result":{"shutting_down":true}}"#,
                        "\n"
                    )
                    .as_bytes(),
                )
                .expect("write shutdown ack");
            writer.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

        // Call 1 returns application-level Rpc error; connection stays open.
        let err = client
            .call_raw("task.create", None)
            .expect_err("expected RPC error");
        match err {
            ClientError::Rpc(rpc_err) => {
                assert_eq!(rpc_err.code, RpcErrorCode::GOVERNOR_PAUSED);
            }
            other => panic!("expected ClientError::Rpc, got {other:?}"),
        }
        assert!(client.is_open());

        // Call 2 reads the second frame already sitting in BufReader's internal buffer.
        let res2 = client
            .call_raw("system.health", None)
            .expect("connection must remain reusable and keep buffered bytes");
        assert_eq!(res2["step"], 2);
        assert!(client.is_open());

        // Call 3 shuts down cleanly and marks client closed.
        let ack = client
            .shutdown(&ShutdownRequest {
                reason: Some("unit-test".into()),
            })
            .expect("shutdown ack");
        assert!(ack.shutting_down);
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));

        handle.join().expect("server thread join");
    }

    #[test]
    fn rejects_array_shaped_typed_dto_responses_but_allows_call_raw() {
        use guanxi_contract::policy::{
            ActionClass, EgressZone, PolicyRequestContext, TaintLevel, TrustLevel,
        };

        let (addr, handle) = spawn_scripted_tcp_server(|stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            let responses = [
                r#"{"jsonrpc":"2.0","id":1,"result":["allow","OK","accepted",null]}"#,
                r#"{"jsonrpc":"2.0","id":2,"result":[true]}"#,
                r#"{"jsonrpc":"2.0","id":3,"result":[true,true,"0.9.0","guanxi.v0_9",false,1]}"#,
                r#"{"jsonrpc":"2.0","id":4,"result":[1,2,3]}"#,
            ];
            for resp in responses {
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                writer.write_all(resp.as_bytes()).expect("write resp");
                writer.write_all(b"\n").expect("write nl");
                writer.flush().expect("flush");
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

        let envelope = ActionEnvelope {
            action_id: "act-arr-1".into(),
            task_id: TaskId::new("task-arr-1").expect("task id"),
            action_class: ActionClass::ReversibleWorktree,
            required_trust: TrustLevel::L2,
            target_resource: "/workspace/README.md".into(),
            vault_refs: vec![],
            context: PolicyRequestContext {
                grant_id: None,
                web_tainted: false,
                taint_level: TaintLevel::CleanUserIntent,
                egress_zone: EgressZone::ZeroEgress,
                worktree_path: None,
                canonical_target_path: None,
                peer_id: None,
                target_origin: None,
                sensitivity_class: None,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .into(),
        };
        let err1 = client
            .evaluate_policy(&envelope)
            .expect_err("array-shaped PolicyDecision must be rejected");
        assert!(
            matches!(err1, ClientError::Serialization(_)),
            "expected Serialization, got {err1:?}"
        );
        assert!(client.is_open());

        let err2 = client
            .shutdown(&ShutdownRequest {
                reason: Some("test".into()),
            })
            .expect_err("array-shaped ShutdownAck must be rejected");
        assert!(
            matches!(err2, ClientError::Serialization(_)),
            "expected Serialization, got {err2:?}"
        );
        assert!(
            client.is_open(),
            "failed shutdown deserialization must not close the client"
        );

        let err3 = client
            .health()
            .expect_err("array-shaped HealthResponse must be rejected");
        assert!(
            matches!(err3, ClientError::Serialization(_)),
            "expected Serialization, got {err3:?}"
        );
        assert!(client.is_open());

        let raw = client
            .call_raw("custom.array", None)
            .expect("call_raw must remain unrestricted for non-object results");
        assert_eq!(raw, serde_json::json!([1, 2, 3]));

        handle.join().expect("server thread join");
    }

    #[test]
    fn rejects_nested_array_shaped_dto_fields_and_map_enums_while_preserving_unknown_fields() {
        use guanxi_contract::mesh_ops::{LeaseScope, TaskLocality};
        use guanxi_contract::policy::{
            ActionClass, BudgetEnvelope, EgressZone, PolicyRequestContext, SubgrantRequest,
            TaintLevel, TrustLevel,
        };

        // 1. Valid GrantToken baseline -> mutate only `budget` to positional array, or `max_trust` to map enum.
        let valid_grant = serde_json::json!({
            "grant_id": "g-ok",
            "parent_grant_id": "root",
            "max_trust": "L2",
            "allowed_paths": ["/workspace"],
            "budget": {
                "max_usd_micros": 100,
                "max_tokens": 10,
                "max_wall_time_ms": 50,
                "max_steps": 2
            },
            "expires_at_ms": null
        });
        assert!(serde_json::from_value::<GrantToken>(valid_grant.clone()).is_ok());

        let mut grant_arr_budget = valid_grant.clone();
        grant_arr_budget["budget"] = serde_json::json!([100, 10, 50, 2]);
        assert!(
            serde_json::from_value::<GrantToken>(grant_arr_budget.clone()).is_ok(),
            "serde_json alone accepts positional-array BudgetEnvelope"
        );

        let mut grant_map_trust = valid_grant.clone();
        grant_map_trust["max_trust"] = serde_json::json!({"L2": null});
        assert!(
            serde_json::from_value::<GrantToken>(grant_map_trust.clone()).is_ok(),
            "serde_json alone accepts map-encoded TrustLevel"
        );

        let mut grant_n1 = valid_grant.clone();
        grant_n1["future_grant_field"] = serde_json::json!("ignored");
        grant_n1["budget"]["future_budget_flag"] = serde_json::json!(true);

        // 2. Valid TaskRecord baseline -> mutate only `spec.budget` to positional array.
        let valid_task = serde_json::json!({
            "spec": {
                "task_id": "task-1",
                "parent_task_id": null,
                "goal": "g",
                "acceptance_criteria": [],
                "constraints": [],
                "locality": "local_bound",
                "lease_scope": "LocalSingleNode",
                "budget": {
                    "max_usd_micros": 100,
                    "max_tokens": 10,
                    "max_wall_time_ms": 50,
                    "max_steps": 2
                }
            },
            "state": "pending",
            "fencing_epoch": 1,
            "created_at_ms": 1_700_000_000_000u64
        });
        assert!(serde_json::from_value::<TaskRecord>(valid_task.clone()).is_ok());

        let mut task_arr_budget = valid_task.clone();
        task_arr_budget["spec"]["budget"] = serde_json::json!([100, 10, 50, 2]);
        assert!(
            serde_json::from_value::<TaskRecord>(task_arr_budget.clone()).is_ok(),
            "serde_json alone accepts positional-array TaskSpec.budget"
        );

        // 3. Valid PollEventsResponse baselines -> mutate exactly one nested struct per case.
        let valid_snap_poll = serde_json::json!({
            "events": [{
                "seq": 1,
                "timestamp_ms": 10,
                "event": {
                    "event_type": "resource_snapshot_updated",
                    "snapshot": {
                        "cpu_percent": 12.5,
                        "ram_used_mb": 100,
                        "ram_total_mb": 1000,
                        "vram_used_mb": 0,
                        "vram_limit_mb": 0,
                        "active_workers": 1,
                        "governor_paused": false,
                        "captured_at_ms": 10
                    }
                }
            }],
            "next_seq": 2
        });
        assert!(serde_json::from_value::<PollEventsResponse>(valid_snap_poll.clone()).is_ok());
        let mut snap_arr_poll = valid_snap_poll.clone();
        snap_arr_poll["events"][0]["event"]["snapshot"] =
            serde_json::json!([12.5, 100, 1000, 0, 0, 1, false, 10]);
        assert!(
            serde_json::from_value::<PollEventsResponse>(snap_arr_poll.clone()).is_ok(),
            "serde_json alone accepts positional-array ResourceSnapshot"
        );

        // 4. Nested Card.children -> KeyValue.items positional array.
        let valid_card_kv_poll = serde_json::json!({
            "events": [{
                "seq": 2,
                "timestamp_ms": 20,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p1",
                        "title": "T",
                        "nodes": [{
                            "node_type": "card",
                            "title": "Outer",
                            "children": [{
                                "node_type": "key_value",
                                "items": [{"key": "k", "value": "v"}]
                            }]
                        }]
                    }
                }
            }],
            "next_seq": 3
        });
        assert!(serde_json::from_value::<PollEventsResponse>(valid_card_kv_poll.clone()).is_ok());
        let mut card_kv_arr_poll = valid_card_kv_poll.clone();
        card_kv_arr_poll["events"][0]["event"]["panel"]["nodes"][0]["children"][0]["items"] =
            serde_json::json!([["k", "v"]]);
        assert!(
            serde_json::from_value::<PollEventsResponse>(card_kv_arr_poll.clone()).is_ok(),
            "serde_json alone accepts positional-array KeyValueItem inside Card.children"
        );

        // 5. Nested Card.children -> Form.fields positional array.
        let valid_card_form_poll = serde_json::json!({
            "events": [{
                "seq": 3,
                "timestamp_ms": 30,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p2",
                        "title": "FormPanel",
                        "nodes": [{
                            "node_type": "card",
                            "title": "OuterForm",
                            "children": [{
                                "node_type": "form",
                                "form_id": "f1",
                                "submit_label": "Go",
                                "fields": [{
                                    "name": "q",
                                    "label": "Query",
                                    "field_type": "text",
                                    "required": true,
                                    "options": []
                                }]
                            }]
                        }]
                    }
                }
            }],
            "next_seq": 4
        });
        assert!(serde_json::from_value::<PollEventsResponse>(valid_card_form_poll.clone()).is_ok());
        let mut card_form_arr_poll = valid_card_form_poll.clone();
        card_form_arr_poll["events"][0]["event"]["panel"]["nodes"][0]["children"][0]["fields"] =
            serde_json::json!([["q", "Query", "text", true, null, null, []]]);
        assert!(
            serde_json::from_value::<PollEventsResponse>(card_form_arr_poll.clone()).is_ok(),
            "serde_json alone accepts positional-array FormField inside Card.children"
        );

        // 6. PolicyDecision with map-encoded unit enum `{"allow": null}`.
        let valid_policy = serde_json::json!({
            "effect": "allow",
            "reason_code": "OK",
            "explanation": "ok",
            "matched_rule": null
        });
        assert!(serde_json::from_value::<PolicyDecision>(valid_policy.clone()).is_ok());
        let mut policy_map_effect = valid_policy.clone();
        policy_map_effect["effect"] = serde_json::json!({"allow": null});
        assert!(
            serde_json::from_value::<PolicyDecision>(policy_map_effect.clone()).is_ok(),
            "serde_json alone accepts map-encoded PolicyEffect::Allow"
        );

        // 7. Forward-compatible additive unknown fields on unrelated variants MUST succeed.
        let n1_unrelated_variant_poll = serde_json::json!({
            "events": [
                {
                    "seq": 4,
                    "timestamp_ms": 40,
                    "event": {
                        "event_type": "task_status_updated",
                        "task_id": "task-1",
                        "state": "pending",
                        "fencing_epoch": 1,
                        "snapshot": "v2-additive-string"
                    }
                },
                {
                    "seq": 5,
                    "timestamp_ms": 50,
                    "event": {
                        "event_type": "structured_panel_rendered",
                        "panel": {
                            "panel_id": "p3",
                            "title": "MarkdownPanel",
                            "nodes": [{
                                "node_type": "markdown",
                                "text": "hello",
                                "items": ["additive-string"]
                            }]
                        }
                    }
                }
            ],
            "next_seq": 6
        });
        assert!(
            serde_json::from_value::<PollEventsResponse>(n1_unrelated_variant_poll.clone()).is_ok()
        );

        let wire_payloads = vec![
            grant_arr_budget,
            grant_map_trust,
            task_arr_budget,
            snap_arr_poll,
            card_kv_arr_poll,
            card_form_arr_poll,
            policy_map_effect,
            n1_unrelated_variant_poll,
            grant_n1,
        ];

        let (addr, handle) = spawn_scripted_tcp_server(move |stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            for (idx, result_val) in wire_payloads.into_iter().enumerate() {
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                let env = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": (idx as u64) + 1,
                    "result": result_val,
                });
                let encoded = serde_json::to_string(&env).expect("encode resp");
                writer.write_all(encoded.as_bytes()).expect("write resp");
                writer.write_all(b"\n").expect("write nl");
                writer.flush().expect("flush");
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

        let mint_params = MintSubgrantParams {
            parent_grant_id: "root".into(),
            request: SubgrantRequest {
                requested_grant_id: "g".into(),
                max_trust: TrustLevel::L2,
                allowed_paths: vec![],
                budget: BudgetEnvelope {
                    max_usd_micros: 100,
                    max_tokens: 10,
                    max_wall_time_ms: 50,
                    max_steps: 2,
                },
                expires_at_ms: None,
            },
        };
        assert!(matches!(
            client.mint_subgrant(&mint_params),
            Err(ClientError::Serialization(_))
        ));
        assert!(matches!(
            client.mint_subgrant(&mint_params),
            Err(ClientError::Serialization(_))
        ));

        let spec = TaskSpec {
            task_id: TaskId::new("task-1").expect("task id"),
            parent_task_id: None,
            goal: "g".into(),
            acceptance_criteria: vec![],
            constraints: vec![],
            locality: TaskLocality::LocalBound,
            lease_scope: LeaseScope::LocalSingleNode,
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
        };
        assert!(matches!(
            client.create_task(&spec),
            Err(ClientError::Serialization(_))
        ));

        let poll_req = PollEventsRequest {
            since_seq: 0,
            limit: Some(10),
        };
        assert!(matches!(
            client.poll_agui_events(&poll_req),
            Err(ClientError::Serialization(_))
        ));
        assert!(matches!(
            client.poll_agui_events(&poll_req),
            Err(ClientError::Serialization(_))
        ));
        assert!(matches!(
            client.poll_agui_events(&poll_req),
            Err(ClientError::Serialization(_))
        ));

        let envelope = ActionEnvelope {
            action_id: "act-enum-1".into(),
            task_id: TaskId::new("task-1").expect("task id"),
            action_class: ActionClass::ReversibleWorktree,
            required_trust: TrustLevel::L2,
            target_resource: "/workspace/README.md".into(),
            vault_refs: vec![],
            context: PolicyRequestContext {
                grant_id: None,
                web_tainted: false,
                taint_level: TaintLevel::CleanUserIntent,
                egress_zone: EgressZone::ZeroEgress,
                worktree_path: None,
                canonical_target_path: None,
                peer_id: None,
                target_origin: None,
                sensitivity_class: None,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .into(),
        };
        assert!(matches!(
            client.evaluate_policy(&envelope),
            Err(ClientError::Serialization(_))
        ));

        let ok_poll = client
            .poll_agui_events(&poll_req)
            .expect("additive unknown fields on unrelated variants must remain N-1 compatible");
        assert_eq!(ok_poll.events.len(), 2);

        let ok_grant = client
            .mint_subgrant(&mint_params)
            .expect("valid object DTO with unknown extra fields must succeed");
        assert_eq!(ok_grant.grant_id, "g-ok");
        assert_eq!(ok_grant.budget.max_steps, 2);

        handle.join().expect("server thread join");
    }

    #[test]
    fn rejects_oversized_or_deeply_nested_structured_panel_while_keeping_call_raw_open() {
        // 513 Markdown nodes exceeds ADR-0004 MAX_PANEL_NODES (512), though serde alone accepts it.
        let nodes_513: Vec<serde_json::Value> = (0..513)
            .map(|i| serde_json::json!({"node_type": "markdown", "text": format!("n{i}")}))
            .collect();
        let oversized_poll = serde_json::json!({
            "events": [{
                "seq": 1,
                "timestamp_ms": 10,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p-513",
                        "title": "TooManyNodes",
                        "nodes": nodes_513
                    }
                }
            }],
            "next_seq": 2
        });
        assert!(
            serde_json::from_value::<PollEventsResponse>(oversized_poll.clone()).is_ok(),
            "serde_json alone deserializes 513-node panel before StructuredPanel::validate"
        );

        // Depth 33 nested Card exceeds ADR-0004 MAX_PANEL_DEPTH (32).
        let mut deep_node = serde_json::json!({"node_type": "markdown", "text": "leaf"});
        for d in 0..33 {
            deep_node = serde_json::json!({
                "node_type": "card",
                "title": format!("c{d}"),
                "children": [deep_node]
            });
        }
        let deep_poll = serde_json::json!({
            "events": [{
                "seq": 2,
                "timestamp_ms": 20,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p-deep",
                        "title": "TooDeep",
                        "nodes": [deep_node]
                    }
                }
            }],
            "next_seq": 3
        });
        assert!(
            serde_json::from_value::<PollEventsResponse>(deep_poll.clone()).is_ok(),
            "serde_json alone deserializes depth-33 panel before StructuredPanel::validate"
        );

        let wire_payloads = vec![oversized_poll.clone(), deep_poll, oversized_poll];
        let (addr, handle) = spawn_scripted_tcp_server(move |stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            for (idx, result_val) in wire_payloads.into_iter().enumerate() {
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                let env = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": (idx as u64) + 1,
                    "result": result_val,
                });
                let encoded = serde_json::to_string(&env).expect("encode resp");
                writer.write_all(encoded.as_bytes()).expect("write resp");
                writer.write_all(b"\n").expect("write nl");
                writer.flush().expect("flush");
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let req = PollEventsRequest {
            since_seq: 0,
            limit: Some(10),
        };
        assert!(matches!(
            client.poll_agui_events(&req),
            Err(ClientError::Serialization(_))
        ));
        assert!(client.is_open());
        assert!(matches!(
            client.poll_agui_events(&req),
            Err(ClientError::Serialization(_))
        ));
        assert!(client.is_open());

        // Raw API stays unrestricted.
        let raw = client
            .call_raw("agui.poll_events", Some(serde_json::json!({"since_seq": 0})))
            .expect("call_raw must remain unrestricted");
        assert_eq!(
            raw["events"][0]["event"]["panel"]["nodes"]
                .as_array()
                .map(Vec::len),
            Some(513)
        );

        handle.join().expect("server thread join");
    }

    #[test]
    fn poll_agui_events_rejects_quadratic_html_panel_payloads_in_linear_time() {
        // Case 1: Astra R9 PoC — unquoted attribute value swallowing `<a` (250 KB <= 256 KiB).
        let poc_eq_poll = serde_json::json!({
            "events": [{
                "seq": 1,
                "timestamp_ms": 10,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p-quad-eq",
                        "title": "<a x=".repeat(50_000),
                        "nodes": []
                    }
                }
            }],
            "next_seq": 2
        });

        // Case 2: No-`=` attribute name swallowing `<a` (200 KB <= 256 KiB).
        let poc_name_poll = serde_json::json!({
            "events": [{
                "seq": 2,
                "timestamp_ms": 20,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p-quad-name",
                        "title": "<a b".repeat(50_000),
                        "nodes": []
                    }
                }
            }],
            "next_seq": 3
        });

        // Case 3: Valid Markdown autolinks must not false-positive (52 KB <= 64 KiB).
        let valid_autolinks_poll = serde_json::json!({
            "events": [{
                "seq": 3,
                "timestamp_ms": 30,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p-autolinks",
                        "title": "Docs",
                        "nodes": [{
                            "node_type": "markdown",
                            "text": "<https://example.com/doc> ".repeat(2_000)
                        }]
                    }
                }
            }],
            "next_seq": 4
        });

        // Case 4: Shared response-wide step budget across panels.
        // Each panel with `"<a x=".repeat(400)` takes ~400,600 inner HTML scan steps
        // (well below MAX_RESPONSE_HTML_SCAN_STEPS = 1,048,576):
        //   - 1 panel  (~400,600 steps) -> Ok
        //   - 2 panels (~801,200 steps) -> Ok
        //   - 3 panels (~1,201,800 > 1,048,576 steps) -> Err(ClientError::Serialization)
        // A per-panel reset bug would falsely allow the 3-panel response to pass.
        let make_multi_panel_poll = |panel_count: u64, base_seq: u64| {
            let events: Vec<serde_json::Value> = (0..panel_count)
                .map(|idx| {
                    serde_json::json!({
                        "seq": base_seq + idx,
                        "timestamp_ms": 40 + idx,
                        "event": {
                            "event_type": "structured_panel_rendered",
                            "panel": {
                                "panel_id": format!("p-multi-{panel_count}-{idx}"),
                                "title": "<a x=".repeat(400),
                                "nodes": []
                            }
                        }
                    })
                })
                .collect();
            serde_json::json!({
                "events": events,
                "next_seq": base_seq + panel_count
            })
        };
        let one_panel_poll = make_multi_panel_poll(1, 4);
        let two_panel_poll = make_multi_panel_poll(2, 5);
        let three_panel_poll = make_multi_panel_poll(3, 7);

        let wire_payloads = vec![
            poc_eq_poll.clone(),
            poc_name_poll,
            valid_autolinks_poll,
            one_panel_poll,
            two_panel_poll,
            three_panel_poll,
            poc_eq_poll,
        ];
        let (addr, handle) = spawn_scripted_tcp_server(move |stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            for (idx, result_val) in wire_payloads.into_iter().enumerate() {
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                let env = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": (idx as u64) + 1,
                    "result": result_val,
                });
                let encoded = serde_json::to_string(&env).expect("encode resp");
                writer.write_all(encoded.as_bytes()).expect("write resp");
                writer.write_all(b"\n").expect("write nl");
                writer.flush().expect("flush");
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let req = PollEventsRequest {
            since_seq: 0,
            limit: Some(10),
        };

        let t1 = Instant::now();
        assert!(matches!(
            client.poll_agui_events(&req),
            Err(ClientError::Serialization(_))
        ));
        assert!(
            t1.elapsed() < Duration::from_millis(500),
            "PoC case 1 exceeded 500ms budget: {:?}",
            t1.elapsed()
        );
        assert!(client.is_open());

        let t2 = Instant::now();
        assert!(matches!(
            client.poll_agui_events(&req),
            Err(ClientError::Serialization(_))
        ));
        assert!(
            t2.elapsed() < Duration::from_millis(500),
            "PoC case 2 exceeded 500ms budget: {:?}",
            t2.elapsed()
        );
        assert!(client.is_open());

        let ok_resp = client
            .poll_agui_events(&req)
            .expect("valid markdown autolinks must pass precheck and validate");
        assert_eq!(ok_resp.events.len(), 1);
        assert!(client.is_open());

        let one_resp = client
            .poll_agui_events(&req)
            .expect("single 400-rep panel (~400.6k steps) must pass shared budget");
        assert_eq!(one_resp.events.len(), 1);
        assert!(client.is_open());

        let two_resp = client
            .poll_agui_events(&req)
            .expect("two 400-rep panels (~801.2k steps) must pass shared budget");
        assert_eq!(two_resp.events.len(), 2);
        assert!(client.is_open());

        let t4 = Instant::now();
        assert!(matches!(
            client.poll_agui_events(&req),
            Err(ClientError::Serialization(_))
        ));
        assert!(
            t4.elapsed() < Duration::from_millis(500),
            "Three-panel shared-budget PoC exceeded 500ms budget: {:?}",
            t4.elapsed()
        );
        assert!(client.is_open());

        // Raw API stays unrestricted.
        let raw = client
            .call_raw("agui.poll_events", Some(serde_json::json!({"since_seq": 0})))
            .expect("call_raw must remain unrestricted");
        assert_eq!(
            raw["events"][0]["event"]["panel"]["panel_id"].as_str(),
            Some("p-quad-eq")
        );

        handle.join().expect("server thread join");
    }

    #[test]
    fn query_prompt_memory_rejects_quarantined_t2_proposed_and_keeps_connection_open() {
        let mixed_resp = serde_json::json!({
            "entries": [
                {
                    "memory_id": "m-t1",
                    "tier": "T1",
                    "decay_class": "semantic",
                    "content": "CANARY-T1-CONTENT",
                    "confidence": 0.9,
                    "created_at_ms": 100
                },
                {
                    "memory_id": "m-t2-prop",
                    "tier": "T2_PROPOSED",
                    "decay_class": "episodic",
                    "content": "CANARY-QUARANTINE-SECRET",
                    "confidence": 0.9,
                    "created_at_ms": 200
                }
            ]
        });
        let confirmed_resp = serde_json::json!({
            "entries": [
                {
                    "memory_id": "m-t2-conf",
                    "tier": "T2_CONFIRMED",
                    "decay_class": "semantic",
                    "content": "confirmed-fact",
                    "confidence": 0.95,
                    "created_at_ms": 300,
                    "confirmed_by": "owner-local"
                }
            ]
        });

        let wire_payloads = vec![mixed_resp, confirmed_resp];
        let (addr, handle) = spawn_scripted_tcp_server(move |stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            for (idx, result_val) in wire_payloads.into_iter().enumerate() {
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                let env = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": (idx as u64) + 1,
                    "result": result_val,
                });
                let encoded = serde_json::to_string(&env).expect("encode resp");
                writer.write_all(encoded.as_bytes()).expect("write resp");
                writer.write_all(b"\n").expect("write nl");
                writer.flush().expect("flush");
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let req = MemoryQueryRequest {
            query: String::new(),
            limit: Some(10),
        };

        let err = client
            .query_prompt_memory(&req)
            .expect_err("quarantined T2_PROPOSED must be rejected by query_prompt_memory");
        assert!(matches!(err, ClientError::Serialization(_)));
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains("CANARY-QUARANTINE-SECRET"));
        assert!(!rendered.contains("CANARY-T1-CONTENT"));
        assert!(client.is_open(), "connection must stay reusable after DTO validation error");

        let ok = client
            .query_prompt_memory(&req)
            .expect("subsequent T2_CONFIRMED query on same connection must succeed");
        assert_eq!(ok.entries.len(), 1);
        assert_eq!(ok.entries[0].memory_id, "m-t2-conf");
        assert_eq!(ok.entries[0].tier, guanxi_contract::MemoryTier::T2Confirmed);

        handle.join().expect("server thread join");
    }

    #[test]
    fn typed_methods_enforce_contract_value_validators_without_leaking_or_poisoning() {
        let bad_query = serde_json::json!({
            "entries": [{
                "memory_id": "m-bad-conf",
                "tier": "T1",
                "decay_class": "semantic",
                "content": "CANARY-BAD-CONF-QUERY",
                "confidence": 2.0,
                "created_at_ms": 100
            }]
        });
        let bad_confirm = serde_json::json!({
            "memory_id": "m-bad-confirm",
            "tier": "T2_CONFIRMED",
            "decay_class": "semantic",
            "content": "CANARY-BAD-CONF-CONFIRM",
            "confidence": 2.0,
            "created_at_ms": 100,
            "confirmed_by": "owner"
        });
        let bad_snapshot = serde_json::json!({
            "cpu_percent": -1.0,
            "ram_used_mb": 1024,
            "ram_total_mb": 16384,
            "vram_used_mb": 512,
            "vram_limit_mb": 8192,
            "active_workers": 1,
            "governor_paused": false,
            "captured_at_ms": 100
        });
        let bad_agui_t2 = serde_json::json!({
            "events": [{
                "seq": 1,
                "timestamp_ms": 10,
                "event": {
                    "event_type": "t2_proposal_queued",
                    "entry": {
                        "memory_id": "m-agui-bad",
                        "tier": "T2_PROPOSED",
                        "decay_class": "episodic",
                        "content": "CANARY-AGUI-BAD-CONF",
                        "confidence": 2.0,
                        "created_at_ms": 100
                    }
                }
            }],
            "next_seq": 2
        });
        let bad_agui_snap = serde_json::json!({
            "events": [{
                "seq": 2,
                "timestamp_ms": 20,
                "event": {
                    "event_type": "resource_snapshot_updated",
                    "snapshot": {
                        "cpu_percent": -1.0,
                        "ram_used_mb": 1024,
                        "ram_total_mb": 16384,
                        "vram_used_mb": 512,
                        "vram_limit_mb": 8192,
                        "active_workers": 1,
                        "governor_paused": false,
                        "captured_at_ms": 100
                    }
                }
            }],
            "next_seq": 3
        });
        let valid_agui_t2 = serde_json::json!({
            "events": [{
                "seq": 3,
                "timestamp_ms": 30,
                "event": {
                    "event_type": "t2_proposal_queued",
                    "entry": {
                        "memory_id": "m-agui-ok",
                        "tier": "T2_PROPOSED",
                        "decay_class": "episodic",
                        "content": "awaiting human confirmation",
                        "confidence": 0.9,
                        "created_at_ms": 100
                    }
                }
            }],
            "next_seq": 4
        });
        let ok_health = serde_json::json!({
            "ok": true,
            "mock_mode": true,
            "contract_version": "0.9.0",
            "schema_namespace": "guanxi.v1",
            "governor_paused": false,
            "uptime_ms": 42
        });

        let wire_payloads = vec![
            bad_query.clone(),
            bad_confirm,
            bad_snapshot,
            bad_agui_t2,
            bad_agui_snap,
            valid_agui_t2,
            ok_health,
            bad_query,
        ];
        let (addr, handle) = spawn_scripted_tcp_server(move |stream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            for (idx, result_val) in wire_payloads.into_iter().enumerate() {
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                let env = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": (idx as u64) + 1,
                    "result": result_val,
                });
                let encoded = serde_json::to_string(&env).expect("encode resp");
                writer.write_all(encoded.as_bytes()).expect("write resp");
                writer.write_all(b"\n").expect("write nl");
                writer.flush().expect("flush");
            }
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

        let e1 = client
            .query_prompt_memory(&MemoryQueryRequest {
                query: String::new(),
                limit: Some(5),
            })
            .expect_err("confidence 2.0 must fail validation");
        assert!(matches!(e1, ClientError::Serialization(_)));
        let r1 = format!("{e1} | {e1:?}");
        assert!(!r1.contains("CANARY-BAD-CONF-QUERY"));
        assert!(!r1.contains("2.0"));
        assert!(client.is_open());

        let e2 = client
            .confirm_t2_memory(&ConfirmT2Request {
                memory_id: "m-bad-confirm".into(),
                confirmed_by: "owner".into(),
            })
            .expect_err("confirm_t2 confidence 2.0 must fail validation");
        assert!(matches!(e2, ClientError::Serialization(_)));
        assert!(!format!("{e2} | {e2:?}").contains("CANARY-BAD-CONF-CONFIRM"));
        assert!(client.is_open());

        let e3 = client
            .resource_snapshot()
            .expect_err("cpu_percent -1.0 must fail validation");
        assert!(matches!(e3, ClientError::Serialization(_)));
        assert!(!format!("{e3} | {e3:?}").contains("-1"));
        assert!(client.is_open());

        let poll_req = PollEventsRequest {
            since_seq: 0,
            limit: Some(10),
        };
        let e4 = client
            .poll_agui_events(&poll_req)
            .expect_err("T2ProposalQueued confidence 2.0 must fail validation");
        assert!(matches!(e4, ClientError::Serialization(_)));
        assert!(!format!("{e4} | {e4:?}").contains("CANARY-AGUI-BAD-CONF"));
        assert!(client.is_open());

        let e5 = client
            .poll_agui_events(&poll_req)
            .expect_err("ResourceSnapshotUpdated cpu_percent -1.0 must fail validation");
        assert!(matches!(e5, ClientError::Serialization(_)));
        assert!(!format!("{e5} | {e5:?}").contains("-1"));
        assert!(client.is_open());

        // Valid T2ProposalQueued MUST still be delivered to AG-UI for human approval.
        let agui_ok = client
            .poll_agui_events(&poll_req)
            .expect("valid T2ProposalQueued must be accepted in AG-UI");
        assert_eq!(agui_ok.events.len(), 1);
        assert!(client.is_open());

        // Subsequent call on the same connection succeeds cleanly.
        let health = client.health().expect("connection must remain open");
        assert!(health.ok);

        // Raw API stays unrestricted.
        let raw = client
            .call_raw("memory.query_prompt", Some(serde_json::json!({"query": ""})))
            .expect("call_raw must stay unrestricted");
        assert_eq!(raw["entries"][0]["confidence"], serde_json::json!(2.0));

        handle.join().expect("server thread join");
    }
}
