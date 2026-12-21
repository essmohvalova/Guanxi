//! Typed synchronous NDJSON JSON-RPC 2.0 client implementation (`GuanxidRpcClient`).

use std::collections::HashMap;
use std::fmt;
use std::io::BufReader;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::time::{Duration, Instant};

use guanxi_contract::agui::{AgUiEvent, PanelActionAck, PanelActionCallback};
use guanxi_contract::capability::{CapabilityInvocation, CapabilityInvocationResult};
use guanxi_contract::governor::{PauseAck, PauseCommand, ResourceSnapshot, ResumeAck};
use guanxi_contract::is_js_safe_u64;
use guanxi_contract::memory_otel::{MemoryEntry, MemoryTier};
use guanxi_contract::mesh_ops::{PeerRevokeAck, PeerRevokeCommand};
use guanxi_contract::policy::{is_non_root_posix_path, ActionEnvelope, GrantToken, PolicyDecision};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, AppendJournalAck, CapabilityListResponse, ConfirmT2Request,
    HealthResponse, LeaseGrant, MemoryPutAck, MemoryQueryRequest, MemoryQueryResponse,
    MintSubgrantParams, PollEventsRequest, PollEventsResponse, RpcId, RpcMethod, RpcResponse,
    ShutdownAck, ShutdownRequest, TaskIdParams, TaskRecord, VersionResponse, JSONRPC_VERSION,
    MAX_FRAME_BYTES,
};
use guanxi_contract::task_handoff::{HandoffEnvelope, TaskId, TaskJournalEntry, TaskSpec};
use guanxi_contract::vault_ipc::{VaultResolveRequest, VaultResolveResult};

use super::error::ClientError;
use super::framing::{
    encode_no_params_frame, read_bounded_frame, strip_crlf, write_bounded_frame,
    BorrowedRpcRequest, BoundedWriter, READER_BUFFER_BYTES,
};
#[cfg(unix)]
use super::transport::connect_unix_stream;
use super::transport::{connect_tcp_stream, TransportStream};
use super::validation::validate_result_shape;

#[derive(Default)]
struct TrieNode<'a> {
    children: HashMap<&'a str, usize>,
    terminal: bool,
}

/// Iterative arena-backed POSIX segment trie for `O(total_bytes)` path containment checks
/// with `O(1)` stack usage on insert, lookup, and drop.
struct AllowedPathTrie<'a> {
    nodes: Vec<TrieNode<'a>>,
}

impl<'a> AllowedPathTrie<'a> {
    fn from_allowed_paths(paths: &'a [String]) -> Self {
        let mut trie = Self {
            nodes: vec![TrieNode::default()],
        };
        for path in paths {
            trie.insert(path.as_str());
        }
        trie
    }

    fn insert(&mut self, path: &'a str) {
        if !is_non_root_posix_path(path) {
            return;
        }
        let mut node_idx = 0usize;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let Some(node) = self.nodes.get(node_idx) else {
                return;
            };
            if node.terminal {
                return;
            }
            let next_idx = match node.children.get(seg) {
                Some(&existing) => existing,
                None => {
                    let idx = self.nodes.len();
                    self.nodes.push(TrieNode::default());
                    if let Some(parent) = self.nodes.get_mut(node_idx) {
                        parent.children.insert(seg, idx);
                    }
                    idx
                }
            };
            node_idx = next_idx;
        }
        if let Some(node) = self.nodes.get_mut(node_idx) {
            node.terminal = true;
        }
    }

    fn allows(&self, path: &str) -> bool {
        if !is_non_root_posix_path(path) {
            return false;
        }
        let mut node_idx = 0usize;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let Some(node) = self.nodes.get(node_idx) else {
                return false;
            };
            let Some(&next_idx) = node.children.get(seg) else {
                return false;
            };
            let Some(next) = self.nodes.get(next_idx) else {
                return false;
            };
            if next.terminal {
                return true;
            }
            node_idx = next_idx;
        }
        false
    }
}

/// Returns `true` iff every path in `granted` satisfies `is_non_root_posix_path` and lies within
/// some non-root POSIX path in `requested`, matching `is_path_within_allowed` in linear time.
pub(super) fn allowed_paths_are_attenuated(granted: &[String], requested: &[String]) -> bool {
    if granted.is_empty() {
        return true;
    }
    let trie = AllowedPathTrie::from_allowed_paths(requested);
    granted.iter().all(|p| trie.allows(p.as_str()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    Open,
    Closed,
    Poisoned,
}

/// Typed synchronous NDJSON JSON-RPC 2.0 client for `guanxid`.
pub struct GuanxidRpcClient {
    pub(super) reader: BufReader<TransportStream>,
    writer: TransportStream,
    pub(super) next_id: Option<u64>,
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

macro_rules! call_typed_no_params {
    ($self:expr, $method:expr, $resp_ty:ty) => {{
        let raw = $self.call_method_no_params($method)?;
        validate_result_shape($method, &raw)?;
        serde_json::from_value::<$resp_ty>(raw).map_err(|_| {
            ClientError::Serialization(concat!("failed to decode ", stringify!($resp_ty)).into())
        })
    }};
}

macro_rules! call_typed_with_params {
    ($self:expr, $method:expr, $params:expr, $resp_ty:ty) => {{
        let raw =
            $self.call_method_with_params($method, $params, |w, p| serde_json::to_writer(w, p))?;
        validate_result_shape($method, &raw)?;
        serde_json::from_value::<$resp_ty>(raw).map_err(|_| {
            ClientError::Serialization(concat!("failed to decode ", stringify!($resp_ty)).into())
        })
    }};
}

impl GuanxidRpcClient {
    /// Connects to a local `guanxid` Unix domain socket (`#[cfg(unix)]`).
    ///
    /// Rejects `timeout.is_zero()` and overflowing durations strictly before opening any socket,
    /// normalizes redundant `/` and `.` segments (without collapsing `..`) before tracking raw
    /// connect concurrency, caps unverified pre-canonicalization threads separately, verifies the
    /// canonicalized path refers to a non-symlink Unix socket whose byte length fits `SUN_LEN`,
    /// re-checks the absolute deadline before initiating `UnixStream::connect` on the
    /// canonicalized path, and never falls back to connecting to the raw uncanonicalized path.
    #[cfg(unix)]
    pub fn connect_unix(path: impl AsRef<Path>, timeout: Duration) -> Result<Self, ClientError> {
        let (read_stream, writer) = connect_unix_stream(path.as_ref(), timeout)?;
        Ok(Self {
            reader: BufReader::with_capacity(READER_BUFFER_BYTES, read_stream),
            writer,
            next_id: Some(1),
            timeout,
            state: ClientState::Open,
        })
    }

    /// Connects to a local loopback `guanxid` TCP endpoint (e.g. `127.0.0.1:<port>` or `[::1]:<port>`).
    ///
    /// Rejects `timeout.is_zero()`, overflowing durations, and any non-loopback IP strictly before
    /// opening any socket, and enforces the connect deadline before returning `Ok(Self)`.
    pub fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<Self, ClientError> {
        let (read_stream, writer) = connect_tcp_stream(addr, timeout)?;
        Ok(Self {
            reader: BufReader::with_capacity(READER_BUFFER_BYTES, read_stream),
            writer,
            next_id: Some(1),
            timeout,
            state: ClientState::Open,
        })
    }

    /// Returns `true` when the underlying connection is still open and usable.
    pub fn is_open(&self) -> bool {
        self.state == ClientState::Open
    }

    /// Sends a raw JSON-RPC 2.0 request for `method` with optional `params` and returns the
    /// decoded `result` value without applying typed DTO, quarantine, panel, or correlation-ID
    /// checks.
    ///
    /// Useful for negative wire-protocol tests (such as bypassing client-side `VaultRef::parse`
    /// or `MemoryEntry::validate`).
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
        match params.as_ref() {
            Some(val) => {
                self.send_request_with(method, Some(val), |w, p| serde_json::to_writer(w, p))
            }
            None => self.send_request_no_params(method),
        }
    }

    fn call_method_no_params(
        &mut self,
        method: RpcMethod,
    ) -> Result<serde_json::Value, ClientError> {
        self.send_request_no_params(method.as_str())
    }

    fn call_method_with_params<P: ?Sized, F>(
        &mut self,
        method: RpcMethod,
        params: &P,
        encode_params: F,
    ) -> Result<serde_json::Value, ClientError>
    where
        F: FnOnce(&mut BoundedWriter, &P) -> Result<(), serde_json::Error>,
    {
        self.send_request_with(method.as_str(), Some(params), encode_params)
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

    fn check_open_and_next_id(&mut self) -> Result<u64, ClientError> {
        match self.state {
            ClientState::Open => {}
            ClientState::Closed => {
                let msg = if self.next_id.is_none() {
                    "JSON-RPC request id sequence exhausted"
                } else {
                    "connection was closed by shutdown"
                };
                return Err(ClientError::Closed(msg.into()));
            }
            ClientState::Poisoned => {
                return Err(ClientError::Closed(
                    "connection was poisoned after an earlier transport or protocol error".into(),
                ));
            }
        }
        match self.next_id {
            Some(id) => Ok(id),
            None => {
                self.state = ClientState::Closed;
                self.writer.shutdown_both();
                Err(ClientError::Closed(
                    "JSON-RPC request id sequence exhausted".into(),
                ))
            }
        }
    }

    fn send_request_no_params(&mut self, method: &str) -> Result<serde_json::Value, ClientError> {
        let request_id_num = self.check_open_and_next_id()?;
        let wire = encode_no_params_frame(request_id_num, method, MAX_FRAME_BYTES)?;
        self.exchange_encoded_frame(request_id_num, &wire)
    }

    fn send_request_with<P: ?Sized, F>(
        &mut self,
        method: &str,
        params: Option<&P>,
        encode_params: F,
    ) -> Result<serde_json::Value, ClientError>
    where
        F: FnOnce(&mut BoundedWriter, &P) -> Result<(), serde_json::Error>,
    {
        let request_id_num = self.check_open_and_next_id()?;
        let req = BorrowedRpcRequest {
            id: request_id_num,
            method,
            params,
        };
        let wire = req.encode_to_bounded_frame(MAX_FRAME_BYTES, encode_params)?;
        self.exchange_encoded_frame(request_id_num, &wire)
    }

    pub(super) fn read_bounded_frame_poisoning(
        &mut self,
        deadline: Instant,
    ) -> Result<Vec<u8>, ClientError> {
        match read_bounded_frame(&mut self.reader, deadline) {
            Ok(frame) => Ok(frame),
            Err(err) => {
                self.poison();
                Err(err)
            }
        }
    }

    fn exchange_encoded_frame(
        &mut self,
        request_id_num: u64,
        wire: &[u8],
    ) -> Result<serde_json::Value, ClientError> {
        let deadline = self.compute_deadline()?;
        let next_after = request_id_num.checked_add(1);
        self.next_id = next_after;

        if let Err(err) = write_bounded_frame(&mut self.writer, wire, deadline) {
            self.poison();
            return Err(err);
        }

        let raw_frame = self.read_bounded_frame_poisoning(deadline)?;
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
            return Err(ClientError::Protocol(
                "empty JSON-RPC response frame".into(),
            ));
        }

        let raw_val = match guanxi_contract::parse_json_unique(text) {
            Ok(v) => v,
            Err(_) => {
                self.poison();
                return Err(ClientError::Protocol(
                    "invalid JSON-RPC 2.0 response envelope".into(),
                ));
            }
        };

        if !raw_val.is_object() {
            self.poison();
            return Err(ClientError::Protocol(
                "JSON-RPC 2.0 response must be a JSON object".into(),
            ));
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

        let expected_id = RpcId::Number(request_id_num);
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

        if next_after.is_none() {
            self.state = ClientState::Closed;
            self.writer.shutdown_both();
        }

        match response {
            RpcResponse::Ok(ok) => Ok(ok.result),
            RpcResponse::Err(err) => Err(ClientError::Rpc(err.error)),
        }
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

    /// Calls `system.shutdown`, closing the socket and marking the client closed only when
    /// `ack.shutting_down` is `true` (or when the `u64` request ID sequence was just exhausted).
    pub fn shutdown(&mut self, req: &ShutdownRequest) -> Result<ShutdownAck, ClientError> {
        let ack: ShutdownAck =
            call_typed_with_params!(self, RpcMethod::SystemShutdown, req, ShutdownAck)?;
        if ack.shutting_down {
            self.writer.shutdown_both();
            self.state = ClientState::Closed;
        }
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

    /// Calls `policy.mint_subgrant`, verifying `grant_id` (rejecting self-delegation),
    /// `parent_grant_id`, `max_trust`, `budget`, `allowed_paths`, and `expires_at_ms` attenuation
    /// invariants.
    pub fn mint_subgrant(
        &mut self,
        params: &MintSubgrantParams,
    ) -> Result<GrantToken, ClientError> {
        let grant: GrantToken =
            call_typed_with_params!(self, RpcMethod::PolicyMintSubgrant, params, GrantToken)?;
        let budget_ok =
            grant.budget.is_js_safe() && grant.budget.is_narrower_or_equal(&params.request.budget);
        let paths_ok =
            allowed_paths_are_attenuated(&grant.allowed_paths, &params.request.allowed_paths);
        let expiry_ok = grant.expires_at_ms.is_none_or(is_js_safe_u64)
            && params
                .request
                .expires_at_ms
                .is_none_or(|req_exp| grant.expires_at_ms.is_some_and(|exp| exp <= req_exp));
        if grant.grant_id != params.request.requested_grant_id
            || grant.grant_id == params.parent_grant_id
            || grant.parent_grant_id.as_deref() != Some(params.parent_grant_id.as_str())
            || grant.max_trust > params.request.max_trust
            || !budget_ok
            || !paths_ok
            || !expiry_ok
        {
            return Err(ClientError::Serialization(
                "GrantToken violates mint_subgrant attenuation invariants".into(),
            ));
        }
        Ok(grant)
    }

    // -------------------------------------------------------------------------
    // Vault port (1 method)
    // -------------------------------------------------------------------------

    /// Calls `vault.resolve_ref`, verifying the echoed `vault_ref`.
    pub fn resolve_vault_ref(
        &mut self,
        req: &VaultResolveRequest,
    ) -> Result<VaultResolveResult, ClientError> {
        let res: VaultResolveResult =
            call_typed_with_params!(self, RpcMethod::VaultResolveRef, req, VaultResolveResult)?;
        if res.vault_ref != req.vault_ref {
            return Err(ClientError::Serialization(
                "VaultResolveResult vault_ref does not match request".into(),
            ));
        }
        Ok(res)
    }

    // -------------------------------------------------------------------------
    // Task & Handoff port (4 methods)
    // -------------------------------------------------------------------------

    /// Calls `task.create`, verifying the echoed `task_id`.
    pub fn create_task(&mut self, spec: &TaskSpec) -> Result<TaskRecord, ClientError> {
        let rec: TaskRecord =
            call_typed_with_params!(self, RpcMethod::TaskCreate, spec, TaskRecord)?;
        if rec.spec.task_id != spec.task_id {
            return Err(ClientError::Serialization(
                "TaskRecord task_id does not match request".into(),
            ));
        }
        Ok(rec)
    }

    /// Calls `task.append_journal`, verifying the echoed `task_id`.
    pub fn append_journal(
        &mut self,
        entry: &TaskJournalEntry,
    ) -> Result<AppendJournalAck, ClientError> {
        let ack: AppendJournalAck =
            call_typed_with_params!(self, RpcMethod::TaskAppendJournal, entry, AppendJournalAck)?;
        if ack.task_id != entry.task_id {
            return Err(ClientError::Serialization(
                "AppendJournalAck task_id does not match request".into(),
            ));
        }
        Ok(ack)
    }

    /// Calls `task.get_handoff`, verifying the echoed `task_id`.
    pub fn get_handoff(&mut self, task_id: &TaskId) -> Result<HandoffEnvelope, ClientError> {
        let params = TaskIdParams {
            task_id: task_id.clone(),
        };
        let env: HandoffEnvelope =
            call_typed_with_params!(self, RpcMethod::TaskGetHandoff, &params, HandoffEnvelope)?;
        if env.task_id != *task_id {
            return Err(ClientError::Serialization(
                "HandoffEnvelope task_id does not match request".into(),
            ));
        }
        Ok(env)
    }

    /// Calls `task.acquire_lease`, verifying the echoed `task_id`.
    pub fn acquire_lease(&mut self, req: &AcquireLeaseRequest) -> Result<LeaseGrant, ClientError> {
        let grant: LeaseGrant =
            call_typed_with_params!(self, RpcMethod::TaskAcquireLease, req, LeaseGrant)?;
        if grant.task_id != req.task_id {
            return Err(ClientError::Serialization(
                "LeaseGrant task_id does not match request".into(),
            ));
        }
        Ok(grant)
    }

    // -------------------------------------------------------------------------
    // Memory port (3 methods)
    // -------------------------------------------------------------------------

    /// Calls `memory.put`, validating `entry` before transmitting bytes on the wire and verifying
    /// the returned `memory_id`, `tier`, and `T2_PROPOSED` quarantine flag.
    pub fn put_memory(&mut self, entry: &MemoryEntry) -> Result<MemoryPutAck, ClientError> {
        entry.validate().map_err(|_| {
            ClientError::InvalidConfig("MemoryEntry failed contract validation".into())
        })?;
        let ack: MemoryPutAck =
            call_typed_with_params!(self, RpcMethod::MemoryPut, entry, MemoryPutAck)?;
        if ack.memory_id != entry.memory_id
            || ack.tier != entry.tier
            || (entry.tier == MemoryTier::T2Proposed && !ack.quarantined)
        {
            return Err(ClientError::Serialization(
                "MemoryPutAck violates memory_id, tier, or quarantine invariant".into(),
            ));
        }
        Ok(ack)
    }

    /// Calls `memory.query_prompt`, enforcing requested `limit`, [`MemoryEntry::validate`], and
    /// prompt-context quarantine (`T2_PROPOSED` entries are never returned to the prompt loop).
    pub fn query_prompt_memory(
        &mut self,
        req: &MemoryQueryRequest,
    ) -> Result<MemoryQueryResponse, ClientError> {
        let resp: MemoryQueryResponse =
            call_typed_with_params!(self, RpcMethod::MemoryQueryPrompt, req, MemoryQueryResponse)?;
        if let Some(limit) = req.limit {
            if resp.entries.len() > limit as usize {
                return Err(ClientError::Serialization(
                    "MemoryQueryResponse exceeded requested limit".into(),
                ));
            }
        }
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

    /// Calls `memory.confirm_t2`, enforcing [`MemoryEntry::validate`], `tier == T2_CONFIRMED`,
    /// and matching `memory_id` (does not require `confirmed_by` equality because confirmation is
    /// idempotent).
    pub fn confirm_t2_memory(
        &mut self,
        req: &ConfirmT2Request,
    ) -> Result<MemoryEntry, ClientError> {
        let entry: MemoryEntry =
            call_typed_with_params!(self, RpcMethod::MemoryConfirmT2, req, MemoryEntry)?;
        entry.validate().map_err(|_| {
            ClientError::Serialization("MemoryEntry failed contract validation".into())
        })?;
        if entry.tier != MemoryTier::T2Confirmed || entry.memory_id != req.memory_id {
            return Err(ClientError::Serialization(
                "confirm_t2 response violates tier or memory_id invariant".into(),
            ));
        }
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

    /// Calls `capability.invoke`, verifying the echoed `capability_id`.
    pub fn invoke_capability(
        &mut self,
        invocation: &CapabilityInvocation,
    ) -> Result<CapabilityInvocationResult, ClientError> {
        let expected_cap_id = match invocation {
            CapabilityInvocation::CapCliRun { capability_id, .. }
            | CapabilityInvocation::TypedInvoke { capability_id, .. } => capability_id.as_str(),
        };
        let res: CapabilityInvocationResult = call_typed_with_params!(
            self,
            RpcMethod::CapabilityInvoke,
            invocation,
            CapabilityInvocationResult
        )?;
        if res.capability_id != expected_cap_id {
            return Err(ClientError::Serialization(
                "CapabilityInvocationResult capability_id does not match request".into(),
            ));
        }
        Ok(res)
    }

    // -------------------------------------------------------------------------
    // Mesh port (1 method)
    // -------------------------------------------------------------------------

    /// Calls `mesh.revoke_peer`, verifying the echoed `peer_endpoint_id`.
    pub fn revoke_peer(&mut self, cmd: &PeerRevokeCommand) -> Result<PeerRevokeAck, ClientError> {
        let ack: PeerRevokeAck =
            call_typed_with_params!(self, RpcMethod::MeshRevokePeer, cmd, PeerRevokeAck)?;
        if ack.peer_endpoint_id != cmd.peer_endpoint_id {
            return Err(ClientError::Serialization(
                "PeerRevokeAck peer_endpoint_id does not match request".into(),
            ));
        }
        Ok(ack)
    }

    // -------------------------------------------------------------------------
    // AG-UI port (2 methods)
    // -------------------------------------------------------------------------

    /// Calls `agui.poll_events`, enforcing requested `limit`, and validates every returned
    /// [`guanxi_contract::agui::AgUiEnvelope`] directly via
    /// [`guanxi_contract::agui::AgUiEnvelope::validate`] (relying on the contract's linear `O(N)`
    /// HTML/event-handler sanitizer) plus `T2ProposalQueued` tier quarantine.
    pub fn poll_agui_events(
        &mut self,
        req: &PollEventsRequest,
    ) -> Result<PollEventsResponse, ClientError> {
        let resp: PollEventsResponse =
            call_typed_with_params!(self, RpcMethod::AgUiPollEvents, req, PollEventsResponse)?;
        if let Some(limit) = req.limit {
            if resp.events.len() > limit as usize {
                return Err(ClientError::Serialization(
                    "PollEventsResponse exceeded requested limit".into(),
                ));
            }
        }
        for env in &resp.events {
            env.validate().map_err(|_| {
                ClientError::Serialization("AgUiEnvelope failed contract safety validation".into())
            })?;
            if let AgUiEvent::T2ProposalQueued { entry } = &env.event {
                if entry.tier != MemoryTier::T2Proposed {
                    return Err(ClientError::Serialization(
                        "T2ProposalQueued entry must have tier T2_PROPOSED".into(),
                    ));
                }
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
