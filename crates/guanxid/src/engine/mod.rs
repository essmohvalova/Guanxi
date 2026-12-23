//! Deterministic in-memory mock engine implementing all 8 synchronous `&self` port traits
//! from `guanxi_contract::ports` plus `system.*` introspection.
//!
//! # Locking invariant
//! Internal state uses [`std::sync::Mutex`], acquired and released strictly within synchronous
//! `&self` port methods — **never** held across any `.await` point.

mod capability;
mod executor;
mod governor;
mod memory;
mod mesh_agui;
mod policy;
mod state;
mod tasks;
#[cfg(test)]
mod tests;
mod vault;

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use guanxi_contract::memory_otel::MAX_ACTIVE_VECTORS;
use guanxi_contract::ports::PortError;
use guanxi_contract::rpc::{
    HealthResponse, PollEventsRequest, RpcErrorCode, RpcId, VersionResponse, MAX_FRAME_BYTES,
};
use guanxi_contract::{CONTRACT_PORTS, CONTRACT_VERSION, SCHEMA_NAMESPACE};

use self::state::MockState;

/// Default maximum number of concurrent client connections (`--socket` / `--tcp`).
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// Default ring-buffer event-count capacity for AG-UI events.
pub const DEFAULT_MAX_AGUI_EVENTS: usize = 1_000;
/// Default ring-buffer serialized byte capacity for AG-UI events (`16 MiB`).
pub const DEFAULT_MAX_AGUI_EVENT_BYTES: usize = 16 * 1024 * 1024;
/// Default idle 0-byte connection timeout (`120 s`, strictly `>> DEFAULT_MID_FRAME_TIMEOUT`).
pub const DEFAULT_IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);
/// Default post-first-byte mid-frame read deadline on `--socket` / `--tcp`.
pub const DEFAULT_MID_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cap on tracked grant tokens in `MockState`.
pub const DEFAULT_MAX_GRANTS: usize = 4_096;
/// Default cap on revoked peer IDs in `MockState`.
pub const DEFAULT_MAX_REVOKED_PEERS: usize = 4_096;
/// Default cap on tracked tasks in `MockState`.
pub const DEFAULT_MAX_TASKS: usize = 4_096;
/// Default cap on retained task and journal bytes in `MockState` (`64 MiB`).
pub const DEFAULT_MAX_TASK_BYTES: usize = 64 * 1024 * 1024;
/// Default cap on journal entries retained per task in `MockState`.
pub const DEFAULT_MAX_JOURNAL_ENTRIES_PER_TASK: usize = 10_000;
/// Default cap on retained memory bytes in `MockState` (`64 MiB`).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default page size for `memory.query_prompt` when `limit` is omitted.
pub(crate) const DEFAULT_MEMORY_QUERY_LIMIT: usize = 20;
/// Maximum allowed page size for `memory.query_prompt` and `agui.poll_events`.
pub(crate) const MAX_PAGE_LIMIT: usize = 1_000;
/// Default page size for `agui.poll_events` when `limit` is omitted.
pub(crate) const DEFAULT_AGUI_POLL_LIMIT: usize = 50;

/// Tunable resource caps for [`MockEngine`] and transport server loops.
#[derive(Debug, Clone)]
pub struct MockServerConfig {
    pub max_active_vectors: usize,
    pub max_memory_bytes: usize,
    pub max_grants: usize,
    pub max_revoked_peers: usize,
    pub max_tasks: usize,
    pub max_task_bytes: usize,
    pub max_journal_entries_per_task: usize,
    pub max_agui_events: usize,
    pub max_agui_event_bytes: usize,
    pub max_connections: usize,
    pub idle_connection_timeout: Duration,
    pub mid_frame_timeout: Duration,
}

impl Default for MockServerConfig {
    fn default() -> Self {
        Self {
            max_active_vectors: MAX_ACTIVE_VECTORS,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_grants: DEFAULT_MAX_GRANTS,
            max_revoked_peers: DEFAULT_MAX_REVOKED_PEERS,
            max_tasks: DEFAULT_MAX_TASKS,
            max_task_bytes: DEFAULT_MAX_TASK_BYTES,
            max_journal_entries_per_task: DEFAULT_MAX_JOURNAL_ENTRIES_PER_TASK,
            max_agui_events: DEFAULT_MAX_AGUI_EVENTS,
            max_agui_event_bytes: DEFAULT_MAX_AGUI_EVENT_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            idle_connection_timeout: DEFAULT_IDLE_CONNECTION_TIMEOUT,
            mid_frame_timeout: DEFAULT_MID_FRAME_TIMEOUT,
        }
    }
}

/// Deterministic in-memory Tier-0 mock engine safe to share across tasks via `Arc<MockEngine>`.
pub struct MockEngine {
    started_at: Instant,
    config: MockServerConfig,
    state: Mutex<MockState>,
}

impl MockEngine {
    /// Creates a new [`MockEngine`] initialized with `"root"` grant, 2 mock capabilities,
    /// and a pre-seeded validated AG-UI `StructuredPanelRendered` (`seq = 1`).
    pub fn new(config: MockServerConfig) -> Self {
        let state = MockState::new(&config);
        Self {
            started_at: Instant::now(),
            config,
            state: Mutex::new(state),
        }
    }

    /// Returns the server configuration associated with this engine.
    pub fn config(&self) -> &MockServerConfig {
        &self.config
    }

    pub(crate) fn lock_state(&self) -> Result<MutexGuard<'_, MockState>, PortError> {
        self.state.lock().map_err(|_| {
            PortError::new(
                RpcErrorCode::INTERNAL_ERROR,
                "mock engine internal state lock poisoned",
            )
        })
    }

    /// Serves `system.health` (always allowed, even while `governor_paused == true`).
    pub fn system_health(&self) -> Result<HealthResponse, PortError> {
        let state = self.lock_state()?;
        let uptime_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(HealthResponse {
            ok: true,
            mock_mode: true,
            contract_version: CONTRACT_VERSION.to_owned(),
            schema_namespace: SCHEMA_NAMESPACE.to_owned(),
            governor_paused: state.governor_paused,
            uptime_ms,
        })
    }

    /// Serves `system.version` (always allowed, even while `governor_paused == true`).
    pub fn system_version(&self) -> VersionResponse {
        VersionResponse {
            crate_version: env!("CARGO_PKG_VERSION").to_owned(),
            contract_version: CONTRACT_VERSION.to_owned(),
            schema_namespace: SCHEMA_NAMESPACE.to_owned(),
            ports: CONTRACT_PORTS.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// Encodes an `agui.poll_events` JSON-RPC 2.0 NDJSON response directly in one pass using
    /// `partition_point` and cached pre-serialized event JSON bytes (`<= MAX_FRAME_BYTES`).
    pub(crate) fn poll_events_wire(
        &self,
        id: Option<&RpcId>,
        req: &PollEventsRequest,
    ) -> Result<Vec<u8>, PortError> {
        let prefix = crate::rpc::poll_events_shell_prefix(id).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "response exceeds MAX_FRAME_BYTES",
            )
        })?;

        let limit = match req.limit {
            Some(0) => 0,
            Some(n) => usize::try_from(n)
                .unwrap_or(MAX_PAGE_LIMIT)
                .min(MAX_PAGE_LIMIT),
            None => DEFAULT_AGUI_POLL_LIMIT,
        };

        let middle = b"],\"next_seq\":";
        let suffix = b"}}\n";
        let base_fixed = prefix
            .len()
            .saturating_add(middle.len())
            .saturating_add(suffix.len());

        let state = self.lock_state()?;
        if limit == 0 {
            return crate::rpc::assemble_poll_events_frame(prefix, &[], req.since_seq).ok_or_else(
                || {
                    PortError::new(
                        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                        "response exceeds MAX_FRAME_BYTES",
                    )
                },
            );
        }

        let start = state
            .agui_events
            .partition_point(|e| e.seq <= req.since_seq);
        let mut kept: Vec<&[u8]> = Vec::new();
        let mut running_bytes = 0usize;
        let mut last_seq = req.since_seq;

        for ev in state.agui_events.iter().skip(start).take(limit) {
            let comma = usize::from(!kept.is_empty());
            let seq_digits = crate::rpc::decimal_digits(ev.seq);
            let candidate_len = base_fixed
                .saturating_add(seq_digits)
                .saturating_add(running_bytes)
                .saturating_add(comma)
                .saturating_add(ev.encoded_json.len());
            if candidate_len <= MAX_FRAME_BYTES {
                running_bytes = running_bytes
                    .saturating_add(comma)
                    .saturating_add(ev.encoded_json.len());
                kept.push(ev.encoded_json.as_slice());
                last_seq = ev.seq;
            } else {
                break;
            }
        }

        if kept.is_empty() && start < state.agui_events.len() {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "agui.poll_events single event exceeds MAX_FRAME_BYTES",
            ));
        }

        crate::rpc::assemble_poll_events_frame(prefix, &kept, last_seq).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "response exceeds MAX_FRAME_BYTES",
            )
        })
    }
}
