//! Typed request/response DTO structs for all 21 `Contract v0.9.0` JSON-RPC methods.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::agui::AgUiEnvelope;
use crate::capability::CapabilityManifest;
use crate::memory_otel::{MemoryEntry, MemoryTier};
use crate::mesh_ops::{FencingEpoch, LeaseScope};
use crate::policy::SubgrantRequest;
use crate::task_handoff::{TaskId, TaskSpec, TaskState};

/// Result DTO for `system.health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HealthResponse {
    pub ok: bool,
    pub mock_mode: bool,
    pub contract_version: String,
    pub schema_namespace: String,
    pub governor_paused: bool,
    pub uptime_ms: u64,
}

/// Result DTO for `system.version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VersionResponse {
    pub crate_version: String,
    pub contract_version: String,
    pub schema_namespace: String,
    pub ports: Vec<String>,
}

/// Params DTO for `system.shutdown`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ShutdownRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Result DTO for `system.shutdown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShutdownAck {
    pub shutting_down: bool,
}

/// Params DTO for `policy.mint_subgrant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MintSubgrantParams {
    pub parent_grant_id: String,
    pub request: SubgrantRequest,
}

/// Result DTO for `task.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskRecord {
    pub spec: TaskSpec,
    pub state: TaskState,
    pub fencing_epoch: FencingEpoch,
    pub created_at_ms: u64,
}

/// Result DTO for `task.append_journal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppendJournalAck {
    pub task_id: TaskId,
    pub step_index: u64,
    pub fencing_epoch: FencingEpoch,
}

/// Params DTO for `task.get_handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskIdParams {
    pub task_id: TaskId,
}

/// Params DTO for `task.acquire_lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AcquireLeaseRequest {
    pub task_id: TaskId,
    pub scope: LeaseScope,
    #[serde(default)]
    pub expected_epoch: Option<FencingEpoch>,
}

/// Result DTO for `task.acquire_lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeaseGrant {
    pub task_id: TaskId,
    pub scope: LeaseScope,
    pub fencing_epoch: FencingEpoch,
    pub granted_at_ms: u64,
}

/// Result DTO for `memory.put`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryPutAck {
    pub memory_id: String,
    pub tier: MemoryTier,
    pub quarantined: bool,
}

/// Params DTO for `memory.query_prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryQueryRequest {
    pub query: String,
    #[serde(default)]
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub limit: Option<u32>,
}

/// Result DTO for `memory.query_prompt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryQueryResponse {
    pub entries: Vec<MemoryEntry>,
}

/// Params DTO for `memory.confirm_t2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfirmT2Request {
    pub memory_id: String,
    pub confirmed_by: String,
}

/// Result DTO for `capability.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityListResponse {
    pub capabilities: Vec<CapabilityManifest>,
}

/// Params DTO for `agui.poll_events`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct PollEventsRequest {
    #[serde(default)]
    pub since_seq: u64,
    #[serde(default)]
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub limit: Option<u32>,
}

/// Result DTO for `agui.poll_events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PollEventsResponse {
    pub events: Vec<AgUiEnvelope>,
    pub next_seq: u64,
}
