//! Unified [`PortError`] and 8 synchronous `&self` port traits implemented by `guanxid`.

use std::fmt;

use crate::agui::{PanelActionAck, PanelActionCallback};
use crate::capability::{CapabilityInvocation, CapabilityInvocationResult};
use crate::governor::{PauseAck, PauseCommand, ResourceSnapshot, ResumeAck};
use crate::memory_otel::MemoryEntry;
use crate::mesh_ops::{PeerRevokeAck, PeerRevokeCommand};
use crate::policy::{ActionEnvelope, GrantToken, PolicyDecision, PolicyError};
use crate::rpc::{
    AcquireLeaseRequest, AppendJournalAck, CapabilityListResponse, ConfirmT2Request, LeaseGrant,
    MemoryPutAck, MemoryQueryRequest, MemoryQueryResponse, MintSubgrantParams, PollEventsRequest,
    PollEventsResponse, RpcErrorCode, RpcErrorObject, TaskRecord,
};
use crate::task_handoff::{HandoffEnvelope, TaskId, TaskJournalEntry, TaskSpec};
use crate::vault_ipc::{VaultResolveRequest, VaultResolveResult};
use crate::REDACTED_DEBUG;

/// Unified error returned by all synchronous port traits and converted into `RpcErrorObject`.
///
/// Callers must never place raw secrets or PAN/CVV inputs in `data`; only structured diagnostic
/// metadata (such as `{"current_epoch": 3}`) belongs there. The custom `Debug` and `Display`
/// implementations redact both `message` and `data` while preserving `pub message: String` for
/// lossless wire conversion.
#[derive(Clone, PartialEq)]
pub struct PortError {
    pub code: RpcErrorCode,
    pub message: String,
    pub data: Option<serde_json::Value>,
}

impl fmt::Debug for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortError")
            .field("code", &self.code)
            .field("message", &REDACTED_DEBUG)
            .field("data", &self.data.as_ref().map(|_| REDACTED_DEBUG))
            .finish()
    }
}

impl PortError {
    /// Creates a [`PortError`] without additional structured `data`.
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Creates a [`PortError`] with structured JSON `data` (e.g. `{"current_epoch": 3}`).
    pub fn with_data(
        code: RpcErrorCode,
        message: impl Into<String>,
        data: serde_json::Value,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, REDACTED_DEBUG)
    }
}

impl std::error::Error for PortError {}

impl From<PolicyError> for PortError {
    fn from(err: PolicyError) -> Self {
        Self::new(RpcErrorCode::POLICY_DENIED, err.to_string())
    }
}

impl From<PortError> for RpcErrorObject {
    fn from(err: PortError) -> Self {
        Self {
            code: err.code,
            message: err.message,
            data: err.data,
        }
    }
}

/// Port 1: Task lifecycle, verifiable journal, handoff compaction, and lease acquisition.
pub trait TaskHandoffPort {
    fn create_task(&self, spec: TaskSpec) -> Result<TaskRecord, PortError>;
    fn append_journal(&self, entry: TaskJournalEntry) -> Result<AppendJournalAck, PortError>;
    fn get_handoff(&self, task_id: &TaskId) -> Result<HandoffEnvelope, PortError>;
    fn acquire_lease(&self, req: &AcquireLeaseRequest) -> Result<LeaseGrant, PortError>;
}

/// Port 2: Tier-0 policy evaluation (`L0..L4`, web taint) and monotonic subgrant minting.
pub trait PolicyPort {
    fn evaluate(&self, envelope: &ActionEnvelope) -> Result<PolicyDecision, PortError>;
    fn mint_subgrant(&self, params: &MintSubgrantParams) -> Result<GrantToken, PortError>;
}

/// Port 3: 3-Mode Vault Broker resolution (`0` raw secrets returned).
pub trait VaultPort {
    fn resolve_ref(&self, req: &VaultResolveRequest) -> Result<VaultResolveResult, PortError>;
}

/// Port 4: 3-layer Resource Governor (`PAUSE ALL <= 2 s`, resume, telemetry snapshot).
pub trait GovernorPort {
    fn pause_all(&self, cmd: &PauseCommand) -> Result<PauseAck, PortError>;
    fn resume(&self) -> Result<ResumeAck, PortError>;
    fn snapshot(&self) -> Result<ResourceSnapshot, PortError>;
}

/// Port 5: Capability discovery and sandboxed `guanxi cap run` / typed invocation.
pub trait CapabilityPort {
    fn list(&self) -> Result<CapabilityListResponse, PortError>;
    fn invoke(
        &self,
        invocation: &CapabilityInvocation,
    ) -> Result<CapabilityInvocationResult, PortError>;
}

/// Port 6: Mesh operations and group peer revocation (`< 500 ms` SLA, Chaos C6).
pub trait MeshOpsPort {
    fn revoke_peer(&self, cmd: &PeerRevokeCommand) -> Result<PeerRevokeAck, PortError>;
}

/// Port 7: `Dendrem <= 50K` memory admission, prompt retrieval, and `T2_PROPOSED` confirmation.
pub trait MemoryPort {
    fn put(&self, entry: MemoryEntry) -> Result<MemoryPutAck, PortError>;
    fn query_prompt(&self, req: &MemoryQueryRequest) -> Result<MemoryQueryResponse, PortError>;
    fn confirm_t2(&self, req: &ConfirmT2Request) -> Result<MemoryEntry, PortError>;
}

/// Port 8: AG-UI monitoring event polling and `StructuredPanel` action callbacks.
pub trait AgUiPort {
    fn poll_events(&self, req: &PollEventsRequest) -> Result<PollEventsResponse, PortError>;
    fn submit_panel_action(
        &self,
        callback: &PanelActionCallback,
    ) -> Result<PanelActionAck, PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::TrustLevel;

    #[test]
    fn policy_error_converts_to_port_error_and_rpc_error_object() {
        let pe = PolicyError::TrustEscalation {
            parent: TrustLevel::L1,
            requested: TrustLevel::L4,
        };
        let port_err: PortError = pe.into();
        assert_eq!(port_err.code, RpcErrorCode::POLICY_DENIED);
        assert!(port_err.to_string().contains("-32001"));

        let rpc_err: RpcErrorObject = port_err.into();
        assert_eq!(rpc_err.code, RpcErrorCode::POLICY_DENIED);
        assert!(rpc_err.data.is_none());

        let with_data = PortError::with_data(
            RpcErrorCode::FENCING_CONFLICT,
            "PORT_MSG_CANARY",
            serde_json::json!({"detail": "PORT_DATA_CANARY"}),
        );
        assert!(!format!("{with_data:?}").contains("PORT_DATA_CANARY"));
        assert!(!format!("{with_data:#?}").contains("PORT_DATA_CANARY"));
        assert!(!format!("{with_data:?}").contains("PORT_MSG_CANARY"));
        assert!(!format!("{with_data}").contains("PORT_MSG_CANARY"));
        assert!(format!("{with_data}").contains("-32003"));
        assert!(format!("{with_data}").contains("<redacted>"));
        assert!(format!("{with_data:?}").contains("<redacted>"));
        assert_eq!(RpcErrorObject::from(with_data).message, "PORT_MSG_CANARY");
    }
}
