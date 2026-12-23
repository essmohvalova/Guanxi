//! Adapter for the in-memory Gate 1 engine. No transport or DTO parsing here.
use guanxi_contract::ports::{
    AgUiPort, CapabilityPort, GovernorPort, MemoryPort, PortError, TaskHandoffPort,
};
use guanxi_contract::rpc::ShutdownRequest;

use super::MockEngine;
use crate::rpc::{Command, EncodedReply, Reply, RpcExecutor};
use crate::transport::{Server, TransportLimits};

impl Server for MockEngine {
    fn transport_limits(&self) -> TransportLimits {
        TransportLimits {
            max_connections: self.config.max_connections,
            idle_connection_timeout: self.config.idle_connection_timeout,
            mid_frame_timeout: self.config.mid_frame_timeout,
        }
    }

    fn is_mock(&self) -> bool {
        true
    }
}

impl RpcExecutor for MockEngine {
    fn authorize_shutdown(
        &self,
        _request: &ShutdownRequest,
        _is_notification: bool,
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn execute(&self, command: Command, reply: Reply) -> EncodedReply {
        let budget = reply.result_budget();
        match command {
            Command::SystemHealth => reply.mock_result(self.system_health()),
            Command::SystemVersion => reply.mock_result(Ok(self.system_version())),
            Command::PolicyEvaluate(env) => {
                reply.mock_result(self.evaluate_with_budget(&env, budget))
            }
            Command::PolicyMintSubgrant(req) => {
                reply.mock_result(self.mint_subgrant_with_budget(&req, budget))
            }
            Command::VaultResolveRef(req) => {
                reply.mock_result(self.resolve_ref_with_budget(&req, budget))
            }
            Command::TaskCreate(spec) => {
                reply.mock_result(self.create_task_with_budget(spec, budget))
            }
            Command::TaskAppendJournal(entry) => {
                reply.mock_result(self.append_journal_with_budget(entry, budget))
            }
            Command::TaskGetHandoff(req) => reply.mock_result(self.get_handoff(&req.task_id)),
            Command::TaskAcquireLease(req) => {
                reply.mock_result(self.acquire_lease_with_budget(&req, budget))
            }
            Command::MemoryPut(entry) => reply.mock_result(self.put_with_budget(entry, budget)),
            Command::MemoryQueryPrompt(req) => reply.mock_result(self.query_prompt(&req)),
            Command::MemoryConfirmT2(req) => {
                reply.mock_result(self.confirm_t2_with_budget(&req, budget))
            }
            Command::GovernorPauseAll(cmd) => {
                reply.mock_result(self.pause_all_with_budget(&cmd, budget))
            }
            Command::GovernorResume => reply.mock_result(self.resume_with_budget(budget)),
            Command::GovernorSnapshot => reply.mock_result(self.snapshot()),
            Command::CapabilityList => reply.mock_result(self.list()),
            Command::CapabilityInvoke(inv) => {
                reply.mock_result(self.invoke_with_budget(&inv, budget))
            }
            Command::MeshRevokePeer(cmd) => {
                reply.mock_result(self.revoke_peer_with_budget(&cmd, budget))
            }
            Command::AgUiPollEvents(req) => {
                reply.cached_events(|id| self.poll_events_wire(id, &req))
            }
            Command::AgUiSubmitPanelAction(cb) => reply.mock_result(self.submit_panel_action(&cb)),
        }
    }
}
