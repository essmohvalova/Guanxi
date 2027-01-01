//! `GovernorPort` implementation with incremental `active_workers` tracking and symmetric
//! `ResourceSnapshotUpdated` events on both `pause_all` and `resume`.

use std::time::Instant;

use guanxi_contract::agui::AgUiEvent;
use guanxi_contract::governor::{
    GovernorPhase, PauseAck, PauseCommand, ResourceSnapshot, ResumeAck,
};
use guanxi_contract::ports::{GovernorPort, PortError};
use guanxi_contract::task_handoff::TaskState;
use guanxi_contract::MAX_SAFE_JS_INT;

use super::state::{check_result_budget_fits, now_unix_ms, MockState};
use super::MockEngine;

impl MockEngine {
    pub(crate) fn pause_all_with_budget(
        &self,
        cmd: &PauseCommand,
        result_budget: Option<usize>,
    ) -> Result<PauseAck, PortError> {
        #[cfg(test)]
        {
            self.pause_all_with_budget_inner(cmd, result_budget, None)
        }
        #[cfg(not(test))]
        {
            self.pause_all_with_budget_inner(cmd, result_budget)
        }
    }

    fn pause_all_with_budget_inner(
        &self,
        cmd: &PauseCommand,
        result_budget: Option<usize>,
        #[cfg(test)] on_commit_hook: Option<&dyn Fn()>,
    ) -> Result<PauseAck, PortError> {
        let start = Instant::now();
        let mut state = self.lock_state()?;

        let running_count = state
            .tasks
            .values()
            .filter(|task| task.record.state == TaskState::Running)
            .count();
        let active_leases_parked = u32::try_from(running_count).unwrap_or(u32::MAX);
        let phase_reached = if cmd.unload_vram {
            GovernorPhase::DrainAndUnload
        } else {
            GovernorPhase::Gate
        };
        // Pre-commit response-size check reserving worst-case `MAX_SAFE_JS_INT` width for
        // `gate_latency_ms` so measuring after setting `governor_paused`, parking tasks, and
        // recording AG-UI events can never exceed `result_budget`.
        let probe_ack = PauseAck {
            paused: true,
            phase_reached,
            gate_latency_ms: MAX_SAFE_JS_INT,
            active_leases_parked,
        };
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &probe_ack),
            "governor.pause_all response exceeds MAX_FRAME_BYTES",
        )?;

        state.governor_paused = true;

        let mut parked_tasks = Vec::with_capacity(running_count);
        let mut active_workers = state.active_workers;
        for task in state.tasks.values_mut() {
            if task.record.state == TaskState::Running {
                MockState::set_task_state(&mut active_workers, task, TaskState::PausedByGovernor);
                parked_tasks.push((task.record.spec.task_id.clone(), task.record.fencing_epoch));
            }
        }
        state.active_workers = active_workers;

        for (task_id, fencing_epoch) in parked_tasks {
            state.push_agui_event_best_effort(AgUiEvent::TaskStatusUpdated {
                task_id,
                state: TaskState::PausedByGovernor,
                fencing_epoch,
            });
        }
        let snapshot = state.current_resource_snapshot();
        state.push_agui_event_best_effort(AgUiEvent::ResourceSnapshotUpdated { snapshot });

        #[cfg(test)]
        if let Some(hook) = on_commit_hook {
            hook();
        }

        let gate_latency_ms = u64::try_from(start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .min(MAX_SAFE_JS_INT);
        Ok(PauseAck {
            paused: true,
            phase_reached,
            gate_latency_ms,
            active_leases_parked,
        })
    }

    pub(crate) fn resume_with_budget(
        &self,
        result_budget: Option<usize>,
    ) -> Result<ResumeAck, PortError> {
        let mut state = self.lock_state()?;
        let probe_ack = ResumeAck {
            paused: false,
            resumed_at_ms: MAX_SAFE_JS_INT,
        };
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &probe_ack),
            "governor.resume response exceeds MAX_FRAME_BYTES",
        )?;

        state.governor_paused = false;

        let mut resumed_tasks = Vec::new();
        let mut active_workers = state.active_workers;
        for task in state.tasks.values_mut() {
            if task.record.state == TaskState::PausedByGovernor {
                MockState::set_task_state(&mut active_workers, task, TaskState::Running);
                resumed_tasks.push((task.record.spec.task_id.clone(), task.record.fencing_epoch));
            }
        }
        state.active_workers = active_workers;

        for (task_id, fencing_epoch) in resumed_tasks {
            state.push_agui_event_best_effort(AgUiEvent::TaskStatusUpdated {
                task_id,
                state: TaskState::Running,
                fencing_epoch,
            });
        }
        let snapshot = state.current_resource_snapshot();
        state.push_agui_event_best_effort(AgUiEvent::ResourceSnapshotUpdated { snapshot });

        Ok(ResumeAck {
            paused: false,
            resumed_at_ms: now_unix_ms().min(MAX_SAFE_JS_INT),
        })
    }
}

impl GovernorPort for MockEngine {
    fn pause_all(&self, cmd: &PauseCommand) -> Result<PauseAck, PortError> {
        self.pause_all_with_budget(cmd, crate::rpc::default_ok_result_byte_budget())
    }

    fn resume(&self) -> Result<ResumeAck, PortError> {
        self.resume_with_budget(crate::rpc::default_ok_result_byte_budget())
    }

    fn snapshot(&self) -> Result<ResourceSnapshot, PortError> {
        let state = self.lock_state()?;
        Ok(state.current_resource_snapshot())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use guanxi_contract::is_js_safe_u64;
    use guanxi_contract::rpc::RpcErrorCode;

    use super::*;
    use crate::engine::MockServerConfig;

    #[test]
    fn pause_all_measures_gate_latency_after_state_mutation_while_preserving_precommit_budget() {
        let engine = MockEngine::new(MockServerConfig::default());
        let cmd = PauseCommand {
            reason: "latency order regression".to_owned(),
            requested_by: "test".to_owned(),
            unload_vram: false,
            issued_at_ms: 1_734_437_202_000,
        };
        let probe_len = serde_json::to_vec(&PauseAck {
            paused: true,
            phase_reached: GovernorPhase::Gate,
            gate_latency_ms: MAX_SAFE_JS_INT,
            active_leases_parked: 0,
        })
        .unwrap()
        .len();

        // 1. Tight budget 1 byte below worst-case PauseAck probe must fail BEFORE setting governor_paused.
        let err = engine
            .pause_all_with_budget(&cmd, Some(probe_len.saturating_sub(1)))
            .expect_err("budget below worst-case PauseAck probe must fail pre-commit");
        assert_eq!(err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
        assert!(!engine.lock_state().unwrap().governor_paused);

        // 2. At exact worst-case budget, a 25ms delay after setting governor_paused must be
        //    measured in `ack.gate_latency_ms`, and the final serialized ACK must fit the budget.
        let delay = || std::thread::sleep(Duration::from_millis(25));
        let ack = engine
            .pause_all_with_budget_inner(&cmd, Some(probe_len), Some(&delay))
            .expect("pause_all at exact worst-case budget must succeed");
        assert!(ack.paused);
        assert_eq!(ack.phase_reached, GovernorPhase::Gate);
        assert!(
            ack.gate_latency_ms >= 20,
            "gate_latency_ms ({}) must measure work performed while pausing governor",
            ack.gate_latency_ms
        );
        assert!(is_js_safe_u64(ack.gate_latency_ms));
        assert!(serde_json::to_vec(&ack).unwrap().len() <= probe_len);
        assert!(engine.lock_state().unwrap().governor_paused);
    }
}
