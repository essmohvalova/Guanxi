//! `GovernorPort` implementation with incremental `active_workers` tracking and symmetric
//! `ResourceSnapshotUpdated` events on both `pause_all` and `resume`.

use std::time::Instant;

use guanxi_contract::agui::AgUiEvent;
use guanxi_contract::governor::{
    GovernorPhase, PauseAck, PauseCommand, ResourceSnapshot, ResumeAck,
};
use guanxi_contract::ports::{GovernorPort, PortError};
use guanxi_contract::task_handoff::TaskState;

use super::state::{now_unix_ms, MockState};
use super::MockEngine;

impl GovernorPort for MockEngine {
    fn pause_all(&self, cmd: &PauseCommand) -> Result<PauseAck, PortError> {
        let start = Instant::now();
        let mut state = self.lock_state()?;
        state.governor_paused = true;

        let mut parked_tasks = Vec::new();
        let mut active_workers = state.active_workers;
        for task in state.tasks.values_mut() {
            if task.record.state == TaskState::Running {
                MockState::set_task_state(&mut active_workers, task, TaskState::PausedByGovernor);
                parked_tasks.push((task.record.spec.task_id.clone(), task.record.fencing_epoch));
            }
        }
        state.active_workers = active_workers;
        let active_leases_parked = u32::try_from(parked_tasks.len()).unwrap_or(u32::MAX);

        for (task_id, fencing_epoch) in parked_tasks {
            state.push_agui_event_best_effort(AgUiEvent::TaskStatusUpdated {
                task_id,
                state: TaskState::PausedByGovernor,
                fencing_epoch,
            });
        }
        let snapshot = state.current_resource_snapshot();
        state.push_agui_event_best_effort(AgUiEvent::ResourceSnapshotUpdated { snapshot });

        let gate_latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let phase_reached = if cmd.unload_vram {
            GovernorPhase::DrainAndUnload
        } else {
            GovernorPhase::Gate
        };

        Ok(PauseAck {
            paused: true,
            phase_reached,
            gate_latency_ms,
            active_leases_parked,
        })
    }

    fn resume(&self) -> Result<ResumeAck, PortError> {
        let mut state = self.lock_state()?;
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
            resumed_at_ms: now_unix_ms(),
        })
    }

    fn snapshot(&self) -> Result<ResourceSnapshot, PortError> {
        let state = self.lock_state()?;
        Ok(state.current_resource_snapshot())
    }
}
