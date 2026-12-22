//! `TaskHandoffPort` implementation with atomic pre-commit size guards, per-task `entry_id`
//! uniqueness, JS-safe checks, and regression-aware handoff compaction.

use std::collections::BTreeSet;

use guanxi_contract::agui::AgUiEvent;
use guanxi_contract::mesh_ops::{FencingEpoch, LeaseScope};
use guanxi_contract::ports::{PortError, TaskHandoffPort};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, AppendJournalAck, LeaseGrant, RpcErrorCode, TaskRecord,
};
use guanxi_contract::task_handoff::{
    CompactionSummary, HandoffEnvelope, TaskId, TaskJournalEntry, TaskSpec, TaskState,
    VerifierOutcome,
};
use guanxi_contract::{is_js_safe_u64, MAX_SAFE_JS_INT};

use super::state::{
    check_result_budget_fits, estimate_journal_entry_bytes, estimate_task_record_bytes,
    fencing_conflict_error, governor_paused_error, now_unix_ms, validate_identifier, MockState,
    MockTask, MAX_IDENTIFIER_LEN,
};
use super::MockEngine;

impl MockEngine {
    pub(crate) fn create_task_with_budget(
        &self,
        spec: TaskSpec,
        result_budget: Option<usize>,
    ) -> Result<TaskRecord, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        validate_identifier("task_id", spec.task_id.as_str(), MAX_IDENTIFIER_LEN)?;
        if let Some(ref parent) = spec.parent_task_id {
            validate_identifier("parent_task_id", parent.as_str(), MAX_IDENTIFIER_LEN)?;
        }
        if !spec.budget.is_js_safe() {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "task budget exceeds MAX_SAFE_JS_INT",
            ));
        }
        if state.tasks.contains_key(&spec.task_id) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "task already exists",
            ));
        }
        if state.tasks.len() >= self.config.max_tasks {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "task capacity limit exceeded",
            ));
        }

        let task_id = spec.task_id.clone();
        let record = TaskRecord {
            spec,
            state: TaskState::Pending,
            fencing_epoch: FencingEpoch::new(1),
            created_at_ms: now_unix_ms(),
        };
        let record_bytes = estimate_task_record_bytes(&record);
        let next_task_bytes = state.task_bytes.checked_add(record_bytes).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "task byte budget exceeded",
            )
        })?;
        if next_task_bytes > self.config.max_task_bytes {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "task byte budget exceeded",
            ));
        }

        // Pre-check projected Ok response AND worst-case TaskStatusUpdated AG-UI events
        // (longest state `PausedByGovernor` + max JS-safe epoch) BEFORE mutating state.
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &record),
            "task.create response exceeds MAX_FRAME_BYTES",
        )?;
        let event_seq = state.peek_checked_event_seq(0)?;
        let _worst_case = state.prepare_checked_agui_event(
            AgUiEvent::TaskStatusUpdated {
                task_id: task_id.clone(),
                state: TaskState::PausedByGovernor,
                fencing_epoch: FencingEpoch::new(MAX_SAFE_JS_INT),
            },
            event_seq,
        )?;
        let prepared_event = state.prepare_checked_agui_event(
            AgUiEvent::TaskStatusUpdated {
                task_id: task_id.clone(),
                state: TaskState::Pending,
                fencing_epoch: FencingEpoch::new(1),
            },
            event_seq,
        )?;

        state.task_bytes = next_task_bytes;
        state.tasks.insert(
            task_id,
            MockTask {
                record: record.clone(),
                journal: Vec::new(),
                entry_ids: BTreeSet::new(),
                last_step_index: None,
            },
        );
        if let Some(stored) = prepared_event {
            state.push_prepared_agui_event(stored);
        }
        Ok(record)
    }

    pub(crate) fn append_journal_with_budget(
        &self,
        entry: TaskJournalEntry,
        result_budget: Option<usize>,
    ) -> Result<AppendJournalAck, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        validate_identifier("task_id", entry.task_id.as_str(), MAX_IDENTIFIER_LEN)?;
        validate_identifier("entry_id", &entry.entry_id, MAX_IDENTIFIER_LEN)?;
        if entry.step_index == u64::MAX || !is_js_safe_u64(entry.step_index) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "step_index must be <= MAX_SAFE_JS_INT and strictly less than u64::MAX",
            ));
        }
        if !is_js_safe_u64(entry.timestamp_ms) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "timestamp_ms exceeds MAX_SAFE_JS_INT",
            ));
        }

        let (transitioned_to_running, ack) = {
            let task = state
                .tasks
                .get(&entry.task_id)
                .ok_or_else(|| PortError::new(RpcErrorCode::NOT_FOUND, "task not found"))?;
            if entry.fencing_epoch != task.record.fencing_epoch {
                return Err(fencing_conflict_error(task.record.fencing_epoch));
            }
            if task.journal.len() >= self.config.max_journal_entries_per_task {
                return Err(PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    "task journal capacity limit exceeded",
                ));
            }
            if task.entry_ids.contains(&entry.entry_id) {
                return Err(PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    "duplicate entry_id for task",
                ));
            }
            if let Some(prev) = task.last_step_index {
                if entry.step_index <= prev {
                    return Err(PortError::new(
                        RpcErrorCode::INVALID_PARAMS,
                        format!(
                            "step_index must be strictly greater than previous step_index {prev}"
                        ),
                    ));
                }
            }
            let ack = AppendJournalAck {
                task_id: entry.task_id.clone(),
                step_index: entry.step_index,
                fencing_epoch: entry.fencing_epoch,
            };
            (task.record.state == TaskState::Pending, ack)
        };

        let entry_bytes = estimate_journal_entry_bytes(&entry);
        let next_task_bytes = state.task_bytes.checked_add(entry_bytes).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "task byte budget exceeded",
            )
        })?;
        if next_task_bytes > self.config.max_task_bytes {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "task byte budget exceeded",
            ));
        }

        // Pre-check ack response and ALL AG-UI events before mutating task or sequence counters.
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &ack),
            "task.append_journal response exceeds MAX_FRAME_BYTES",
        )?;
        let mut seq_offset = 0u64;
        let prepared_status = if transitioned_to_running {
            let seq = state.peek_checked_event_seq(seq_offset)?;
            seq_offset = seq_offset.saturating_add(1);
            state.prepare_checked_agui_event(
                AgUiEvent::TaskStatusUpdated {
                    task_id: entry.task_id.clone(),
                    state: TaskState::Running,
                    fencing_epoch: ack.fencing_epoch,
                },
                seq,
            )?
        } else {
            None
        };
        let action_seq = state.peek_checked_event_seq(seq_offset)?;
        seq_offset = seq_offset.saturating_add(1);
        let prepared_action = state.prepare_checked_agui_event(
            AgUiEvent::AgentActionLogged {
                task_id: entry.task_id.clone(),
                entry: entry.clone(),
            },
            action_seq,
        )?;
        let prepared_verdict = if let Some(verdict) = entry.verdict.clone() {
            let verdict_seq = state.peek_checked_event_seq(seq_offset)?;
            state.prepare_checked_agui_event(
                AgUiEvent::VerifierVerdictEmitted {
                    task_id: entry.task_id.clone(),
                    verdict,
                },
                verdict_seq,
            )?
        } else {
            None
        };

        // Commit state strictly after every pre-flight check succeeds.
        let task_id = entry.task_id.clone();
        let step_index = entry.step_index;
        let entry_id = entry.entry_id.clone();
        {
            let state_ref = &mut *state;
            if let Some(task) = state_ref.tasks.get_mut(&task_id) {
                state_ref.task_bytes = next_task_bytes;
                task.last_step_index = Some(step_index);
                task.entry_ids.insert(entry_id);
                if transitioned_to_running {
                    MockState::set_task_state(
                        &mut state_ref.active_workers,
                        task,
                        TaskState::Running,
                    );
                }
                task.journal.push(entry);
            }
        }

        if let Some(stored) = prepared_status {
            state.push_prepared_agui_event(stored);
        }
        if let Some(stored) = prepared_action {
            state.push_prepared_agui_event(stored);
        }
        if let Some(stored) = prepared_verdict {
            state.push_prepared_agui_event(stored);
        }

        Ok(ack)
    }

    pub(crate) fn acquire_lease_with_budget(
        &self,
        req: &AcquireLeaseRequest,
        result_budget: Option<usize>,
    ) -> Result<LeaseGrant, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        validate_identifier("task_id", req.task_id.as_str(), MAX_IDENTIFIER_LEN)?;

        let (grant, next_state, next_epoch, should_emit) = {
            let task = state
                .tasks
                .get(&req.task_id)
                .ok_or_else(|| PortError::new(RpcErrorCode::NOT_FOUND, "task not found"))?;
            let prev_state = task.record.state;
            let next_state =
                if matches!(prev_state, TaskState::Pending | TaskState::PausedByGovernor) {
                    TaskState::Running
                } else {
                    prev_state
                };

            match req.scope {
                LeaseScope::LocalSingleNode => {
                    let epoch = task.record.fencing_epoch;
                    (
                        LeaseGrant {
                            task_id: req.task_id.clone(),
                            scope: req.scope,
                            fencing_epoch: epoch,
                            granted_at_ms: now_unix_ms(),
                        },
                        next_state,
                        epoch,
                        next_state != prev_state,
                    )
                }
                LeaseScope::FleetLinearizable => {
                    if req.expected_epoch != Some(task.record.fencing_epoch) {
                        return Err(fencing_conflict_error(task.record.fencing_epoch));
                    }
                    let next_epoch = task.record.fencing_epoch.next().ok_or_else(|| {
                        PortError::new(
                            RpcErrorCode::INTERNAL_ERROR,
                            "fencing epoch counter overflow",
                        )
                    })?;
                    (
                        LeaseGrant {
                            task_id: req.task_id.clone(),
                            scope: req.scope,
                            fencing_epoch: next_epoch,
                            granted_at_ms: now_unix_ms(),
                        },
                        next_state,
                        next_epoch,
                        true,
                    )
                }
            }
        };

        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &grant),
            "task.acquire_lease response exceeds MAX_FRAME_BYTES",
        )?;
        let prepared_event = if should_emit {
            let seq = state.peek_checked_event_seq(0)?;
            state.prepare_checked_agui_event(
                AgUiEvent::TaskStatusUpdated {
                    task_id: req.task_id.clone(),
                    state: next_state,
                    fencing_epoch: next_epoch,
                },
                seq,
            )?
        } else {
            None
        };

        {
            let state_ref = &mut *state;
            if let Some(task) = state_ref.tasks.get_mut(&req.task_id) {
                task.record.fencing_epoch = next_epoch;
                MockState::set_task_state(&mut state_ref.active_workers, task, next_state);
            }
        }
        if let Some(stored) = prepared_event {
            state.push_prepared_agui_event(stored);
        }

        Ok(grant)
    }
}

impl TaskHandoffPort for MockEngine {
    fn create_task(&self, spec: TaskSpec) -> Result<TaskRecord, PortError> {
        self.create_task_with_budget(spec, crate::rpc::default_ok_result_byte_budget())
    }

    fn append_journal(&self, entry: TaskJournalEntry) -> Result<AppendJournalAck, PortError> {
        self.append_journal_with_budget(entry, crate::rpc::default_ok_result_byte_budget())
    }

    fn get_handoff(&self, task_id: &TaskId) -> Result<HandoffEnvelope, PortError> {
        validate_identifier("task_id", task_id.as_str(), MAX_IDENTIFIER_LEN)?;
        let state = self.lock_state()?;
        let task = state
            .tasks
            .get(task_id)
            .ok_or_else(|| PortError::new(RpcErrorCode::NOT_FOUND, "task not found"))?;

        if task.journal.is_empty() {
            return Ok(HandoffEnvelope {
                task_id: task_id.clone(),
                from_cycle: 0,
                to_cycle: 1,
                confirmed_progress: Vec::new(),
                open_requirements: task.record.spec.acceptance_criteria.clone(),
                artifact_refs: Vec::new(),
                compaction: CompactionSummary {
                    original_tokens: 0,
                    compacted_tokens: 0,
                    preserved_requirements_count: 0,
                    dropped_noise_notes: Vec::new(),
                },
                fencing_epoch: task.record.fencing_epoch,
            });
        }

        let from_cycle = u32::try_from(task.journal.len()).unwrap_or(u32::MAX - 1);
        let to_cycle = from_cycle.saturating_add(1);

        let mut passed_checks: BTreeSet<&str> = BTreeSet::new();
        let mut confirmed_progress = Vec::new();
        let mut seen_artifacts: BTreeSet<&str> = BTreeSet::new();
        let mut artifact_refs = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut confirmed_bytes: u64 = 0;

        for entry in &task.journal {
            total_bytes = total_bytes.saturating_add(entry.summary.len() as u64);
            let is_confirmed = match &entry.verdict {
                None => false,
                Some(v) => {
                    for ev in &v.evidence_refs {
                        total_bytes = total_bytes.saturating_add(ev.len() as u64);
                        if seen_artifacts.insert(ev.as_str()) {
                            artifact_refs.push(ev.clone());
                        }
                    }
                    let passed = if v.outcome == VerifierOutcome::Pass {
                        for check in &v.checks_passed {
                            passed_checks.insert(check.as_str());
                        }
                        true
                    } else {
                        false
                    };
                    // Subsequent failures reopen previously passed criteria (fail-closed if both
                    // appear in the same verdict).
                    for failed in &v.checks_failed {
                        passed_checks.remove(failed.as_str());
                    }
                    passed
                }
            };
            if is_confirmed {
                confirmed_bytes = confirmed_bytes.saturating_add(entry.summary.len() as u64);
                confirmed_progress.push(entry.summary.clone());
            }
            for art in &entry.artifacts {
                total_bytes = total_bytes.saturating_add(art.len() as u64);
                if seen_artifacts.insert(art.as_str()) {
                    artifact_refs.push(art.clone());
                }
            }
        }

        let open_requirements: Vec<String> = task
            .record
            .spec
            .acceptance_criteria
            .iter()
            .filter(|req| !passed_checks.contains(req.as_str()))
            .cloned()
            .collect();
        let preserved_requirements_count =
            u32::try_from(open_requirements.len()).unwrap_or(u32::MAX);
        let compacted_tokens = if confirmed_progress.is_empty() {
            0
        } else {
            confirmed_bytes.max(1)
        };

        Ok(HandoffEnvelope {
            task_id: task_id.clone(),
            from_cycle,
            to_cycle,
            confirmed_progress,
            open_requirements,
            artifact_refs,
            compaction: CompactionSummary {
                original_tokens: total_bytes.max(1),
                compacted_tokens,
                preserved_requirements_count,
                dropped_noise_notes: Vec::new(),
            },
            fencing_epoch: task.record.fencing_epoch,
        })
    }

    fn acquire_lease(&self, req: &AcquireLeaseRequest) -> Result<LeaseGrant, PortError> {
        self.acquire_lease_with_budget(req, crate::rpc::default_ok_result_byte_budget())
    }
}
