//! Deterministic in-memory mock engine implementing all 8 synchronous `&self` port traits
//! from `guanxi_contract::ports` plus `system.*` introspection.
//!
//! # Locking invariant
//! Internal state uses [`std::sync::Mutex`], acquired and released strictly within synchronous
//! `&self` port methods — **never** held across any `.await` point.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guanxi_contract::agui::{
    ActionButtonStyle, AgUiEnvelope, AgUiEvent, KeyValueItem, PanelActionAck, PanelActionCallback,
    StructuredPanel, StructuredPanelNode,
};
use guanxi_contract::capability::{
    CapabilityInvocation, CapabilityInvocationResult, CapabilityManifest, InstallScope,
};
use guanxi_contract::governor::{
    GovernorPhase, PauseAck, PauseCommand, ResourceSnapshot, ResumeAck,
};
use guanxi_contract::memory_otel::{MemoryEntry, MemoryTier, MAX_ACTIVE_VECTORS};
use guanxi_contract::mesh_ops::{
    FencingEpoch, LeaseScope, PeerQuotaLedgerEntry, PeerRevokeAck, PeerRevokeCommand,
    QuotaEntryState,
};
use guanxi_contract::policy::{
    is_non_root_posix_path, is_path_within_allowed, is_safe_posix_path, mint_subgrant, ActionClass,
    ActionEnvelope, BudgetEnvelope, EgressZone, GrantToken, PolicyDecision, PolicyEffect,
    TaintLevel, TrustLevel,
};
use guanxi_contract::ports::{
    AgUiPort, CapabilityPort, GovernorPort, MemoryPort, MeshOpsPort, PolicyPort, PortError,
    TaskHandoffPort, VaultPort,
};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, AppendJournalAck, CapabilityListResponse, ConfirmT2Request,
    HealthResponse, LeaseGrant, MemoryPutAck, MemoryQueryRequest, MemoryQueryResponse,
    MintSubgrantParams, PollEventsRequest, PollEventsResponse, RpcErrorCode, TaskRecord,
    VersionResponse, MAX_FRAME_BYTES,
};
use guanxi_contract::task_handoff::{
    CompactionSummary, HandoffEnvelope, TaskId, TaskJournalEntry, TaskSpec, TaskState,
    VerifierOutcome,
};
use guanxi_contract::vault_ipc::{
    contains_bank_card_input, is_sensitive_card_field, DataSensitivityClass, VaultResolveRequest,
    VaultResolveResult,
};
use guanxi_contract::{
    BANK_CARD_DENY, CONTRACT_PORTS, CONTRACT_VERSION, MAX_SAFE_JS_INT, SCHEMA_NAMESPACE,
};

/// Default maximum number of concurrent client connections (`--socket` / `--tcp`).
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// Default ring-buffer capacity for AG-UI events.
pub const DEFAULT_MAX_AGUI_EVENTS: usize = 1_000;
/// Default post-first-byte mid-frame read deadline on `--socket` / `--tcp`.
pub const DEFAULT_MID_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Default page size for `memory.query_prompt` when `limit` is omitted.
const DEFAULT_MEMORY_QUERY_LIMIT: usize = 20;
/// Maximum allowed page size for `memory.query_prompt` and `agui.poll_events`.
const MAX_PAGE_LIMIT: usize = 1_000;
/// Default page size for `agui.poll_events` when `limit` is omitted.
const DEFAULT_AGUI_POLL_LIMIT: usize = 50;

/// Tunable resource caps for [`MockEngine`] and transport server loops.
#[derive(Debug, Clone)]
pub struct MockServerConfig {
    pub max_active_vectors: usize,
    pub max_agui_events: usize,
    pub max_connections: usize,
    pub mid_frame_timeout: Duration,
}

impl Default for MockServerConfig {
    fn default() -> Self {
        Self {
            max_active_vectors: MAX_ACTIVE_VECTORS,
            max_agui_events: DEFAULT_MAX_AGUI_EVENTS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            mid_frame_timeout: DEFAULT_MID_FRAME_TIMEOUT,
        }
    }
}

struct MockTask {
    record: TaskRecord,
    journal: Vec<TaskJournalEntry>,
    last_step_index: Option<u64>,
}

struct MockState {
    governor_paused: bool,
    grants: BTreeMap<String, GrantToken>,
    revoked_peers: BTreeSet<String>,
    tasks: BTreeMap<TaskId, MockTask>,
    memories: BTreeMap<String, MemoryEntry>,
    capabilities: BTreeMap<String, CapabilityManifest>,
    agui_events: VecDeque<AgUiEnvelope>,
    max_agui_events: usize,
    next_event_seq: u64,
    next_handle_seq: u64,
    next_approval_seq: u64,
    next_quota_seq: u64,
}

impl MockState {
    fn new(max_agui_events: usize) -> Self {
        let mut grants = BTreeMap::new();
        grants.insert(
            "root".to_owned(),
            GrantToken {
                grant_id: "root".to_owned(),
                parent_grant_id: None,
                max_trust: TrustLevel::L4,
                allowed_paths: vec!["/workspace".to_owned(), "/tmp".to_owned()],
                budget: BudgetEnvelope {
                    max_usd_micros: 100_000_000,
                    max_tokens: 10_000_000,
                    max_wall_time_ms: 86_400_000,
                    max_steps: 10_000,
                },
                expires_at_ms: None,
            },
        );

        let mut capabilities = BTreeMap::new();
        capabilities.insert(
            "mock.echo".to_owned(),
            CapabilityManifest {
                capability_id: "mock.echo".to_owned(),
                version: CONTRACT_VERSION.to_owned(),
                description: "Deterministic echo capability for Gate 1 mock verification".to_owned(),
                scope: InstallScope::UserPlugin,
                required_trust: TrustLevel::L0,
                egress_allowlist: vec![],
                entrypoint: "guanxi cap run mock.echo --json".to_owned(),
            },
        );
        capabilities.insert(
            "mock.browser.input".to_owned(),
            CapabilityManifest {
                capability_id: "mock.browser.input".to_owned(),
                version: CONTRACT_VERSION.to_owned(),
                description: "Mock browser input capability enforcing unconditional BANK_CARD_DENY"
                    .to_owned(),
                scope: InstallScope::UserPlugin,
                required_trust: TrustLevel::L2,
                egress_allowlist: vec![],
                entrypoint: "guanxi cap run mock.browser.input --json".to_owned(),
            },
        );

        let mut state = Self {
            governor_paused: false,
            grants,
            revoked_peers: BTreeSet::new(),
            tasks: BTreeMap::new(),
            memories: BTreeMap::new(),
            capabilities,
            agui_events: VecDeque::with_capacity(max_agui_events.min(64)),
            max_agui_events,
            next_event_seq: 1,
            next_handle_seq: 1,
            next_approval_seq: 1,
            next_quota_seq: 1,
        };

        // Pre-seed seq = 1 with a validated StructuredPanelRendered event.
        let panel = default_welcome_panel();
        debug_assert!(panel.validate().is_ok());
        state.push_agui_event(AgUiEvent::StructuredPanelRendered { panel });
        state
    }

    fn push_prepared_agui_event(&mut self, envelope: AgUiEnvelope) {
        if self.max_agui_events == 0 {
            return;
        }
        self.next_event_seq = envelope.seq.saturating_add(1);
        while self.agui_events.len() >= self.max_agui_events {
            self.agui_events.pop_front();
        }
        self.agui_events.push_back(envelope);
    }

    fn push_agui_event(&mut self, event: AgUiEvent) {
        if self.max_agui_events == 0 {
            return;
        }
        let seq = self.next_event_seq;
        self.push_prepared_agui_event(AgUiEnvelope {
            seq,
            timestamp_ms: now_unix_ms(),
            event,
        });
    }

    fn current_resource_snapshot(&self) -> ResourceSnapshot {
        let active_workers = u32::try_from(
            self.tasks
                .values()
                .filter(|t| t.record.state == TaskState::Running)
                .count(),
        )
        .unwrap_or(u32::MAX);
        ResourceSnapshot {
            cpu_percent: if self.governor_paused { 1.0 } else { 12.5 },
            ram_used_mb: 256,
            ram_total_mb: 16_384,
            vram_used_mb: if self.governor_paused { 0 } else { 512 },
            vram_limit_mb: 10_922,
            active_workers,
            governor_paused: self.governor_paused,
            captured_at_ms: now_unix_ms(),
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
        let max_agui = config.max_agui_events;
        Self {
            started_at: Instant::now(),
            config,
            state: Mutex::new(MockState::new(max_agui)),
        }
    }

    /// Returns the server configuration associated with this engine.
    pub fn config(&self) -> &MockServerConfig {
        &self.config
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, MockState>, PortError> {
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
}

impl PolicyPort for MockEngine {
    fn evaluate(&self, envelope: &ActionEnvelope) -> Result<PolicyDecision, PortError> {
        let mut state = self.lock_state()?;

        // 1. Unconditional peer revocation (even during governor pause and for ReadOnly).
        if let Some(peer_id) = envelope.context.peer_id.as_deref() {
            if state.revoked_peers.contains(peer_id) {
                return Ok(deny(
                    "PEER_REVOKED",
                    "Peer has been revoked by mesh.revoke_peer",
                    Some("PEER_REVOKED"),
                ));
            }
        }

        // 2. Unconditional BANK_CARD_DENY (before governor pause; across ALL ActionClass for
        //    sensitivity_class == BankCard and any present input_text_preview / input_field_hint).
        let bank_card_by_class =
            envelope.context.sensitivity_class == Some(DataSensitivityClass::BankCard);
        let bank_card_in_input = envelope
            .context
            .input_text_preview
            .as_deref()
            .is_some_and(contains_bank_card_input)
            || envelope
                .context
                .input_field_hint
                .as_deref()
                .is_some_and(is_sensitive_card_field);
        if bank_card_by_class || bank_card_in_input {
            return Ok(deny(
                BANK_CARD_DENY,
                "Unconditional BANK_CARD_DENY blocks bank card data in LLM/CDP context",
                Some(BANK_CARD_DENY),
            ));
        }

        // 3. Resource Governor pause gate (ReadOnly with required_trust <= L1 remains allowed).
        if state.governor_paused
            && (envelope.action_class != ActionClass::ReadOnly
                || envelope.required_trust > TrustLevel::L1)
        {
            return Err(governor_paused_error());
        }

        // 4. Grant scope verification (when grant_id is provided).
        let now_ms = now_unix_ms();
        if let Some(grant_id) = envelope.context.grant_id.as_deref() {
            let Some(grant) = state.grants.get(grant_id) else {
                return Ok(deny(
                    "UNKNOWN_GRANT",
                    "Referenced grant_id does not exist",
                    Some("UNKNOWN_GRANT"),
                ));
            };
            if grant.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                return Ok(deny(
                    "GRANT_EXPIRED",
                    "Referenced grant has expired",
                    Some("GRANT_EXPIRED"),
                ));
            }
            if !grant.max_trust.can_delegate_to(envelope.required_trust) {
                return Ok(deny(
                    "TRUST_EXCEEDS_GRANT",
                    "Action required_trust exceeds grant max_trust",
                    Some("TRUST_EXCEEDS_GRANT"),
                ));
            }
            if let Some(target) = envelope.context.canonical_target_path.as_deref() {
                if !grant
                    .allowed_paths
                    .iter()
                    .any(|allowed| is_path_within_allowed(target, allowed))
                {
                    return Ok(deny(
                        "PATH_OUTSIDE_GRANT",
                        "canonical_target_path is outside grant allowed_paths",
                        Some("PATH_OUTSIDE_GRANT"),
                    ));
                }
            }
            if let Some(wt) = envelope.context.worktree_path.as_deref() {
                if !grant
                    .allowed_paths
                    .iter()
                    .any(|allowed| is_path_within_allowed(wt, allowed))
                {
                    return Ok(deny(
                        "PATH_OUTSIDE_GRANT",
                        "worktree_path is outside grant allowed_paths",
                        Some("PATH_OUTSIDE_GRANT"),
                    ));
                }
            }
        }

        // 5. Fail-closed web/external taint enforcement via context.effective_taint().
        if envelope.context.effective_taint() != TaintLevel::CleanUserIntent {
            if envelope.required_trust <= TrustLevel::L1
                && matches!(
                    envelope.action_class,
                    ActionClass::ReadOnly | ActionClass::DraftLocal
                )
                && envelope.context.egress_zone == EgressZone::ZeroEgress
                && envelope
                    .context
                    .canonical_target_path
                    .as_deref()
                    .is_none_or(is_safe_posix_path)
                && envelope
                    .context
                    .worktree_path
                    .as_deref()
                    .is_none_or(is_non_root_posix_path)
            {
                return Ok(allow(
                    "WEB_TAINT_READ_ONLY_ALLOW",
                    "Tainted context allowed for zero-egress L0/L1 read-only or local draft",
                    Some("WEB_TAINT_READ_ONLY_ALLOW"),
                ));
            }

            if envelope.required_trust == TrustLevel::L2
                && envelope.action_class == ActionClass::ReversibleWorktree
                && envelope.context.egress_zone == EgressZone::ZeroEgress
            {
                if let Some(wt) = envelope.context.worktree_path.as_deref() {
                    let wt_ok = is_non_root_posix_path(wt);
                    let target_ok = envelope
                        .context
                        .canonical_target_path
                        .as_deref()
                        .is_none_or(|target| is_path_within_allowed(target, wt));
                    if wt_ok && target_ok {
                        return Ok(allow(
                            "WEB_TAINT_L2_WORKTREE_ALLOW",
                            "Tainted context allowed for zero-egress L2 reversible worktree",
                            Some("WEB_TAINT_L2_WORKTREE_ALLOW"),
                        ));
                    }
                }
            }

            return Ok(deny(
                "WEB_TAINT_DENIED",
                "Fail-closed taint policy denied action outside zero-egress L0/L1 or L2 worktree",
                Some("WEB_TAINT_DENIED"),
            ));
        }

        // 6. Unconditional POSIX path hygiene for grant_id: None + CleanUserIntent.
        if envelope.context.grant_id.is_none()
            && (envelope
                .context
                .canonical_target_path
                .as_deref()
                .is_some_and(|p| !is_safe_posix_path(p))
                || envelope
                    .context
                    .worktree_path
                    .as_deref()
                    .is_some_and(|p| !is_non_root_posix_path(p)))
        {
            return Ok(deny(
                "INVALID_PATH",
                "Unsafe POSIX path rejected (must be absolute without '.', '..', '\\', or NUL)",
                Some("INVALID_PATH"),
            ));
        }

        // 7. L4 critical actions require native SecUI biometric/PIN approval.
        if envelope.required_trust == TrustLevel::L4 {
            let approval_id = format!("mock-approval-{}", state.next_approval_seq);
            state.next_approval_seq = state.next_approval_seq.saturating_add(1);
            state.push_agui_event(AgUiEvent::ApprovalRequested {
                approval_id,
                task_id: envelope.task_id.clone(),
                action_sha256: envelope.action_sha256.clone(),
                localized_reason: format!(
                    "Approve L4 action '{}' on '{}'",
                    envelope.action_id, envelope.target_resource
                ),
                trust_level: TrustLevel::L4,
            });
            return Ok(PolicyDecision {
                effect: PolicyEffect::RequireSecUiApproval,
                reason_code: "L4_REQUIRES_SECUI".to_owned(),
                explanation: "L4 action requires native SecUI biometric or PIN approval".to_owned(),
                matched_rule: Some("L4_REQUIRES_SECUI".to_owned()),
            });
        }

        // 8. Default allow for clean in-scope actions in mock mode.
        Ok(allow(
            "MOCK_ALLOW",
            "Allowed by guanxid in-memory mock policy engine",
            Some("MOCK_ALLOW"),
        ))
    }

    fn mint_subgrant(&self, params: &MintSubgrantParams) -> Result<GrantToken, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        let parent = state.grants.get(&params.parent_grant_id).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::NOT_FOUND,
                format!("parent grant '{}' not found", params.parent_grant_id),
            )
        })?;
        if state.grants.contains_key(&params.request.requested_grant_id) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                format!(
                    "grant_id '{}' already exists",
                    params.request.requested_grant_id
                ),
            ));
        }
        let child = mint_subgrant(parent, &params.request)?;
        state.grants.insert(child.grant_id.clone(), child.clone());
        Ok(child)
    }
}

impl VaultPort for MockEngine {
    fn resolve_ref(&self, req: &VaultResolveRequest) -> Result<VaultResolveResult, PortError> {
        // 1. Unconditional BANK_CARD_DENY check BEFORE governor_paused.
        let bank_card_detected = req.sensitivity_class == Some(DataSensitivityClass::BankCard)
            || text_triggers_bank_card(req.vault_ref.as_str())
            || req
                .target_host
                .as_deref()
                .is_some_and(text_triggers_bank_card)
            || req
                .target_origin
                .as_deref()
                .is_some_and(text_triggers_bank_card);
        if bank_card_detected {
            return Err(PortError::new(
                RpcErrorCode::BANK_CARD_DENY,
                "BANK_CARD_DENY: bank card references or sensitive fields are unconditionally blocked",
            ));
        }

        let mut state = self.lock_state()?;
        // 2. Governor pause gate.
        if state.governor_paused {
            return Err(governor_paused_error());
        }

        let seq = state.next_handle_seq;
        state.next_handle_seq = state.next_handle_seq.saturating_add(1);

        let mut egress_allowlist = Vec::new();
        if let Some(host) = &req.target_host {
            if !host.is_empty() {
                egress_allowlist.push(host.clone());
            }
        }
        if let Some(origin) = &req.target_origin {
            if !origin.is_empty() && !egress_allowlist.iter().any(|x| x == origin) {
                egress_allowlist.push(origin.clone());
            }
        }

        Ok(VaultResolveResult {
            handle_id: format!("mock_handle_{seq}"),
            vault_ref: req.vault_ref.clone(),
            mode: req.requested_mode,
            egress_allowlist,
            redacted_hint: "vault-mock:***".to_owned(),
        })
    }
}

impl TaskHandoffPort for MockEngine {
    fn create_task(&self, spec: TaskSpec) -> Result<TaskRecord, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        if state.tasks.contains_key(&spec.task_id) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                format!("task '{}' already exists", spec.task_id),
            ));
        }

        let task_id = spec.task_id.clone();
        let record = TaskRecord {
            spec,
            state: TaskState::Pending,
            fencing_epoch: FencingEpoch::new(1),
            created_at_ms: now_unix_ms(),
        };
        state.tasks.insert(
            task_id.clone(),
            MockTask {
                record: record.clone(),
                journal: Vec::new(),
                last_step_index: None,
            },
        );
        state.push_agui_event(AgUiEvent::TaskStatusUpdated {
            task_id,
            state: TaskState::Pending,
            fencing_epoch: FencingEpoch::new(1),
        });
        Ok(record)
    }

    fn append_journal(&self, entry: TaskJournalEntry) -> Result<AppendJournalAck, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }

        let (transitioned_to_running, ack, event_task_id, event_verdict, event_entry) = {
            let task = state.tasks.get_mut(&entry.task_id).ok_or_else(|| {
                PortError::new(
                    RpcErrorCode::NOT_FOUND,
                    format!("task '{}' not found", entry.task_id),
                )
            })?;

            if entry.fencing_epoch != task.record.fencing_epoch {
                return Err(fencing_conflict_error(task.record.fencing_epoch));
            }
            if let Some(prev) = task.last_step_index {
                if entry.step_index <= prev {
                    return Err(PortError::new(
                        RpcErrorCode::INVALID_PARAMS,
                        format!(
                            "step_index {} must be strictly greater than previous step_index {}",
                            entry.step_index, prev
                        ),
                    ));
                }
            }

            task.last_step_index = Some(entry.step_index);
            let transitioned = if task.record.state == TaskState::Pending {
                task.record.state = TaskState::Running;
                true
            } else {
                false
            };

            let ack = AppendJournalAck {
                task_id: entry.task_id.clone(),
                step_index: entry.step_index,
                fencing_epoch: entry.fencing_epoch,
            };
            let task_id = entry.task_id.clone();
            let verdict = entry.verdict.clone();
            task.journal.push(entry.clone());
            (transitioned, ack, task_id, verdict, entry)
        };

        if transitioned_to_running {
            state.push_agui_event(AgUiEvent::TaskStatusUpdated {
                task_id: event_task_id.clone(),
                state: TaskState::Running,
                fencing_epoch: ack.fencing_epoch,
            });
        }
        state.push_agui_event(AgUiEvent::AgentActionLogged {
            task_id: event_task_id.clone(),
            entry: event_entry,
        });
        if let Some(verdict) = event_verdict {
            state.push_agui_event(AgUiEvent::VerifierVerdictEmitted {
                task_id: event_task_id,
                verdict,
            });
        }

        Ok(ack)
    }

    fn get_handoff(&self, task_id: &TaskId) -> Result<HandoffEnvelope, PortError> {
        let state = self.lock_state()?;
        let task = state.tasks.get(task_id).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::NOT_FOUND,
                format!("task '{task_id}' not found"),
            )
        })?;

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
        let mut seen_artifacts: BTreeSet<String> = BTreeSet::new();
        let mut artifact_refs = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut confirmed_bytes: u64 = 0;

        for entry in &task.journal {
            total_bytes = total_bytes.saturating_add(entry.summary.len() as u64);
            let is_confirmed = match &entry.verdict {
                None => false,
                Some(v) => {
                    for ev in &v.evidence_refs {
                        if seen_artifacts.insert(ev.clone()) {
                            artifact_refs.push(ev.clone());
                        }
                    }
                    if v.outcome == VerifierOutcome::Pass {
                        for check in &v.checks_passed {
                            passed_checks.insert(check.as_str());
                        }
                        true
                    } else {
                        false
                    }
                }
            };
            if is_confirmed {
                confirmed_bytes = confirmed_bytes.saturating_add(entry.summary.len() as u64);
                confirmed_progress.push(entry.summary.clone());
            }
            for art in &entry.artifacts {
                total_bytes = total_bytes.saturating_add(art.len() as u64);
                if seen_artifacts.insert(art.clone()) {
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
                original_tokens: total_bytes.max(1).saturating_mul(4),
                compacted_tokens,
                preserved_requirements_count,
                dropped_noise_notes: Vec::new(),
            },
            fencing_epoch: task.record.fencing_epoch,
        })
    }

    fn acquire_lease(&self, req: &AcquireLeaseRequest) -> Result<LeaseGrant, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }

        let (grant, emit_status) = {
            let task = state.tasks.get_mut(&req.task_id).ok_or_else(|| {
                PortError::new(
                    RpcErrorCode::NOT_FOUND,
                    format!("task '{}' not found", req.task_id),
                )
            })?;

            match req.scope {
                LeaseScope::LocalSingleNode => {
                    let prev_state = task.record.state;
                    if matches!(
                        task.record.state,
                        TaskState::Pending | TaskState::PausedByGovernor
                    ) {
                        task.record.state = TaskState::Running;
                    }
                    let epoch = task.record.fencing_epoch;
                    let emit = if task.record.state != prev_state {
                        Some((task.record.state, epoch))
                    } else {
                        None
                    };
                    (
                        LeaseGrant {
                            task_id: req.task_id.clone(),
                            scope: req.scope,
                            fencing_epoch: epoch,
                            granted_at_ms: now_unix_ms(),
                        },
                        emit,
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
                    task.record.fencing_epoch = next_epoch;
                    if matches!(
                        task.record.state,
                        TaskState::Pending | TaskState::PausedByGovernor
                    ) {
                        task.record.state = TaskState::Running;
                    }
                    let new_state = task.record.state;
                    (
                        LeaseGrant {
                            task_id: req.task_id.clone(),
                            scope: req.scope,
                            fencing_epoch: next_epoch,
                            granted_at_ms: now_unix_ms(),
                        },
                        Some((new_state, next_epoch)),
                    )
                }
            }
        };

        if let Some((new_state, epoch)) = emit_status {
            state.push_agui_event(AgUiEvent::TaskStatusUpdated {
                task_id: req.task_id.clone(),
                state: new_state,
                fencing_epoch: epoch,
            });
        }

        Ok(grant)
    }
}

impl MemoryPort for MockEngine {
    fn put(&self, entry: MemoryEntry) -> Result<MemoryPutAck, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        if entry.memory_id.trim().is_empty() {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "memory_id must be non-empty",
            ));
        }
        entry
            .validate()
            .map_err(|e| PortError::new(RpcErrorCode::INVALID_PARAMS, e.to_string()))?;

        if entry.tier == MemoryTier::T2Confirmed {
            return Err(PortError::new(
                RpcErrorCode::POLICY_DENIED,
                "direct insertion of T2_CONFIRMED is denied; insert T2_PROPOSED and call memory.confirm_t2",
            ));
        }
        if state.memories.contains_key(&entry.memory_id) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                format!("memory_id '{}' already exists", entry.memory_id),
            ));
        }
        if state.memories.len() >= self.config.max_active_vectors {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                format!(
                    "memory capacity limit ({}) exceeded",
                    self.config.max_active_vectors
                ),
            ));
        }

        let quarantined = entry.tier == MemoryTier::T2Proposed;
        let prepared_agui_event = if quarantined && state.max_agui_events > 0 {
            let candidate_env = AgUiEnvelope {
                seq: state.next_event_seq,
                timestamp_ms: now_unix_ms(),
                event: AgUiEvent::T2ProposalQueued {
                    entry: entry.clone(),
                },
            };
            let fits = crate::rpc::single_event_poll_wire_len(
                Some(crate::rpc::MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK),
                &candidate_env,
            )
            .is_ok_and(|wire_len| wire_len <= MAX_FRAME_BYTES);
            if !fits {
                return Err(PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    format!(
                        "T2_PROPOSED AG-UI event exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) wire limit"
                    ),
                ));
            }
            Some(candidate_env)
        } else {
            None
        };

        let ack = MemoryPutAck {
            memory_id: entry.memory_id.clone(),
            tier: entry.tier,
            quarantined,
        };
        if let Some(envelope) = prepared_agui_event {
            state.push_prepared_agui_event(envelope);
        }
        state.memories.insert(entry.memory_id.clone(), entry);
        Ok(ack)
    }

    fn query_prompt(&self, req: &MemoryQueryRequest) -> Result<MemoryQueryResponse, PortError> {
        let state = self.lock_state()?;
        let limit = match req.limit {
            Some(0) => {
                return Ok(MemoryQueryResponse {
                    entries: Vec::new(),
                });
            }
            Some(n) => usize::try_from(n)
                .unwrap_or(MAX_PAGE_LIMIT)
                .min(MAX_PAGE_LIMIT),
            None => DEFAULT_MEMORY_QUERY_LIMIT,
        };

        let needle = req.query.trim().to_lowercase();
        let entries: Vec<MemoryEntry> = state
            .memories
            .values()
            .filter(|entry| entry.tier.visible_in_prompt())
            .filter(|entry| {
                if needle.is_empty() {
                    true
                } else {
                    entry.content.to_lowercase().contains(&needle)
                        || entry.memory_id.to_lowercase().contains(&needle)
                }
            })
            .take(limit)
            .cloned()
            .collect();

        Ok(MemoryQueryResponse { entries })
    }

    fn confirm_t2(&self, req: &ConfirmT2Request) -> Result<MemoryEntry, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        if req.confirmed_by.trim().is_empty() {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "confirmed_by must be non-empty",
            ));
        }
        let entry = state.memories.get_mut(&req.memory_id).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::NOT_FOUND,
                format!("memory '{}' not found", req.memory_id),
            )
        })?;

        match entry.tier {
            MemoryTier::T2Proposed => {
                entry.tier = MemoryTier::T2Confirmed;
                entry.confirmed_by = Some(req.confirmed_by.clone());
                Ok(entry.clone())
            }
            MemoryTier::T2Confirmed => Ok(entry.clone()),
            MemoryTier::T0 | MemoryTier::T1 => Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                format!(
                    "memory '{}' has tier {:?}; only T2_PROPOSED or T2_CONFIRMED can be confirmed",
                    req.memory_id, entry.tier
                ),
            )),
        }
    }
}

impl GovernorPort for MockEngine {
    fn pause_all(&self, cmd: &PauseCommand) -> Result<PauseAck, PortError> {
        let start = Instant::now();
        let mut state = self.lock_state()?;
        state.governor_paused = true;

        let mut parked_tasks = Vec::new();
        for task in state.tasks.values_mut() {
            if task.record.state == TaskState::Running {
                task.record.state = TaskState::PausedByGovernor;
                parked_tasks.push((task.record.spec.task_id.clone(), task.record.fencing_epoch));
            }
        }
        let active_leases_parked = u32::try_from(parked_tasks.len()).unwrap_or(u32::MAX);

        for (task_id, fencing_epoch) in parked_tasks {
            state.push_agui_event(AgUiEvent::TaskStatusUpdated {
                task_id,
                state: TaskState::PausedByGovernor,
                fencing_epoch,
            });
        }
        let snapshot = state.current_resource_snapshot();
        state.push_agui_event(AgUiEvent::ResourceSnapshotUpdated { snapshot });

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
        for task in state.tasks.values_mut() {
            if task.record.state == TaskState::PausedByGovernor {
                task.record.state = TaskState::Running;
                resumed_tasks.push((task.record.spec.task_id.clone(), task.record.fencing_epoch));
            }
        }
        for (task_id, fencing_epoch) in resumed_tasks {
            state.push_agui_event(AgUiEvent::TaskStatusUpdated {
                task_id,
                state: TaskState::Running,
                fencing_epoch,
            });
        }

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

impl CapabilityPort for MockEngine {
    fn list(&self) -> Result<CapabilityListResponse, PortError> {
        let state = self.lock_state()?;
        Ok(CapabilityListResponse {
            capabilities: state.capabilities.values().cloned().collect(),
        })
    }

    fn invoke(
        &self,
        invocation: &CapabilityInvocation,
    ) -> Result<CapabilityInvocationResult, PortError> {
        let start = Instant::now();
        let capability_id = match invocation {
            CapabilityInvocation::CapCliRun { capability_id, .. }
            | CapabilityInvocation::TypedInvoke { capability_id, .. } => capability_id.as_str(),
        };

        // 1. Unconditional BANK_CARD_DENY for mock.browser.input BEFORE governor_paused & NOT_FOUND.
        if capability_id == "mock.browser.input" && browser_invocation_has_bank_card(invocation) {
            return Err(PortError::new(
                RpcErrorCode::BANK_CARD_DENY,
                "BANK_CARD_DENY: browser input payload contains bank card data or sensitive card field",
            ));
        }

        let state = self.lock_state()?;
        // 2. Governor pause gate.
        if state.governor_paused {
            return Err(governor_paused_error());
        }

        // 3. Capability lookup.
        if !state.capabilities.contains_key(capability_id) {
            return Err(PortError::new(
                RpcErrorCode::NOT_FOUND,
                format!("capability '{capability_id}' not found"),
            ));
        }

        let output = match (capability_id, invocation) {
            ("mock.echo", CapabilityInvocation::TypedInvoke { payload, .. }) => {
                serde_json::json!({
                    "mock": true,
                    "echo": payload,
                })
            }
            ("mock.echo", CapabilityInvocation::CapCliRun { args_json, .. }) => {
                let parsed = serde_json::from_str::<serde_json::Value>(args_json)
                    .unwrap_or_else(|_| serde_json::Value::String(args_json.clone()));
                serde_json::json!({
                    "mock": true,
                    "echo": parsed,
                })
            }
            ("mock.browser.input", _) => serde_json::json!({
                "mock": true,
                "accepted": true,
            }),
            _ => serde_json::json!({ "mock": true }),
        };

        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        Ok(CapabilityInvocationResult {
            capability_id: capability_id.to_owned(),
            ok: true,
            output,
            stderr: None,
            duration_ms,
        })
    }
}

impl MeshOpsPort for MockEngine {
    fn revoke_peer(&self, cmd: &PeerRevokeCommand) -> Result<PeerRevokeAck, PortError> {
        let start = Instant::now();
        if cmd.peer_endpoint_id.trim().is_empty() {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "peer_endpoint_id must be non-empty",
            ));
        }

        let mut state = self.lock_state()?;
        state.revoked_peers.insert(cmd.peer_endpoint_id.clone());

        let entry_id = format!("mock-quota-{}", state.next_quota_seq);
        state.next_quota_seq = state.next_quota_seq.saturating_add(1);
        state.push_agui_event(AgUiEvent::PeerQuotaUpdated {
            entry: PeerQuotaLedgerEntry {
                entry_id,
                peer_endpoint_id: cmd.peer_endpoint_id.clone(),
                task_id: None,
                state: QuotaEntryState::Revoked,
                tokens_reserved: 0,
                tokens_settled: 0,
                usd_micros: 0,
                updated_at_ms: now_unix_ms(),
            },
        });

        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        Ok(PeerRevokeAck {
            peer_endpoint_id: cmd.peer_endpoint_id.clone(),
            revoked: true,
            elapsed_ms,
        })
    }
}

impl AgUiPort for MockEngine {
    fn poll_events(&self, req: &PollEventsRequest) -> Result<PollEventsResponse, PortError> {
        let state = self.lock_state()?;
        let limit = match req.limit {
            Some(0) => {
                return Ok(PollEventsResponse {
                    events: Vec::new(),
                    next_seq: req.since_seq,
                });
            }
            Some(n) => usize::try_from(n)
                .unwrap_or(MAX_PAGE_LIMIT)
                .min(MAX_PAGE_LIMIT),
            None => DEFAULT_AGUI_POLL_LIMIT,
        };

        let events: Vec<AgUiEnvelope> = state
            .agui_events
            .iter()
            .filter(|e| e.seq > req.since_seq)
            .take(limit)
            .cloned()
            .collect();
        let next_seq = events.last().map_or(req.since_seq, |e| e.seq);

        Ok(PollEventsResponse { events, next_seq })
    }

    fn submit_panel_action(
        &self,
        callback: &PanelActionCallback,
    ) -> Result<PanelActionAck, PortError> {
        let state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        if callback.panel_id.trim().is_empty() || callback.action_id.trim().is_empty() {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "panel_id and action_id must be non-empty",
            ));
        }

        Ok(PanelActionAck {
            accepted: true,
            message: Some(format!(
                "Accepted action '{}' on panel '{}'",
                callback.action_id, callback.panel_id
            )),
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(MAX_SAFE_JS_INT))
        .unwrap_or(0)
        .min(MAX_SAFE_JS_INT)
}

fn governor_paused_error() -> PortError {
    PortError::new(
        RpcErrorCode::GOVERNOR_PAUSED,
        "Resource Governor PAUSE ALL is active",
    )
}

fn fencing_conflict_error(current_epoch: FencingEpoch) -> PortError {
    PortError::with_data(
        RpcErrorCode::FENCING_CONFLICT,
        format!("fencing epoch conflict: current epoch is {}", current_epoch.get()),
        serde_json::json!({ "current_epoch": current_epoch.get() }),
    )
}

fn allow(
    reason_code: &str,
    explanation: &str,
    matched_rule: Option<&str>,
) -> PolicyDecision {
    PolicyDecision {
        effect: PolicyEffect::Allow,
        reason_code: reason_code.to_owned(),
        explanation: explanation.to_owned(),
        matched_rule: matched_rule.map(str::to_owned),
    }
}

fn deny(
    reason_code: &str,
    explanation: &str,
    matched_rule: Option<&str>,
) -> PolicyDecision {
    PolicyDecision {
        effect: PolicyEffect::Deny,
        reason_code: reason_code.to_owned(),
        explanation: explanation.to_owned(),
        matched_rule: matched_rule.map(str::to_owned),
    }
}

fn text_triggers_bank_card(text: &str) -> bool {
    contains_bank_card_input(text) || is_sensitive_card_field(text)
}

fn browser_invocation_has_bank_card(invocation: &CapabilityInvocation) -> bool {
    match invocation {
        CapabilityInvocation::TypedInvoke { payload, .. } => value_contains_bank_card(payload),
        CapabilityInvocation::CapCliRun { args_json, .. } => {
            if text_triggers_bank_card(args_json) {
                return true;
            }
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(args_json) {
                return value_contains_bank_card(&parsed);
            }
            false
        }
    }
}

/// Iterative (stack-safe) recursive scan over all JSON keys, strings, and numbers.
fn value_contains_bank_card(root: &serde_json::Value) -> bool {
    let mut stack = vec![root];
    while let Some(val) = stack.pop() {
        match val {
            serde_json::Value::String(s) => {
                if text_triggers_bank_card(s) {
                    return true;
                }
            }
            serde_json::Value::Number(n) => {
                let s = n.to_string();
                if contains_bank_card_input(&s) {
                    return true;
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    stack.push(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    if text_triggers_bank_card(k) {
                        return true;
                    }
                    stack.push(v);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) => {}
        }
    }
    false
}

fn default_welcome_panel() -> StructuredPanel {
    StructuredPanel {
        panel_id: "panel-mock-welcome".to_owned(),
        title: "Guanxi Mock Daemon Status".to_owned(),
        nodes: vec![StructuredPanelNode::Card {
            title: "Runtime Summary".to_owned(),
            children: vec![
                StructuredPanelNode::KeyValue {
                    items: vec![
                        KeyValueItem {
                            key: "Mode".to_owned(),
                            value: "mock".to_owned(),
                        },
                        KeyValueItem {
                            key: "Contract".to_owned(),
                            value: CONTRACT_VERSION.to_owned(),
                        },
                        KeyValueItem {
                            key: "Namespace".to_owned(),
                            value: SCHEMA_NAMESPACE.to_owned(),
                        },
                    ],
                },
                StructuredPanelNode::ActionButton {
                    action_id: "pause_all".to_owned(),
                    label: "PAUSE ALL".to_owned(),
                    style: ActionButtonStyle::Danger,
                },
            ],
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guanxi_contract::memory_otel::MemoryDecayClass;
    use guanxi_contract::mesh_ops::TaskLocality;
    use guanxi_contract::policy::{PolicyRequestContext, SubgrantRequest};
    use guanxi_contract::task_handoff::{ActorRole, VerifierVerdict};
    use guanxi_contract::vault_ipc::{VaultMode, VaultRef};

    fn base_context() -> PolicyRequestContext {
        PolicyRequestContext {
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
        }
    }

    fn base_envelope(
        action_class: ActionClass,
        required_trust: TrustLevel,
        context: PolicyRequestContext,
    ) -> ActionEnvelope {
        ActionEnvelope {
            action_id: "act-1".to_owned(),
            task_id: TaskId::new("task-1").unwrap(),
            action_class,
            required_trust,
            target_resource: "/workspace/file.rs".to_owned(),
            vault_refs: vec![],
            context,
            action_sha256: "0123456789abcdef".to_owned(),
        }
    }

    fn pause_cmd() -> PauseCommand {
        PauseCommand {
            reason: "test pause".to_owned(),
            requested_by: "unit-test".to_owned(),
            unload_vram: false,
            issued_at_ms: 1_734_437_200_000,
        }
    }

    fn sample_task_spec(id: &str) -> TaskSpec {
        TaskSpec {
            task_id: TaskId::new(id).unwrap(),
            parent_task_id: None,
            goal: "Verify task lifecycle".to_owned(),
            acceptance_criteria: vec!["step-a".to_owned(), "step-b".to_owned()],
            budget: BudgetEnvelope {
                max_usd_micros: 100_000,
                max_tokens: 10_000,
                max_wall_time_ms: 60_000,
                max_steps: 10,
            },
            locality: TaskLocality::Migratable,
            lease_scope: LeaseScope::LocalSingleNode,
            constraints: vec![],
        }
    }

    fn sample_memory(id: &str, tier: MemoryTier, content: &str) -> MemoryEntry {
        MemoryEntry {
            memory_id: id.to_owned(),
            tier,
            decay_class: MemoryDecayClass::Semantic,
            content: content.to_owned(),
            source_task_id: Some(TaskId::new("task-1").unwrap()),
            confidence: 0.9,
            created_at_ms: 1_734_437_200_000,
            confirmed_by: None,
        }
    }

    #[test]
    fn fail_closed_web_taint_covers_all_critical_edge_cases() {
        let engine = MockEngine::new(MockServerConfig::default());

        // 1. L2 + web_tainted + worktree_path = "/" MUST be denied.
        let mut ctx = base_context();
        ctx.web_tainted = true;
        ctx.worktree_path = Some("/".to_owned());
        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ReversibleWorktree,
                TrustLevel::L2,
                ctx,
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

        // 2. L2 + web_tainted + grant_id: None + traversal canonical_target_path MUST be denied.
        let mut ctx = base_context();
        ctx.web_tainted = true;
        ctx.worktree_path = Some("/tmp/wt".to_owned());
        ctx.canonical_target_path = Some("/tmp/wt/../etc/passwd".to_owned());
        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ReversibleWorktree,
                TrustLevel::L2,
                ctx,
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

        // 3. Valid L2 + web_tainted + non-root worktree + target inside worktree MUST allow.
        let mut ctx = base_context();
        ctx.web_tainted = true;
        ctx.worktree_path = Some("/tmp/wt".to_owned());
        ctx.canonical_target_path = Some("/tmp/wt/src/lib.rs".to_owned());
        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ReversibleWorktree,
                TrustLevel::L2,
                ctx,
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Allow);
        assert_eq!(dec.reason_code, "WEB_TAINT_L2_WORKTREE_ALLOW");

        // 4. L1 + web_tainted + grant_id: None + traversal path MUST be denied.
        let mut ctx = base_context();
        ctx.web_tainted = true;
        ctx.canonical_target_path = Some("/workspace/../etc/passwd".to_owned());
        let dec = engine
            .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L1, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

        // 5. L1 + web_tainted + ExternalWrite MUST be denied.
        let mut ctx = base_context();
        ctx.web_tainted = true;
        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ExternalWrite,
                TrustLevel::L1,
                ctx,
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

        // 6. CleanUserIntent + grant_id: None + traversal path MUST be denied (INVALID_PATH).
        let mut ctx = base_context();
        ctx.canonical_target_path = Some("/tmp/wt/../etc/passwd".to_owned());
        let dec = engine
            .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "INVALID_PATH");

        // 7. Contradictory taint_level = UntrustedExternal with web_tainted = false stays tainted.
        let mut ctx = base_context();
        ctx.taint_level = TaintLevel::UntrustedExternal;
        ctx.egress_zone = EgressZone::PublicWeb;
        let dec = engine
            .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L0, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

        // 8. L1 + DraftLocal + web_tainted + worktree_path = "/" MUST be denied.
        let mut ctx = base_context();
        ctx.web_tainted = true;
        ctx.worktree_path = Some("/".to_owned());
        let dec = engine
            .evaluate(&base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "WEB_TAINT_DENIED");

        // 9. CleanUserIntent + grant_id: None + worktree_path = "/" MUST be denied (INVALID_PATH).
        let mut ctx = base_context();
        ctx.worktree_path = Some("/".to_owned());
        let dec = engine
            .evaluate(&base_envelope(ActionClass::DraftLocal, TrustLevel::L1, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "INVALID_PATH");
    }

    #[test]
    fn bank_card_input_and_hint_denied_across_all_action_classes_even_when_paused() {
        let engine = MockEngine::new(MockServerConfig::default());
        engine.pause_all(&pause_cmd()).unwrap();

        for class in [
            ActionClass::ReadOnly,
            ActionClass::DraftLocal,
            ActionClass::ReversibleWorktree,
            ActionClass::ExternalWrite,
            ActionClass::CriticalBiometric,
            ActionClass::BrowserInput,
        ] {
            let mut ctx_pan = base_context();
            ctx_pan.input_text_preview = Some("4111-1111-1111-1111".to_owned());
            let dec = engine
                .evaluate(&base_envelope(class, TrustLevel::L3, ctx_pan))
                .unwrap();
            assert_eq!(dec.effect, PolicyEffect::Deny);
            assert_eq!(dec.reason_code, BANK_CARD_DENY);

            let mut ctx_hint = base_context();
            ctx_hint.input_field_hint = Some("cc-number".to_owned());
            let dec_h = engine
                .evaluate(&base_envelope(class, TrustLevel::L2, ctx_hint))
                .unwrap();
            assert_eq!(dec_h.effect, PolicyEffect::Deny);
            assert_eq!(dec_h.reason_code, BANK_CARD_DENY);
        }
    }

    #[test]
    fn governor_paused_matrix_covers_all_allowed_and_blocked_port_methods() {
        let engine = MockEngine::new(MockServerConfig::default());
        let tid = TaskId::new("task-paused-matrix").unwrap();
        engine.create_task(sample_task_spec("task-paused-matrix")).unwrap();
        engine
            .put(sample_memory("mem-paused-1", MemoryTier::T2Proposed, "draft"))
            .unwrap();
        engine.pause_all(&pause_cmd()).unwrap();

        // Always allowed while paused:
        assert!(engine.system_health().unwrap().governor_paused);
        assert_eq!(engine.system_version().contract_version, CONTRACT_VERSION);
        assert!(engine.snapshot().unwrap().governor_paused);
        assert!(engine.list().is_ok());
        assert!(engine.get_handoff(&tid).is_ok());
        assert!(engine
            .query_prompt(&MemoryQueryRequest {
                query: "".to_owned(),
                limit: Some(10),
            })
            .is_ok());
        assert!(engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(10),
            })
            .is_ok());
        assert!(engine
            .revoke_peer(&PeerRevokeCommand {
                peer_endpoint_id: "peer-paused-ok".to_owned(),
                reason: "revoke during pause".to_owned(),
                issued_at_ms: 1_734_437_200_000,
                sla_ms: 500,
            })
            .is_ok());
        assert_eq!(
            engine
                .evaluate(&base_envelope(
                    ActionClass::ReadOnly,
                    TrustLevel::L1,
                    base_context()
                ))
                .unwrap()
                .effect,
            PolicyEffect::Allow
        );

        // Blocked with -32002 GOVERNOR_PAUSED while paused:
        assert_eq!(
            engine
                .evaluate(&base_envelope(
                    ActionClass::DraftLocal,
                    TrustLevel::L1,
                    base_context()
                ))
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .evaluate(&base_envelope(
                    ActionClass::ReadOnly,
                    TrustLevel::L2,
                    base_context()
                ))
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .mint_subgrant(&MintSubgrantParams {
                    parent_grant_id: "root".to_owned(),
                    request: SubgrantRequest {
                        requested_grant_id: "sub-paused".to_owned(),
                        max_trust: TrustLevel::L1,
                        allowed_paths: vec!["/workspace".to_owned()],
                        budget: BudgetEnvelope {
                            max_usd_micros: 1_000,
                            max_tokens: 1_000,
                            max_wall_time_ms: 1_000,
                            max_steps: 2,
                        },
                        expires_at_ms: None,
                    },
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .resolve_ref(&VaultResolveRequest {
                    vault_ref: VaultRef::parse("vault://github/ok").unwrap(),
                    requested_mode: VaultMode::ReverseProxyOAuth2,
                    target_host: None,
                    target_origin: None,
                    sensitivity_class: None,
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .create_task(sample_task_spec("task-blocked"))
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .acquire_lease(&AcquireLeaseRequest {
                    task_id: tid.clone(),
                    scope: LeaseScope::LocalSingleNode,
                    expected_epoch: None,
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .append_journal(TaskJournalEntry {
                    entry_id: "e-p".to_owned(),
                    task_id: tid,
                    step_index: 0,
                    fencing_epoch: FencingEpoch::new(1),
                    actor_role: ActorRole::Executor,
                    summary: "blocked".to_owned(),
                    artifacts: vec![],
                    verdict: None,
                    timestamp_ms: 1_734_437_200_000,
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .put(sample_memory("mem-paused-2", MemoryTier::T1, "blocked"))
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .confirm_t2(&ConfirmT2Request {
                    memory_id: "mem-paused-1".to_owned(),
                    confirmed_by: "owner".to_owned(),
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .invoke(&CapabilityInvocation::TypedInvoke {
                    capability_id: "mock.echo".to_owned(),
                    payload: serde_json::json!({"ok": true}),
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );
        assert_eq!(
            engine
                .submit_panel_action(&PanelActionCallback {
                    panel_id: "panel-mock-welcome".to_owned(),
                    action_id: "pause_all".to_owned(),
                    form_values: BTreeMap::new(),
                    submitted_at_ms: 1_734_437_200_000,
                })
                .unwrap_err()
                .code,
            RpcErrorCode::GOVERNOR_PAUSED
        );

        // Resume remains allowed and lifts pause.
        assert!(!engine.resume().unwrap().paused);
    }

    #[test]
    fn bank_card_and_peer_revoked_precede_governor_pause_and_cover_all_classes() {
        let engine = MockEngine::new(MockServerConfig::default());

        // Revoke peer first, then pause governor.
        engine
            .revoke_peer(&PeerRevokeCommand {
                peer_endpoint_id: "peer-bad".to_owned(),
                reason: "compromised".to_owned(),
                issued_at_ms: 1_734_437_200_000,
                sla_ms: 500,
            })
            .unwrap();
        engine.pause_all(&pause_cmd()).unwrap();

        // Revoked peer is denied even when paused and even for L4 ExternalWrite.
        let mut ctx = base_context();
        ctx.peer_id = Some("peer-bad".to_owned());
        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ExternalWrite,
                TrustLevel::L4,
                ctx,
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "PEER_REVOKED");

        // sensitivity_class == Some(BankCard) denied across ALL ActionClass even while paused.
        for class in [
            ActionClass::ReadOnly,
            ActionClass::DraftLocal,
            ActionClass::ReversibleWorktree,
            ActionClass::ExternalWrite,
            ActionClass::CriticalBiometric,
            ActionClass::BrowserInput,
        ] {
            let mut ctx = base_context();
            ctx.sensitivity_class = Some(DataSensitivityClass::BankCard);
            let dec = engine
                .evaluate(&base_envelope(class, TrustLevel::L3, ctx))
                .unwrap();
            assert_eq!(dec.effect, PolicyEffect::Deny);
            assert_eq!(dec.reason_code, BANK_CARD_DENY);
            assert_eq!(dec.matched_rule.as_deref(), Some(BANK_CARD_DENY));
        }

        // ReadOnly + L4 while paused -> GOVERNOR_PAUSED (-32002); ReadOnly + L1 -> Allowed.
        let err = engine
            .evaluate(&base_envelope(
                ActionClass::ReadOnly,
                TrustLevel::L4,
                base_context(),
            ))
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::GOVERNOR_PAUSED);

        let dec = engine
            .evaluate(&base_envelope(
                ActionClass::ReadOnly,
                TrustLevel::L1,
                base_context(),
            ))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Allow);

        // Vault resolve_ref: BANK_CARD_DENY via sensitivity_class and target_origin BEFORE pause.
        let err_class = engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://billing/primary").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: Some("api.example.com".to_owned()),
                target_origin: Some("https://api.example.com".to_owned()),
                sensitivity_class: Some(DataSensitivityClass::BankCard),
            })
            .unwrap_err();
        assert_eq!(err_class.code, RpcErrorCode::BANK_CARD_DENY);

        let err_origin = engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: None,
                target_origin: Some("https://pay.example.com/card-number".to_owned()),
                sensitivity_class: None,
            })
            .unwrap_err();
        assert_eq!(err_origin.code, RpcErrorCode::BANK_CARD_DENY);

        // Clean vault_ref while paused -> GOVERNOR_PAUSED.
        let err_paused = engine
            .resolve_ref(&VaultResolveRequest {
                vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
                requested_mode: VaultMode::ReverseProxyOAuth2,
                target_host: Some("api.github.com".to_owned()),
                target_origin: Some("https://api.github.com".to_owned()),
                sensitivity_class: None,
            })
            .unwrap_err();
        assert_eq!(err_paused.code, RpcErrorCode::GOVERNOR_PAUSED);

        // Capability mock.browser.input: BANK_CARD_DENY on numeric PAN and CapCliRun BEFORE pause.
        let err_num = engine
            .invoke(&CapabilityInvocation::TypedInvoke {
                capability_id: "mock.browser.input".to_owned(),
                payload: serde_json::json!({ "nested": [4111_1111_1111_1111u64] }),
            })
            .unwrap_err();
        assert_eq!(err_num.code, RpcErrorCode::BANK_CARD_DENY);

        let err_cli = engine
            .invoke(&CapabilityInvocation::CapCliRun {
                capability_id: "mock.browser.input".to_owned(),
                args_json: r#"{"field":"cc-csc","val":"123"}"#.to_owned(),
            })
            .unwrap_err();
        assert_eq!(err_cli.code, RpcErrorCode::BANK_CARD_DENY);
    }

    #[test]
    fn task_state_transitions_and_fencing_cas() {
        let engine = MockEngine::new(MockServerConfig::default());

        let rec = engine.create_task(sample_task_spec("task-life")).unwrap();
        assert_eq!(rec.state, TaskState::Pending);
        assert_eq!(rec.fencing_epoch, FencingEpoch::new(1));

        // 0-entry handoff has zeroed compaction counters.
        let h0 = engine.get_handoff(&TaskId::new("task-life").unwrap()).unwrap();
        assert_eq!(h0.from_cycle, 0);
        assert_eq!(h0.to_cycle, 1);
        assert!(h0.confirmed_progress.is_empty());
        assert_eq!(h0.open_requirements, vec!["step-a", "step-b"]);
        assert_eq!(h0.compaction.original_tokens, 0);
        assert_eq!(h0.compaction.compacted_tokens, 0);
        assert_eq!(h0.compaction.preserved_requirements_count, 0);

        // Acquire LocalSingleNode lease -> Pending -> Running.
        let lease = engine
            .acquire_lease(&AcquireLeaseRequest {
                task_id: TaskId::new("task-life").unwrap(),
                scope: LeaseScope::LocalSingleNode,
                expected_epoch: None,
            })
            .unwrap();
        assert_eq!(lease.fencing_epoch, FencingEpoch::new(1));
        assert_eq!(engine.snapshot().unwrap().active_workers, 1);

        // Pause -> Running -> PausedByGovernor (active_leases_parked == 1).
        let pack = engine.pause_all(&pause_cmd()).unwrap();
        assert_eq!(pack.active_leases_parked, 1);
        assert_eq!(engine.snapshot().unwrap().active_workers, 0);

        // Resume -> PausedByGovernor -> Running.
        engine.resume().unwrap();
        assert_eq!(engine.snapshot().unwrap().active_workers, 1);

        // FleetLinearizable CAS mismatch -> FENCING_CONFLICT with current_epoch.
        let err = engine
            .acquire_lease(&AcquireLeaseRequest {
                task_id: TaskId::new("task-life").unwrap(),
                scope: LeaseScope::FleetLinearizable,
                expected_epoch: Some(FencingEpoch::new(99)),
            })
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::FENCING_CONFLICT);
        assert_eq!(err.data, Some(serde_json::json!({ "current_epoch": 1 })));

        // Valid FleetLinearizable CAS -> epoch increments 1 -> 2.
        let lease2 = engine
            .acquire_lease(&AcquireLeaseRequest {
                task_id: TaskId::new("task-life").unwrap(),
                scope: LeaseScope::FleetLinearizable,
                expected_epoch: Some(FencingEpoch::new(1)),
            })
            .unwrap();
        assert_eq!(lease2.fencing_epoch, FencingEpoch::new(2));

        // Append journal step 0, then reject non-monotonic step 0, then accept step 1.
        let entry0 = TaskJournalEntry {
            entry_id: "e-0".to_owned(),
            task_id: TaskId::new("task-life").unwrap(),
            step_index: 0,
            fencing_epoch: FencingEpoch::new(2),
            actor_role: ActorRole::Executor,
            summary: "Completed step A".to_owned(),
            artifacts: vec!["art://a".to_owned()],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: "ok".to_owned(),
                checks_passed: vec!["step-a".to_owned()],
                checks_failed: vec![],
                evidence_refs: vec!["ev://a".to_owned()],
            }),
            timestamp_ms: 1_734_437_201_000,
        };
        engine.append_journal(entry0.clone()).unwrap();

        let dup_step = engine.append_journal(entry0).unwrap_err();
        assert_eq!(dup_step.code, RpcErrorCode::INVALID_PARAMS);

        let h1 = engine.get_handoff(&TaskId::new("task-life").unwrap()).unwrap();
        assert_eq!(h1.from_cycle, 1);
        assert_eq!(h1.to_cycle, 2);
        assert_eq!(h1.confirmed_progress, vec!["Completed step A"]);
        assert_eq!(h1.open_requirements, vec!["step-b"]);
        assert_eq!(h1.artifact_refs, vec!["ev://a", "art://a"]);
    }

    #[test]
    fn get_handoff_includes_only_explicit_verifier_pass_in_confirmed_progress() {
        let engine = MockEngine::new(MockServerConfig::default());
        let tid = TaskId::new("task-verdicts").unwrap();
        let mut spec = sample_task_spec("task-verdicts");
        spec.acceptance_criteria = vec![
            "crit-none".to_owned(),
            "crit-retry".to_owned(),
            "crit-escalate".to_owned(),
            "crit-pass".to_owned(),
            "crit-open".to_owned(),
        ];
        engine.create_task(spec).unwrap();

        // Step 0: Executor entry without verdict (`None`) -> MUST NOT enter confirmed_progress.
        engine
            .append_journal(TaskJournalEntry {
                entry_id: "e-none".to_owned(),
                task_id: tid.clone(),
                step_index: 0,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Executor,
                summary: "unverified executor draft".to_owned(),
                artifacts: vec![],
                verdict: None,
                timestamp_ms: 1_734_437_201_000,
            })
            .unwrap();

        // Step 1: Verifier Retry -> MUST NOT enter confirmed_progress or clear open_requirements.
        engine
            .append_journal(TaskJournalEntry {
                entry_id: "e-retry".to_owned(),
                task_id: tid.clone(),
                step_index: 1,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Verifier,
                summary: "retry attempt summary".to_owned(),
                artifacts: vec![],
                verdict: Some(VerifierVerdict {
                    outcome: VerifierOutcome::Retry,
                    reason: "needs retry".to_owned(),
                    checks_passed: vec!["crit-retry".to_owned()],
                    checks_failed: vec!["crit-pass".to_owned()],
                    evidence_refs: vec![],
                }),
                timestamp_ms: 1_734_437_202_000,
            })
            .unwrap();

        // Step 2: Verifier Escalate -> MUST NOT enter confirmed_progress or clear open_requirements.
        engine
            .append_journal(TaskJournalEntry {
                entry_id: "e-escalate".to_owned(),
                task_id: tid.clone(),
                step_index: 2,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Verifier,
                summary: "escalated summary".to_owned(),
                artifacts: vec![],
                verdict: Some(VerifierVerdict {
                    outcome: VerifierOutcome::Escalate,
                    reason: "escalate to planner".to_owned(),
                    checks_passed: vec!["crit-escalate".to_owned()],
                    checks_failed: vec!["crit-pass".to_owned()],
                    evidence_refs: vec![],
                }),
                timestamp_ms: 1_734_437_203_000,
            })
            .unwrap();

        // Before any explicit Pass, confirmed_progress MUST be empty and compacted_tokens == 0.
        let before_pass = engine.get_handoff(&tid).unwrap();
        assert!(before_pass.confirmed_progress.is_empty());
        assert_eq!(before_pass.compaction.compacted_tokens, 0);
        assert_eq!(before_pass.open_requirements.len(), 5);

        // Step 3: Explicit Verifier Pass -> ONLY this summary enters confirmed_progress,
        // and ONLY its `checks_passed` are cleared from open_requirements.
        let pass_summary = "verified pass summary";
        engine
            .append_journal(TaskJournalEntry {
                entry_id: "e-pass".to_owned(),
                task_id: tid.clone(),
                step_index: 3,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Verifier,
                summary: pass_summary.to_owned(),
                artifacts: vec![],
                verdict: Some(VerifierVerdict {
                    outcome: VerifierOutcome::Pass,
                    reason: "verified".to_owned(),
                    checks_passed: vec!["crit-pass".to_owned()],
                    checks_failed: vec![],
                    evidence_refs: vec!["ev://pass".to_owned()],
                }),
                timestamp_ms: 1_734_437_204_000,
            })
            .unwrap();

        let handoff = engine.get_handoff(&tid).unwrap();
        assert_eq!(handoff.from_cycle, 4);
        assert_eq!(handoff.to_cycle, 5);
        assert_eq!(handoff.confirmed_progress, vec![pass_summary]);
        assert_eq!(handoff.compaction.compacted_tokens, pass_summary.len() as u64);
        assert_eq!(
            handoff.open_requirements,
            vec!["crit-none", "crit-retry", "crit-escalate", "crit-open"]
        );
    }

    #[test]
    fn memory_quarantine_query_filtering_and_capacity_limit() {
        let cfg = MockServerConfig {
            max_active_vectors: 2,
            ..Default::default()
        };
        let engine = MockEngine::new(cfg);

        // Direct T2Confirmed rejected.
        let err = engine
            .put(sample_memory("m-bad", MemoryTier::T2Confirmed, "direct"))
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::POLICY_DENIED);

        // Put T1 and T2Proposed (reaches cap = 2).
        let ack1 = engine
            .put(sample_memory("m-1", MemoryTier::T1, "Rust Async Runtime"))
            .unwrap();
        assert!(!ack1.quarantined);
        let ack2 = engine
            .put(sample_memory("m-2", MemoryTier::T2Proposed, "Secret Hypothesis"))
            .unwrap();
        assert!(ack2.quarantined);

        // Third entry hits CAPACITY_LIMIT_EXCEEDED (-32007).
        let cap_err = engine
            .put(sample_memory("m-3", MemoryTier::T0, "overflow"))
            .unwrap_err();
        assert_eq!(cap_err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);

        // Query prompt hides T2Proposed and filters case-insensitively.
        let all = engine
            .query_prompt(&MemoryQueryRequest {
                query: "   ".to_owned(),
                limit: None,
            })
            .unwrap();
        assert_eq!(all.entries.len(), 1);
        assert_eq!(all.entries[0].memory_id, "m-1");

        let zero = engine
            .query_prompt(&MemoryQueryRequest {
                query: "".to_owned(),
                limit: Some(0),
            })
            .unwrap();
        assert!(zero.entries.is_empty());

        let matched = engine
            .query_prompt(&MemoryQueryRequest {
                query: "async".to_owned(),
                limit: Some(10),
            })
            .unwrap();
        assert_eq!(matched.entries.len(), 1);

        let missed = engine
            .query_prompt(&MemoryQueryRequest {
                query: "hypothesis".to_owned(),
                limit: Some(10),
            })
            .unwrap();
        assert!(missed.entries.is_empty());

        // Confirm T2 -> becomes visible in prompt and matches query.
        let confirmed = engine
            .confirm_t2(&ConfirmT2Request {
                memory_id: "m-2".to_owned(),
                confirmed_by: "owner".to_owned(),
            })
            .unwrap();
        assert_eq!(confirmed.tier, MemoryTier::T2Confirmed);
        assert_eq!(confirmed.confirmed_by.as_deref(), Some("owner"));

        // Confirming T1 fails with INVALID_PARAMS.
        let err_t1 = engine
            .confirm_t2(&ConfirmT2Request {
                memory_id: "m-1".to_owned(),
                confirmed_by: "owner".to_owned(),
            })
            .unwrap_err();
        assert_eq!(err_t1.code, RpcErrorCode::INVALID_PARAMS);

        let after = engine
            .query_prompt(&MemoryQueryRequest {
                query: "HYPOTHESIS".to_owned(),
                limit: Some(10),
            })
            .unwrap();
        assert_eq!(after.entries.len(), 1);
        assert_eq!(after.entries[0].memory_id, "m-2");
    }

    #[test]
    fn agui_ring_eviction_and_limit_zero_next_seq() {
        let cfg = MockServerConfig {
            max_agui_events: 3,
            ..Default::default()
        };
        let engine = MockEngine::new(cfg);

        // Pre-seeded panel at seq = 1 is valid.
        let init = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(10),
            })
            .unwrap();
        assert_eq!(init.events.len(), 1);
        assert_eq!(init.events[0].seq, 1);
        assert_eq!(init.next_seq, 1);
        match &init.events[0].event {
            AgUiEvent::StructuredPanelRendered { panel } => assert!(panel.validate().is_ok()),
            other => panic!("expected StructuredPanelRendered, got {other:?}"),
        }

        // limit: Some(0) MUST NOT skip undelivered events.
        let zero = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(0),
            })
            .unwrap();
        assert!(zero.events.is_empty());
        assert_eq!(zero.next_seq, 0);

        // Push 4 more events (seq 2, 3, 4, 5) into ring of size 3 -> retains seq 3, 4, 5.
        for i in 1..=4 {
            engine.create_task(sample_task_spec(&format!("t-{i}"))).unwrap();
        }
        let polled = engine
            .poll_events(&PollEventsRequest {
                since_seq: 0,
                limit: Some(2),
            })
            .unwrap();
        let seqs: Vec<u64> = polled.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![3, 4]);
        assert_eq!(polled.next_seq, 4);

        let tail = engine
            .poll_events(&PollEventsRequest {
                since_seq: polled.next_seq,
                limit: Some(10),
            })
            .unwrap();
        let tail_seqs: Vec<u64> = tail.events.iter().map(|e| e.seq).collect();
        assert_eq!(tail_seqs, vec![5]);
        assert_eq!(tail.next_seq, 5);
    }

    #[test]
    fn mint_subgrant_enforces_expiry_and_uniqueness() {
        let engine = MockEngine::new(MockServerConfig::default());
        let child = engine
            .mint_subgrant(&MintSubgrantParams {
                parent_grant_id: "root".to_owned(),
                request: SubgrantRequest {
                    requested_grant_id: "expired-child".to_owned(),
                    max_trust: TrustLevel::L2,
                    allowed_paths: vec!["/workspace".to_owned()],
                    budget: BudgetEnvelope {
                        max_usd_micros: 10_000,
                        max_tokens: 1_000,
                        max_wall_time_ms: 10_000,
                        max_steps: 5,
                    },
                    expires_at_ms: Some(1),
                },
            })
            .unwrap();
        assert_eq!(child.grant_id, "expired-child");

        // Duplicate grant_id rejected with INVALID_PARAMS.
        let dup = engine
            .mint_subgrant(&MintSubgrantParams {
                parent_grant_id: "root".to_owned(),
                request: SubgrantRequest {
                    requested_grant_id: "expired-child".to_owned(),
                    max_trust: TrustLevel::L1,
                    allowed_paths: vec!["/workspace".to_owned()],
                    budget: child.budget,
                    expires_at_ms: None,
                },
            })
            .unwrap_err();
        assert_eq!(dup.code, RpcErrorCode::INVALID_PARAMS);

        // Evaluating against expired grant returns GRANT_EXPIRED.
        let mut ctx = base_context();
        ctx.grant_id = Some("expired-child".to_owned());
        let dec = engine
            .evaluate(&base_envelope(ActionClass::ReadOnly, TrustLevel::L1, ctx))
            .unwrap();
        assert_eq!(dec.effect, PolicyEffect::Deny);
        assert_eq!(dec.reason_code, "GRANT_EXPIRED");
    }
}
