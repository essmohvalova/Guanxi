//! Shared internal state, capacity tracking, identifier hygiene, and AG-UI event sizing helpers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::agui::{AgUiEnvelope, AgUiEvent};
use guanxi_contract::capability::{CapabilityManifest, InstallScope};
use guanxi_contract::governor::ResourceSnapshot;
use guanxi_contract::memory_otel::MemoryEntry;
use guanxi_contract::mesh_ops::FencingEpoch;
use guanxi_contract::policy::{BudgetEnvelope, GrantToken, TrustLevel};
use guanxi_contract::ports::PortError;
use guanxi_contract::rpc::{RpcErrorCode, TaskRecord, MAX_FRAME_BYTES};
use guanxi_contract::task_handoff::{TaskId, TaskJournalEntry, TaskState};
use guanxi_contract::vault_ipc::{contains_bank_card_input, is_sensitive_card_field};
use guanxi_contract::{
    format_bounded_untrusted, is_clean_identifier, is_js_safe_u64, CONTRACT_VERSION,
    MAX_SAFE_JS_INT,
};

use super::mesh_agui::default_welcome_panel;
use super::MockServerConfig;

/// Maximum byte length for standard identifiers (`task_id`, `grant_id`, `memory_id`,
/// `confirmed_by`, `entry_id`, `panel_id`, `action_id`, `action_sha256`, `peer_id`).
pub(crate) const MAX_IDENTIFIER_LEN: usize = 256;
/// Maximum byte length for `ActionEnvelope.target_resource`.
pub(crate) const MAX_TARGET_RESOURCE_LEN: usize = 4_096;
/// Maximum byte length of peer IDs emitted verbatim in `PeerQuotaUpdated` AG-UI events.
pub(crate) const MAX_PEER_EVENT_ID_LEN: usize = 128;

pub(crate) struct MockTask {
    pub(crate) record: TaskRecord,
    pub(crate) journal: Vec<TaskJournalEntry>,
    pub(crate) entry_ids: BTreeSet<String>,
    pub(crate) last_step_index: Option<u64>,
}

pub(crate) struct StoredAgUiEvent {
    pub(crate) seq: u64,
    pub(crate) encoded_json: Vec<u8>,
}

pub(crate) struct StoredMemoryEntry {
    pub(crate) entry: Arc<MemoryEntry>,
    pub(crate) content_lower: String,
    pub(crate) memory_id_lower: String,
    pub(crate) accounted_bytes: usize,
}

impl StoredMemoryEntry {
    pub(crate) fn from_entry(entry: MemoryEntry) -> Self {
        let content_lower = entry.content.to_lowercase();
        let memory_id_lower = entry.memory_id.to_lowercase();
        let accounted_bytes = estimate_memory_entry_bytes(&entry, &content_lower, &memory_id_lower);
        Self {
            entry: Arc::new(entry),
            content_lower,
            memory_id_lower,
            accounted_bytes,
        }
    }
}

pub(crate) struct MockState {
    pub(crate) governor_paused: bool,
    pub(crate) grants: BTreeMap<String, GrantToken>,
    /// Revoked peer IDs fitting within `MAX_IDENTIFIER_LEN` (`<= 256` bytes).
    pub(crate) revoked_peers: BTreeSet<String>,
    /// SHA-256 digests of oversized revoked peer IDs (`len > MAX_IDENTIFIER_LEN`) to cap RAM.
    pub(crate) revoked_peer_hashes: BTreeSet<[u8; 32]>,
    pub(crate) tasks: BTreeMap<TaskId, MockTask>,
    pub(crate) task_bytes: usize,
    pub(crate) active_workers: usize,
    pub(crate) memories: BTreeMap<String, StoredMemoryEntry>,
    pub(crate) memory_bytes: usize,
    pub(crate) capabilities: BTreeMap<String, CapabilityManifest>,
    pub(crate) agui_events: VecDeque<StoredAgUiEvent>,
    pub(crate) agui_event_bytes: usize,
    pub(crate) max_agui_events: usize,
    pub(crate) max_agui_event_bytes: usize,
    pub(crate) next_event_seq: u64,
    pub(crate) next_handle_seq: u64,
    pub(crate) next_approval_seq: u64,
    pub(crate) next_quota_seq: u64,
}

impl MockState {
    pub(crate) fn new(config: &MockServerConfig) -> Self {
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
                description: "Deterministic echo capability for Gate 1 mock verification"
                    .to_owned(),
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
            revoked_peer_hashes: BTreeSet::new(),
            tasks: BTreeMap::new(),
            task_bytes: 0,
            active_workers: 0,
            memories: BTreeMap::new(),
            memory_bytes: 0,
            capabilities,
            agui_events: VecDeque::with_capacity(config.max_agui_events.min(64)),
            agui_event_bytes: 0,
            max_agui_events: config.max_agui_events,
            max_agui_event_bytes: config.max_agui_event_bytes,
            next_event_seq: 1,
            next_handle_seq: 1,
            next_approval_seq: 1,
            next_quota_seq: 1,
        };

        // Pre-seed seq = 1 with a validated StructuredPanelRendered event.
        let panel = default_welcome_panel();
        debug_assert!(panel.validate().is_ok());
        if let Ok(Some(stored)) = state.prepare_checked_agui_event(
            AgUiEvent::StructuredPanelRendered { panel },
            state.next_event_seq,
        ) {
            state.push_prepared_agui_event(stored);
        }
        state
    }

    pub(crate) fn revoked_peer_count(&self) -> usize {
        self.revoked_peers
            .len()
            .saturating_add(self.revoked_peer_hashes.len())
    }

    fn contains_revoked_key(&self, key: &str) -> bool {
        if key.len() <= MAX_IDENTIFIER_LEN {
            self.revoked_peers.contains(key)
        } else {
            self.revoked_peer_hashes
                .contains(&sha256_bytes(key.as_bytes()))
        }
    }

    pub(crate) fn is_peer_revoked(&self, peer_id: &str) -> bool {
        let trimmed = peer_id.trim();
        if self.contains_revoked_key(trimmed) {
            return true;
        }
        trimmed.len() != peer_id.len() && self.contains_revoked_key(peer_id)
    }

    pub(crate) fn insert_revoked_peer(&mut self, peer_id: &str) -> bool {
        if peer_id.len() <= MAX_IDENTIFIER_LEN {
            self.revoked_peers.insert(peer_id.to_owned())
        } else {
            self.revoked_peer_hashes
                .insert(sha256_bytes(peer_id.as_bytes()))
        }
    }

    pub(crate) fn set_task_state(
        active_workers: &mut usize,
        task: &mut MockTask,
        next_state: TaskState,
    ) {
        let was_running = task.record.state == TaskState::Running;
        let is_running = next_state == TaskState::Running;
        if was_running && !is_running {
            *active_workers = active_workers.saturating_sub(1);
        } else if !was_running && is_running {
            *active_workers = active_workers.saturating_add(1);
        }
        task.record.state = next_state;
    }

    pub(crate) fn peek_checked_event_seq(&self, offset: u64) -> Result<u64, PortError> {
        let seq = self.next_event_seq.checked_add(offset).ok_or_else(|| {
            PortError::new(
                RpcErrorCode::INTERNAL_ERROR,
                "AG-UI sequence counter overflow",
            )
        })?;
        if !is_js_safe_u64(seq) {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "AG-UI sequence counter exceeded JS-safe range",
            ));
        }
        Ok(seq)
    }

    /// Validates `event`, encodes it once into bounded JSON bytes, and verifies that delivering
    /// it alone under `MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK` fits within `MAX_FRAME_BYTES` and
    /// `self.max_agui_event_bytes`. Returns `Ok(None)` when the AG-UI ring buffer is disabled.
    pub(crate) fn prepare_checked_agui_event(
        &self,
        event: AgUiEvent,
        seq: u64,
    ) -> Result<Option<StoredAgUiEvent>, PortError> {
        if self.max_agui_events == 0 || self.max_agui_event_bytes == 0 {
            return Ok(None);
        }
        if !is_js_safe_u64(seq) {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "AG-UI sequence counter exceeded JS-safe range",
            ));
        }
        event.validate().map_err(|_| {
            PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "AG-UI event failed contract validation",
            )
        })?;
        let envelope = AgUiEnvelope {
            seq,
            timestamp_ms: now_unix_ms(),
            event,
        };
        let encoded_json = crate::rpc::encode_bounded_json_with(MAX_FRAME_BYTES, |w| {
            serde_json::to_writer(w, &envelope)
        })
        .ok_or_else(|| {
            PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "AG-UI event exceeds MAX_FRAME_BYTES wire limit",
            )
        })?;
        if encoded_json.len() > self.max_agui_event_bytes {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "AG-UI event exceeds max_agui_event_bytes limit",
            ));
        }
        let wire_len = crate::rpc::poll_events_wire_len_for_single(
            Some(&crate::rpc::MAX_NUMERIC_RPC_ID_FOR_SIZE_CHECK),
            encoded_json.len(),
            seq,
        );
        if !wire_len.is_some_and(|len| len <= MAX_FRAME_BYTES) {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "AG-UI event exceeds MAX_FRAME_BYTES wire limit",
            ));
        }
        Ok(Some(StoredAgUiEvent { seq, encoded_json }))
    }

    pub(crate) fn push_prepared_agui_event(&mut self, stored: StoredAgUiEvent) {
        if self.max_agui_events == 0 || self.max_agui_event_bytes == 0 {
            return;
        }
        if let Some(next_seq) = stored.seq.checked_add(1) {
            self.next_event_seq = next_seq;
        }
        let ev_bytes = stored.encoded_json.len();
        while !self.agui_events.is_empty()
            && (self.agui_events.len() >= self.max_agui_events
                || self.agui_event_bytes.saturating_add(ev_bytes) > self.max_agui_event_bytes)
        {
            if let Some(removed) = self.agui_events.pop_front() {
                self.agui_event_bytes = self
                    .agui_event_bytes
                    .saturating_sub(removed.encoded_json.len());
            }
        }
        if self.agui_event_bytes.saturating_add(ev_bytes) <= self.max_agui_event_bytes {
            self.agui_event_bytes = self.agui_event_bytes.saturating_add(ev_bytes);
            self.agui_events.push_back(stored);
        }
    }

    /// Best-effort enqueue used only after state mutations that must not fail on size
    /// (such as `governor.pause_all`, `governor.resume`, and bounded `mesh.revoke_peer`).
    pub(crate) fn push_agui_event_best_effort(&mut self, event: AgUiEvent) {
        let Ok(seq) = self.peek_checked_event_seq(0) else {
            return;
        };
        if let Ok(Some(stored)) = self.prepare_checked_agui_event(event, seq) {
            self.push_prepared_agui_event(stored);
        }
    }

    pub(crate) fn current_resource_snapshot(&self) -> ResourceSnapshot {
        let active_workers = u32::try_from(self.active_workers).unwrap_or(u32::MAX);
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

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(MAX_SAFE_JS_INT))
        .unwrap_or(0)
        .min(MAX_SAFE_JS_INT)
}

pub(crate) fn checked_next_seq(counter: &mut u64, label: &'static str) -> Result<u64, PortError> {
    let current = *counter;
    let next = current
        .checked_add(1)
        .ok_or_else(|| PortError::new(RpcErrorCode::INTERNAL_ERROR, format!("{label} overflow")))?;
    *counter = next;
    Ok(current)
}

pub(crate) fn validate_identifier(
    field: &'static str,
    val: &str,
    max_len: usize,
) -> Result<(), PortError> {
    if !is_clean_identifier(val, max_len) {
        return Err(PortError::new(
            RpcErrorCode::INVALID_PARAMS,
            format!(
                "invalid {field}: must be non-empty, trimmed, control-free, and <= {max_len} bytes"
            ),
        ));
    }
    Ok(())
}

pub(crate) fn check_result_budget_fits<F>(
    result_budget: Option<usize>,
    write_result: F,
    err_msg: &'static str,
) -> Result<(), PortError>
where
    F: FnOnce(&mut crate::rpc::CountWriter) -> serde_json::Result<()>,
{
    if crate::rpc::fits_result_budget_with(result_budget, write_result) {
        Ok(())
    } else {
        Err(PortError::new(
            RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
            err_msg,
        ))
    }
}

pub(crate) fn check_ok_response_fits<F>(
    write_result: F,
    err_msg: &'static str,
) -> Result<(), PortError>
where
    F: FnOnce(&mut crate::rpc::CountWriter) -> serde_json::Result<()>,
{
    check_result_budget_fits(
        crate::rpc::default_ok_result_byte_budget(),
        write_result,
        err_msg,
    )
}

pub(crate) fn governor_paused_error() -> PortError {
    PortError::new(
        RpcErrorCode::GOVERNOR_PAUSED,
        "Resource Governor PAUSE ALL is active",
    )
}

pub(crate) fn fencing_conflict_error(current_epoch: FencingEpoch) -> PortError {
    PortError::with_data(
        RpcErrorCode::FENCING_CONFLICT,
        format!(
            "fencing epoch conflict: current epoch is {}",
            current_epoch.get()
        ),
        serde_json::json!({ "current_epoch": current_epoch.get() }),
    )
}

pub(crate) fn text_triggers_bank_card(text: &str) -> bool {
    contains_bank_card_input(text) || is_sensitive_card_field(text)
}

/// Formats a bounded, control-free, PAN-screened display label for `ApprovalRequested`.
pub(crate) fn safe_approval_reason(action_id: &str, target_resource: &str) -> String {
    let safe_action = format_bounded_untrusted(action_id, 64);
    let safe_target = format_bounded_untrusted(target_resource, 64);
    let reason = format!("Approve L4 action '{safe_action}' on '{safe_target}'");
    if contains_bank_card_input(&reason) {
        "Approve L4 action".to_owned()
    } else {
        reason
    }
}

/// Returns a bounded, deterministic identifier (`<= MAX_PEER_EVENT_ID_LEN` bytes) for
/// `PeerQuotaUpdated` events so oversized peer IDs never cause `agui.poll_events` HoL DoS.
pub(crate) fn bounded_peer_display_id(peer_id: &str) -> String {
    if peer_id.len() <= MAX_PEER_EVENT_ID_LEN {
        return format_bounded_untrusted(peer_id, MAX_PEER_EVENT_ID_LEN);
    }
    let full = sha256_bytes(peer_id.as_bytes());
    let digest = u64::from_be_bytes([
        full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7],
    ]);
    let prefix = format_bounded_untrusted(peer_id, 64);
    let out = format!("{prefix}#h:{digest:016x}");
    if out.len() <= MAX_PEER_EVENT_ID_LEN {
        out
    } else {
        format!("peer#h:{digest:016x}")
    }
}

/// Pure-std zero-allocation FIPS 180-4 SHA-256 used to bound oversized revoked peer IDs.
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut h, block);
    }
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    let (tail_blocks, _) = tail[..total_tail].as_chunks::<64>();
    for block in tail_blocks {
        compress(&mut h, block);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn estimate_task_record_bytes(record: &TaskRecord) -> usize {
    let string_slot = std::mem::size_of::<String>();
    let spec = &record.spec;
    let criteria_bytes = spec.acceptance_criteria.iter().fold(0usize, |acc, s| {
        acc.saturating_add(s.len().saturating_add(string_slot))
    });
    let constraint_bytes = spec.constraints.iter().fold(0usize, |acc, s| {
        acc.saturating_add(s.len().saturating_add(string_slot))
    });
    spec.task_id
        .as_str()
        .len()
        .saturating_add(spec.parent_task_id.as_ref().map_or(0, |t| t.as_str().len()))
        .saturating_add(spec.goal.len())
        .saturating_add(criteria_bytes)
        .saturating_add(constraint_bytes)
        .saturating_add(128)
}

pub(crate) fn estimate_journal_entry_bytes(entry: &TaskJournalEntry) -> usize {
    let string_slot = std::mem::size_of::<String>();
    let artifacts_bytes = entry.artifacts.iter().fold(0usize, |acc, s| {
        acc.saturating_add(s.len().saturating_add(string_slot))
    });
    let verdict_bytes = entry.verdict.as_ref().map_or(0, |v| {
        let passed = v.checks_passed.iter().fold(0usize, |acc, s| {
            acc.saturating_add(s.len().saturating_add(string_slot))
        });
        let failed = v.checks_failed.iter().fold(0usize, |acc, s| {
            acc.saturating_add(s.len().saturating_add(string_slot))
        });
        let evidence = v.evidence_refs.iter().fold(0usize, |acc, s| {
            acc.saturating_add(s.len().saturating_add(string_slot))
        });
        v.reason
            .len()
            .saturating_add(passed)
            .saturating_add(failed)
            .saturating_add(evidence)
    });
    entry
        .entry_id
        .len()
        .saturating_add(entry.entry_id.len().saturating_add(string_slot))
        .saturating_add(entry.task_id.as_str().len())
        .saturating_add(entry.summary.len())
        .saturating_add(artifacts_bytes)
        .saturating_add(verdict_bytes)
        .saturating_add(64)
}

fn estimate_memory_entry_bytes(
    entry: &MemoryEntry,
    content_lower: &str,
    memory_id_lower: &str,
) -> usize {
    entry
        .memory_id
        .len()
        .saturating_add(entry.content.len())
        .saturating_add(content_lower.len())
        .saturating_add(memory_id_lower.len())
        .saturating_add(
            entry
                .source_task_id
                .as_ref()
                .map_or(0, |t| t.as_str().len()),
        )
        .saturating_add(entry.confirmed_by.as_ref().map_or(0, String::len))
        .saturating_add(64)
}
