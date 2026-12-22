//! `MemoryPort` implementation enforcing `BANK_CARD_DENY`, spoofed `confirmed_by` rejection,
//! byte budgets, pre-lowercased search, lock-released result cloning, and atomic wire checks.

use std::io::Write;
use std::sync::Arc;

use guanxi_contract::agui::AgUiEvent;
use guanxi_contract::is_js_safe_u64;
use guanxi_contract::memory_otel::{MemoryEntry, MemoryTier};
use guanxi_contract::ports::{MemoryPort, PortError};
use guanxi_contract::rpc::{
    ConfirmT2Request, MemoryPutAck, MemoryQueryRequest, MemoryQueryResponse, RpcErrorCode,
};
use guanxi_contract::vault_ipc::contains_bank_card_input;

use super::state::{
    check_ok_response_fits, check_result_budget_fits, governor_paused_error, validate_identifier,
    StoredMemoryEntry, MAX_IDENTIFIER_LEN,
};
use super::{MockEngine, DEFAULT_MEMORY_QUERY_LIMIT, MAX_PAGE_LIMIT};

fn write_single_query_response(
    w: &mut crate::rpc::CountWriter,
    entry: &MemoryEntry,
) -> serde_json::Result<()> {
    w.write_all(br#"{"entries":["#)
        .map_err(serde_json::Error::io)?;
    serde_json::to_writer(&mut *w, entry)?;
    w.write_all(b"]}").map_err(serde_json::Error::io)
}

impl MockEngine {
    pub(crate) fn put_with_budget(
        &self,
        entry: MemoryEntry,
        result_budget: Option<usize>,
    ) -> Result<MemoryPutAck, PortError> {
        // 1. Unconditional BANK_CARD_DENY strictly BEFORE governor_paused.
        //    Uses ONLY `contains_bank_card_input` (never `is_sensitive_card_field`) so notes
        //    referencing e.g. `pan.rs` or `company` are not false-banned.
        if contains_bank_card_input(&entry.content) {
            return Err(PortError::new(
                RpcErrorCode::BANK_CARD_DENY,
                "BANK_CARD_DENY: memory content contains bank card data",
            ));
        }

        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        // Reject spoofed confirmed_by on memory.put (must go through memory.confirm_t2).
        if entry.confirmed_by.is_some() {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "confirmed_by must be omitted on memory.put",
            ));
        }
        validate_identifier("memory_id", &entry.memory_id, MAX_IDENTIFIER_LEN)?;
        if let Some(ref src_task) = entry.source_task_id {
            validate_identifier("source_task_id", src_task.as_str(), MAX_IDENTIFIER_LEN)?;
        }
        if !is_js_safe_u64(entry.created_at_ms) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "created_at_ms exceeds MAX_SAFE_JS_INT",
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
                "memory_id already exists",
            ));
        }
        if state.memories.len() >= self.config.max_active_vectors {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "memory capacity limit exceeded",
            ));
        }

        let stored = StoredMemoryEntry::from_entry(entry);
        let next_bytes = state
            .memory_bytes
            .checked_add(stored.accounted_bytes)
            .ok_or_else(|| {
                PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    "memory byte budget exceeded",
                )
            })?;
        if next_bytes > self.config.max_memory_bytes {
            return Err(PortError::new(
                RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                "memory byte budget exceeded",
            ));
        }

        let quarantined = stored.entry.tier == MemoryTier::T2Proposed;
        let prepared_agui_event = if quarantined {
            let seq = state.peek_checked_event_seq(0)?;
            let ev = state.prepare_checked_agui_event(
                AgUiEvent::T2ProposalQueued {
                    entry: (*stored.entry).clone(),
                },
                seq,
            )?;
            // Reserve worst-case JSON-escaped MAX_IDENTIFIER_LEN confirmed_by overhead
            // (512 wire bytes for `is_clean_identifier` quotes/backslashes) so accepted
            // T2_PROPOSED entries can always be confirmed via memory.confirm_t2 and read back
            // via memory.query_prompt without hitting -32007 post-insert.
            let mut probe_confirmed = (*stored.entry).clone();
            probe_confirmed.tier = MemoryTier::T2Confirmed;
            probe_confirmed.confirmed_by = Some("\"".repeat(MAX_IDENTIFIER_LEN));
            check_ok_response_fits(
                |w| serde_json::to_writer(w, &probe_confirmed),
                "confirmed T2 memory entry exceeds MAX_FRAME_BYTES for memory.confirm_t2",
            )?;
            check_ok_response_fits(
                |w| write_single_query_response(w, &probe_confirmed),
                "confirmed T2 memory entry exceeds MAX_FRAME_BYTES for memory.query_prompt",
            )?;
            ev
        } else {
            // Ensure accepted T0/T1 entries remain queryable individually via memory.query_prompt.
            let entry_ref = stored.entry.as_ref();
            check_ok_response_fits(
                |w| write_single_query_response(w, entry_ref),
                "memory entry exceeds MAX_FRAME_BYTES for memory.query_prompt",
            )?;
            None
        };

        let ack = MemoryPutAck {
            memory_id: stored.entry.memory_id.clone(),
            tier: stored.entry.tier,
            quarantined,
        };
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &ack),
            "memory.put response exceeds MAX_FRAME_BYTES",
        )?;

        if let Some(ev) = prepared_agui_event {
            state.push_prepared_agui_event(ev);
        }
        state.memory_bytes = next_bytes;
        state
            .memories
            .insert(stored.entry.memory_id.clone(), stored);
        Ok(ack)
    }

    pub(crate) fn confirm_t2_with_budget(
        &self,
        req: &ConfirmT2Request,
        result_budget: Option<usize>,
    ) -> Result<MemoryEntry, PortError> {
        let mut state = self.lock_state()?;
        if state.governor_paused {
            return Err(governor_paused_error());
        }
        validate_identifier("memory_id", &req.memory_id, MAX_IDENTIFIER_LEN)?;
        validate_identifier("confirmed_by", &req.confirmed_by, MAX_IDENTIFIER_LEN)?;

        let (candidate, extra_bytes, should_commit) = {
            let stored = state
                .memories
                .get(&req.memory_id)
                .ok_or_else(|| PortError::new(RpcErrorCode::NOT_FOUND, "memory not found"))?;
            match stored.entry.tier {
                MemoryTier::T2Proposed => {
                    let mut updated = (*stored.entry).clone();
                    updated.tier = MemoryTier::T2Confirmed;
                    updated.confirmed_by = Some(req.confirmed_by.clone());
                    (updated, req.confirmed_by.len(), true)
                }
                MemoryTier::T2Confirmed => ((*stored.entry).clone(), 0, false),
                MemoryTier::T0 | MemoryTier::T1 => {
                    return Err(PortError::new(
                        RpcErrorCode::INVALID_PARAMS,
                        "only T2_PROPOSED or T2_CONFIRMED entries can be confirmed",
                    ));
                }
            }
        };

        // Pre-check BOTH THIS call's confirm_t2 response (using the exact serialized RpcId budget)
        // AND future single-entry query_prompt readback BEFORE mutating state so a T2_PROPOSED
        // entry can never be mutated when this response would overflow MAX_FRAME_BYTES.
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &candidate),
            "memory.confirm_t2 response exceeds MAX_FRAME_BYTES",
        )?;
        check_ok_response_fits(
            |w| write_single_query_response(w, &candidate),
            "confirmed memory entry exceeds MAX_FRAME_BYTES for memory.query_prompt",
        )?;

        if should_commit {
            let next_bytes = state.memory_bytes.checked_add(extra_bytes).ok_or_else(|| {
                PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    "memory byte budget exceeded",
                )
            })?;
            if next_bytes > self.config.max_memory_bytes {
                return Err(PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    "memory byte budget exceeded",
                ));
            }
            if let Some(stored) = state.memories.get_mut(&req.memory_id) {
                stored.entry = Arc::new(candidate.clone());
                stored.accounted_bytes = stored.accounted_bytes.saturating_add(extra_bytes);
                state.memory_bytes = next_bytes;
            }
        }

        Ok(candidate)
    }
}

impl MemoryPort for MockEngine {
    fn put(&self, entry: MemoryEntry) -> Result<MemoryPutAck, PortError> {
        self.put_with_budget(entry, crate::rpc::default_ok_result_byte_budget())
    }

    fn query_prompt(&self, req: &MemoryQueryRequest) -> Result<MemoryQueryResponse, PortError> {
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

        // Filter using pre-lowercased fields and clone only Arc handles under the Mutex.
        let matched: Vec<Arc<MemoryEntry>> = {
            let state = self.lock_state()?;
            state
                .memories
                .values()
                .filter(|stored| stored.entry.tier.visible_in_prompt())
                .filter(|stored| {
                    if needle.is_empty() {
                        true
                    } else {
                        stored.content_lower.contains(&needle)
                            || stored.memory_id_lower.contains(&needle)
                    }
                })
                .take(limit)
                .map(|stored| Arc::clone(&stored.entry))
                .collect()
        };

        let entries = matched.into_iter().map(|arc| (*arc).clone()).collect();
        Ok(MemoryQueryResponse { entries })
    }

    fn confirm_t2(&self, req: &ConfirmT2Request) -> Result<MemoryEntry, PortError> {
        self.confirm_t2_with_budget(req, crate::rpc::default_ok_result_byte_budget())
    }
}
