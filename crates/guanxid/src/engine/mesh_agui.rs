//! `MeshOpsPort` and `AgUiPort` implementations enforcing idempotent fail-closed peer revocation,
//! bounded `PeerQuotaUpdated` IDs, `partition_point` polling, and identifier hygiene.

use std::time::Instant;

use guanxi_contract::agui::{
    ActionButtonStyle, AgUiEnvelope, AgUiEvent, KeyValueItem, PanelActionAck, PanelActionCallback,
    StructuredPanel, StructuredPanelNode,
};
use guanxi_contract::mesh_ops::{
    PeerQuotaLedgerEntry, PeerRevokeAck, PeerRevokeCommand, QuotaEntryState,
};
use guanxi_contract::ports::{AgUiPort, MeshOpsPort, PortError};
use guanxi_contract::rpc::{PollEventsRequest, PollEventsResponse, RpcErrorCode};
use guanxi_contract::{is_js_safe_u64, CONTRACT_VERSION, MAX_SAFE_JS_INT, SCHEMA_NAMESPACE};

use super::state::{
    bounded_peer_display_id, check_result_budget_fits, checked_next_seq, governor_paused_error,
    now_unix_ms, validate_identifier, MAX_IDENTIFIER_LEN,
};
use super::{MockEngine, DEFAULT_AGUI_POLL_LIMIT, MAX_PAGE_LIMIT};

impl MockEngine {
    pub(crate) fn revoke_peer_with_budget(
        &self,
        cmd: &PeerRevokeCommand,
        result_budget: Option<usize>,
    ) -> Result<PeerRevokeAck, PortError> {
        #[cfg(test)]
        {
            self.revoke_peer_with_budget_inner(cmd, result_budget, None)
        }
        #[cfg(not(test))]
        {
            self.revoke_peer_with_budget_inner(cmd, result_budget)
        }
    }

    fn revoke_peer_with_budget_inner(
        &self,
        cmd: &PeerRevokeCommand,
        result_budget: Option<usize>,
        #[cfg(test)] on_commit_hook: Option<&dyn Fn()>,
    ) -> Result<PeerRevokeAck, PortError> {
        let start = Instant::now();
        // Enforce non-empty, trimmed, control-free peer ID — but NEVER reject an oversized ID
        // (doing so would fail open and leave a peer unrevoked).
        if cmd.peer_endpoint_id.is_empty()
            || cmd.peer_endpoint_id.trim() != cmd.peer_endpoint_id
            || cmd.peer_endpoint_id.chars().any(char::is_control)
        {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "invalid peer_endpoint_id: must be non-empty, trimmed, and free of control characters",
            ));
        }
        if cmd.sla_ms == 0 || !is_js_safe_u64(cmd.issued_at_ms) || !is_js_safe_u64(cmd.sla_ms) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "invalid peer revoke command SLA or timestamp",
            ));
        }

        let display_id = bounded_peer_display_id(&cmd.peer_endpoint_id);
        let mut state = self.lock_state()?;

        // Check response framing BEFORE committing state while reserving the maximum serialized
        // width of `elapsed_ms` (`MAX_SAFE_JS_INT`) so measuring latency AFTER revocation can
        // never cause the final ACK to exceed `result_budget`. Keep the exact `peer_endpoint_id`
        // whenever it fits, falling back to deterministic `display_id` so ultra-long peer IDs or
        // long string RPC IDs still revoke cleanly without stranding behind -32007.
        let mut ack_peer_id = cmd.peer_endpoint_id.clone();
        let probe_ack = PeerRevokeAck {
            peer_endpoint_id: ack_peer_id.clone(),
            revoked: true,
            elapsed_ms: MAX_SAFE_JS_INT,
        };
        if !crate::rpc::fits_result_budget_with(result_budget, |w| {
            serde_json::to_writer(w, &probe_ack)
        }) {
            ack_peer_id = display_id.clone();
            let fallback_probe = PeerRevokeAck {
                peer_endpoint_id: ack_peer_id.clone(),
                revoked: true,
                elapsed_ms: MAX_SAFE_JS_INT,
            };
            check_result_budget_fits(
                result_budget,
                |w| serde_json::to_writer(w, &fallback_probe),
                "mesh.revoke_peer response exceeds MAX_FRAME_BYTES",
            )?;
        }

        if !state.is_peer_revoked(&cmd.peer_endpoint_id) {
            if state.revoked_peer_count() >= self.config.max_revoked_peers {
                return Err(PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    "revoked peer capacity limit exceeded",
                ));
            }
            if state.insert_revoked_peer(&cmd.peer_endpoint_id) {
                // Only bump quota sequence & emit PeerQuotaUpdated on first revocation (idempotent).
                if let Ok(quota_seq) =
                    checked_next_seq(&mut state.next_quota_seq, "quota sequence counter")
                {
                    state.push_agui_event_best_effort(AgUiEvent::PeerQuotaUpdated {
                        entry: PeerQuotaLedgerEntry {
                            entry_id: format!("mock-quota-{quota_seq}"),
                            peer_endpoint_id: display_id,
                            task_id: None,
                            state: QuotaEntryState::Revoked,
                            tokens_reserved: 0,
                            tokens_settled: 0,
                            usd_micros: 0,
                            updated_at_ms: now_unix_ms(),
                        },
                    });
                }
            }
        }

        #[cfg(test)]
        if let Some(hook) = on_commit_hook {
            hook();
        }

        // Measure elapsed_ms AFTER actual revocation, hashing, and state update complete.
        let elapsed_ms = u64::try_from(start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .min(MAX_SAFE_JS_INT);
        Ok(PeerRevokeAck {
            peer_endpoint_id: ack_peer_id,
            revoked: true,
            elapsed_ms,
        })
    }
}

impl MeshOpsPort for MockEngine {
    fn revoke_peer(&self, cmd: &PeerRevokeCommand) -> Result<PeerRevokeAck, PortError> {
        self.revoke_peer_with_budget(cmd, crate::rpc::default_ok_result_byte_budget())
    }
}

impl AgUiPort for MockEngine {
    fn poll_events(&self, req: &PollEventsRequest) -> Result<PollEventsResponse, PortError> {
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

        let raw_events: Vec<Vec<u8>> = {
            let state = self.lock_state()?;
            let start = state
                .agui_events
                .partition_point(|e| e.seq <= req.since_seq);
            state
                .agui_events
                .iter()
                .skip(start)
                .take(limit)
                .map(|e| e.encoded_json.clone())
                .collect()
        };

        let mut events = Vec::with_capacity(raw_events.len());
        for raw in raw_events {
            let env: AgUiEnvelope = serde_json::from_slice(&raw).map_err(|_| {
                PortError::new(
                    RpcErrorCode::INTERNAL_ERROR,
                    "failed to decode stored AG-UI event",
                )
            })?;
            events.push(env);
        }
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
        validate_identifier("panel_id", &callback.panel_id, MAX_IDENTIFIER_LEN)?;
        validate_identifier("action_id", &callback.action_id, MAX_IDENTIFIER_LEN)?;
        if !is_js_safe_u64(callback.submitted_at_ms) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "submitted_at_ms exceeds MAX_SAFE_JS_INT",
            ));
        }

        Ok(PanelActionAck {
            accepted: true,
            message: Some("Accepted panel action".to_owned()),
        })
    }
}

pub(crate) fn default_welcome_panel() -> StructuredPanel {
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
    use std::time::Duration;

    use super::*;
    use crate::engine::MockServerConfig;

    #[test]
    fn revoke_peer_measures_elapsed_ms_after_revocation_while_preserving_precommit_budget() {
        let engine = MockEngine::new(MockServerConfig::default());
        let cmd = PeerRevokeCommand {
            peer_endpoint_id: "peer-latency-check".to_owned(),
            reason: "sla verification".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        };

        // Exact worst-case probe size for both direct peer ID and bounded display ID fallback.
        let direct_probe_len = serde_json::to_vec(&PeerRevokeAck {
            peer_endpoint_id: cmd.peer_endpoint_id.clone(),
            revoked: true,
            elapsed_ms: MAX_SAFE_JS_INT,
        })
        .unwrap()
        .len();
        let display_probe_len = serde_json::to_vec(&PeerRevokeAck {
            peer_endpoint_id: bounded_peer_display_id(&cmd.peer_endpoint_id),
            revoked: true,
            elapsed_ms: MAX_SAFE_JS_INT,
        })
        .unwrap()
        .len();

        // 1. Tight budget 1 byte below the worst-case display_id probe must reject BEFORE committing.
        let initial_events = engine.lock_state().unwrap().agui_events.len();
        let err = engine
            .revoke_peer_with_budget(&cmd, Some(display_probe_len.saturating_sub(1)))
            .expect_err("budget below worst-case ACK probe must fail pre-commit");
        assert_eq!(err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
        {
            let state = engine.lock_state().unwrap();
            assert!(!state.is_peer_revoked(&cmd.peer_endpoint_id));
            assert_eq!(state.revoked_peer_count(), 0);
            assert_eq!(state.agui_events.len(), initial_events);
        }

        // 2. At exact direct worst-case budget, a 25ms delay during revocation commit must be
        //    reflected in `ack.elapsed_ms` AND the serialized ACK must remain within budget.
        let delay = || std::thread::sleep(Duration::from_millis(25));
        let ack = engine
            .revoke_peer_with_budget_inner(&cmd, Some(direct_probe_len), Some(&delay))
            .expect("revocation at exact worst-case budget must succeed");
        assert!(ack.revoked);
        assert_eq!(ack.peer_endpoint_id, cmd.peer_endpoint_id);
        assert!(
            ack.elapsed_ms >= 20,
            "elapsed_ms ({}) must measure work performed during revocation commit",
            ack.elapsed_ms
        );
        assert!(is_js_safe_u64(ack.elapsed_ms));
        assert!(serde_json::to_vec(&ack).unwrap().len() <= direct_probe_len);
        assert!(engine
            .lock_state()
            .unwrap()
            .is_peer_revoked(&cmd.peer_endpoint_id));

        // 3. Oversized peer ID falls back to bounded display_id with worst-case budget reservation
        //    and still measures post-commit latency accurately.
        let long_cmd = PeerRevokeCommand {
            peer_endpoint_id: format!("peer-{}", "x".repeat(4_096)),
            reason: "long peer id".to_owned(),
            issued_at_ms: 1_734_437_202_000,
            sla_ms: 500,
        };
        let long_display_id = bounded_peer_display_id(&long_cmd.peer_endpoint_id);
        let long_display_probe_len = serde_json::to_vec(&PeerRevokeAck {
            peer_endpoint_id: long_display_id.clone(),
            revoked: true,
            elapsed_ms: MAX_SAFE_JS_INT,
        })
        .unwrap()
        .len();
        let long_ack = engine
            .revoke_peer_with_budget_inner(&long_cmd, Some(long_display_probe_len), Some(&delay))
            .expect("oversized peer revocation must succeed via display_id fallback");
        assert!(long_ack.revoked);
        assert_eq!(long_ack.peer_endpoint_id, long_display_id);
        assert!(
            long_ack.elapsed_ms >= 20,
            "oversized peer elapsed_ms ({}) must include revocation + hashing work",
            long_ack.elapsed_ms
        );
        assert!(serde_json::to_vec(&long_ack).unwrap().len() <= long_display_probe_len);
        assert!(engine
            .lock_state()
            .unwrap()
            .is_peer_revoked(&long_cmd.peer_endpoint_id));
    }
}
