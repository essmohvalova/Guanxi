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
use guanxi_contract::{is_js_safe_u64, CONTRACT_VERSION, SCHEMA_NAMESPACE};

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

        // Compute the exact ACK and check response framing BEFORE committing state.
        // Keep the exact peer_endpoint_id whenever it fits in `result_budget`, falling back to
        // bounded deterministic `display_id` so ultra-long peer IDs or long string RPC IDs still
        // succeed cleanly without stranding revocation behind -32007.
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let mut ack = PeerRevokeAck {
            peer_endpoint_id: cmd.peer_endpoint_id.clone(),
            revoked: true,
            elapsed_ms,
        };
        if !crate::rpc::fits_result_budget_with(result_budget, |w| serde_json::to_writer(w, &ack)) {
            ack.peer_endpoint_id = display_id.clone();
            check_result_budget_fits(
                result_budget,
                |w| serde_json::to_writer(w, &ack),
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

        Ok(ack)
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
