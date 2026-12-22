//! `VaultPort` implementation enforcing `BANK_CARD_DENY`, canonical HTTPS origin, and host parity.

use guanxi_contract::ports::{PortError, VaultPort};
use guanxi_contract::rpc::RpcErrorCode;
use guanxi_contract::vault_ipc::{
    is_canonical_https_origin, DataSensitivityClass, VaultResolveRequest, VaultResolveResult,
};

use super::state::{
    check_result_budget_fits, checked_next_seq, governor_paused_error, text_triggers_bank_card,
};
use super::MockEngine;

impl MockEngine {
    pub(crate) fn resolve_ref_with_budget(
        &self,
        req: &VaultResolveRequest,
        result_budget: Option<usize>,
    ) -> Result<VaultResolveResult, PortError> {
        // 1. Unconditional BANK_CARD_DENY strictly BEFORE canonical origin checks & governor_paused.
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

        // 2. Canonical HTTPS origin and ASCII hostname validation + cross-check.
        let origin_host = if let Some(origin) = req.target_origin.as_deref() {
            if !is_canonical_https_origin(origin) {
                return Err(PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    "invalid target_origin: expected canonical lowercase HTTPS DNS origin",
                ));
            }
            let authority = origin.strip_prefix("https://").ok_or_else(|| {
                PortError::new(RpcErrorCode::INVALID_PARAMS, "invalid target_origin scheme")
            })?;
            Some(authority.split_once(':').map_or(authority, |(h, _)| h))
        } else {
            None
        };

        if let Some(host) = req.target_host.as_deref() {
            if !is_valid_ascii_hostname(host) {
                return Err(PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    "invalid target_host: expected ASCII DNS hostname without scheme, path, IP literal, or whitespace",
                ));
            }
            if let Some(expected_host) = origin_host {
                if !host.eq_ignore_ascii_case(expected_host) {
                    return Err(PortError::new(
                        RpcErrorCode::INVALID_PARAMS,
                        "target_host does not match target_origin host",
                    ));
                }
            }
        }

        let mut state = self.lock_state()?;
        // 3. Governor pause gate.
        if state.governor_paused {
            return Err(governor_paused_error());
        }

        let seq = state.next_handle_seq;
        let mut egress_allowlist = Vec::new();
        if let Some(host) = &req.target_host {
            egress_allowlist.push(host.clone());
        }
        // Keep host and full origin URL as separate entries while deduplicating case-insensitively.
        if let Some(origin) = &req.target_origin {
            if !egress_allowlist
                .iter()
                .any(|x| x.eq_ignore_ascii_case(origin))
            {
                egress_allowlist.push(origin.clone());
            }
        }

        let result = VaultResolveResult {
            handle_id: format!("mock_handle_{seq}"),
            vault_ref: req.vault_ref.clone(),
            mode: req.requested_mode,
            egress_allowlist,
            redacted_hint: "vault-mock:***".to_owned(),
        };
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &result),
            "vault.resolve_ref response exceeds MAX_FRAME_BYTES",
        )?;
        let _ = checked_next_seq(&mut state.next_handle_seq, "vault handle sequence counter")?;
        Ok(result)
    }
}

impl VaultPort for MockEngine {
    fn resolve_ref(&self, req: &VaultResolveRequest) -> Result<VaultResolveResult, PortError> {
        self.resolve_ref_with_budget(req, crate::rpc::default_ok_result_byte_budget())
    }
}

fn is_valid_ascii_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.trim() != host
        || !host.is_ascii()
        || host.contains(':')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    is_canonical_https_origin(&format!("https://{lower}"))
}
