//! `CapabilityPort` implementation with fail-closed `BANK_CARD_DENY` parsing for
//! `mock.browser.input`, prompt lock release, and pre-return wire-size checks.

use std::time::Instant;

use guanxi_contract::capability::{CapabilityInvocation, CapabilityInvocationResult};
use guanxi_contract::parse_json_unique;
use guanxi_contract::ports::{CapabilityPort, PortError};
use guanxi_contract::rpc::{CapabilityListResponse, RpcErrorCode};
use guanxi_contract::vault_ipc::contains_bank_card_input;
use guanxi_contract::MAX_SAFE_JS_INT;

use super::state::{
    check_result_budget_fits, governor_paused_error, text_triggers_bank_card, validate_identifier,
    MAX_IDENTIFIER_LEN,
};
use super::MockEngine;

impl MockEngine {
    pub(crate) fn invoke_with_budget(
        &self,
        invocation: &CapabilityInvocation,
        result_budget: Option<usize>,
    ) -> Result<CapabilityInvocationResult, PortError> {
        let start = Instant::now();
        let capability_id = match invocation {
            CapabilityInvocation::CapCliRun { capability_id, .. }
            | CapabilityInvocation::TypedInvoke { capability_id, .. } => capability_id.as_str(),
        };

        // 1. Unconditional BANK_CARD_DENY (and fail-closed parse rejection) for
        //    `mock.browser.input` strictly BEFORE governor_paused & NOT_FOUND.
        if capability_id == "mock.browser.input" && browser_invocation_has_bank_card(invocation)? {
            return Err(PortError::new(
                RpcErrorCode::BANK_CARD_DENY,
                "BANK_CARD_DENY: browser input payload contains bank card data or sensitive card field",
            ));
        }

        validate_identifier("capability_id", capability_id, MAX_IDENTIFIER_LEN)?;

        // 2. Check pause gate & capability lookup, then release Mutex immediately before JSON work.
        {
            let state = self.lock_state()?;
            if state.governor_paused {
                return Err(governor_paused_error());
            }
            if !state.capabilities.contains_key(capability_id) {
                return Err(PortError::new(
                    RpcErrorCode::NOT_FOUND,
                    "capability not found",
                ));
            }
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

        let duration_ms = u64::try_from(start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .min(MAX_SAFE_JS_INT);
        let result = CapabilityInvocationResult {
            capability_id: capability_id.to_owned(),
            ok: true,
            output,
            stderr: None,
            duration_ms,
        };
        check_result_budget_fits(
            result_budget,
            |w| serde_json::to_writer(w, &result),
            "capability.invoke response exceeds MAX_FRAME_BYTES",
        )?;
        Ok(result)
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
        self.invoke_with_budget(invocation, crate::rpc::default_ok_result_byte_budget())
    }
}

/// Returns `Ok(true)` if bank card data or sensitive card field names appear anywhere inside the
/// browser input invocation. Fails closed (`Err(INVALID_PARAMS)`) if `CapCliRun.args_json` is
/// malformed, has duplicate keys, or exceeds `serde_json`'s nesting limit (`128`).
fn browser_invocation_has_bank_card(invocation: &CapabilityInvocation) -> Result<bool, PortError> {
    match invocation {
        CapabilityInvocation::TypedInvoke { payload, .. } => Ok(value_contains_bank_card(payload)),
        CapabilityInvocation::CapCliRun { args_json, .. } => {
            if text_triggers_bank_card(args_json) {
                return Ok(true);
            }
            let parsed = parse_json_unique(args_json).map_err(|_| {
                PortError::new(
                    RpcErrorCode::INVALID_PARAMS,
                    "invalid or overly nested args_json for browser input",
                )
            })?;
            Ok(value_contains_bank_card(&parsed))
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
