//! Reusable strict JSON wire-shape validators for all 21 `RpcMethod` request `params` and
//! response `result` payloads.
//!
//! Rejects positional arrays for structs, map-encoded unit enums (such as `{"allow": null}`),
//! and missing/non-object required nested structs (including `HandoffEnvelope.compaction`), while
//! validating `AgUiEvent`, `StructuredPanel`, and `Card.children` iteratively (`O(1)` stack) and
//! ignoring unknown additive `N-1` fields.

use serde_json::{Map, Value};

use super::RpcMethod;

type ShapeResult<T = ()> = Result<T, &'static str>;

fn require_root_object(value: &Value) -> ShapeResult<&Map<String, Value>> {
    value.as_object().ok_or("expected JSON object")
}

fn check_string_field(obj: &Map<String, Value>, key: &str) -> ShapeResult {
    if let Some(val) = obj.get(key) {
        if !val.is_string() {
            return Err("expected JSON string for enum field");
        }
    }
    Ok(())
}

fn check_opt_string_field(obj: &Map<String, Value>, key: &str) -> ShapeResult {
    if let Some(val) = obj.get(key) {
        if !val.is_null() && !val.is_string() {
            return Err("expected JSON string or null for optional enum field");
        }
    }
    Ok(())
}

fn require_object_field<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> ShapeResult<&'a Map<String, Value>> {
    obj.get(key)
        .and_then(Value::as_object)
        .ok_or("expected required JSON object field")
}

fn check_opt_object_field<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> ShapeResult<Option<&'a Map<String, Value>>> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_object()
        .map(Some)
        .ok_or("expected JSON object or null")
}

fn check_default_object_field<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> ShapeResult<Option<&'a Map<String, Value>>> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    val.as_object().map(Some).ok_or("expected JSON object")
}

fn check_array_of_objects_field<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> ShapeResult<Option<&'a [Value]>> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    let Some(items) = val.as_array() else {
        return Err("expected JSON array");
    };
    for item in items {
        if !item.is_object() {
            return Err("expected JSON object elements in array");
        }
    }
    Ok(Some(items.as_slice()))
}

fn validate_task_spec_shape(spec: &Map<String, Value>) -> ShapeResult {
    require_object_field(spec, "budget")?;
    check_string_field(spec, "locality")?;
    check_string_field(spec, "lease_scope")?;
    Ok(())
}

fn validate_journal_entry_shape(entry: &Map<String, Value>) -> ShapeResult {
    check_string_field(entry, "actor_role")?;
    if let Some(verdict) = check_opt_object_field(entry, "verdict")? {
        check_string_field(verdict, "outcome")?;
    }
    Ok(())
}

fn validate_memory_entry_shape(entry: &Map<String, Value>) -> ShapeResult {
    check_string_field(entry, "tier")?;
    check_string_field(entry, "decay_class")?;
    Ok(())
}

fn validate_capability_manifest_shape(cap: &Map<String, Value>) -> ShapeResult {
    check_string_field(cap, "scope")?;
    check_string_field(cap, "required_trust")?;
    Ok(())
}

fn validate_panel_nodes_shape(nodes: &[Value]) -> ShapeResult {
    let mut stack: Vec<&Value> = nodes.iter().collect();
    while let Some(node_val) = stack.pop() {
        let node = node_val
            .as_object()
            .ok_or("expected JSON object for StructuredPanelNode")?;
        if let Some(node_type) = node.get("node_type") {
            let Some(tag) = node_type.as_str() else {
                return Err("expected JSON string for StructuredPanelNode.node_type");
            };
            match tag {
                "card" => {
                    if let Some(children) = check_array_of_objects_field(node, "children")? {
                        stack.extend(children.iter());
                    }
                }
                "key_value" => {
                    check_array_of_objects_field(node, "items")?;
                }
                "form" => {
                    if let Some(fields) = check_array_of_objects_field(node, "fields")? {
                        for field in fields {
                            if let Some(fobj) = field.as_object() {
                                check_string_field(fobj, "field_type")?;
                            }
                        }
                    }
                }
                "action_button" => {
                    check_string_field(node, "style")?;
                }
                "markdown" | "table" => {}
                _ => {}
            }
        }
    }
    Ok(())
}

fn validate_agui_event_shape(event: &Map<String, Value>) -> ShapeResult {
    if let Some(event_type) = event.get("event_type") {
        let Some(tag) = event_type.as_str() else {
            return Err("expected JSON string for AgUiEvent.event_type");
        };
        match tag {
            "task_status_updated" => {
                check_string_field(event, "state")?;
            }
            "agent_action_logged" => {
                let entry = require_object_field(event, "entry")?;
                validate_journal_entry_shape(entry)?;
            }
            "verifier_verdict_emitted" => {
                let verdict = require_object_field(event, "verdict")?;
                check_string_field(verdict, "outcome")?;
            }
            "resource_snapshot_updated" => {
                require_object_field(event, "snapshot")?;
            }
            "structured_panel_rendered" => {
                let panel = require_object_field(event, "panel")?;
                if let Some(nodes) = check_array_of_objects_field(panel, "nodes")? {
                    validate_panel_nodes_shape(nodes)?;
                }
            }
            "approval_requested" => {
                check_string_field(event, "trust_level")?;
            }
            "t2_proposal_queued" => {
                let entry = require_object_field(event, "entry")?;
                validate_memory_entry_shape(entry)?;
            }
            "peer_quota_updated" => {
                let entry = require_object_field(event, "entry")?;
                check_string_field(entry, "state")?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_no_params_shape(params: Option<&Value>) -> ShapeResult {
    match params {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(map)) if map.is_empty() => Ok(()),
        Some(_) => Err("expected omitted, null, or empty object params"),
    }
}

/// Validates that JSON-RPC request `params` for `method` conform to strict object/string-enum
/// wire shapes (rejecting positional arrays for structs and map-encoded unit enums).
///
/// Accepts `None` and `Some(Value::Null)` on the 6 no-param/defaultable v0.9 methods (plus
/// `system.shutdown`) while preserving unknown additive `N-1` fields.
pub fn validate_method_params_shape(method: RpcMethod, params: Option<&Value>) -> ShapeResult {
    match method {
        RpcMethod::SystemHealth
        | RpcMethod::SystemVersion
        | RpcMethod::GovernorResume
        | RpcMethod::GovernorSnapshot
        | RpcMethod::CapabilityList => validate_no_params_shape(params),

        RpcMethod::SystemShutdown | RpcMethod::AgUiPollEvents => match params {
            None | Some(Value::Null) => Ok(()),
            Some(val) => {
                require_root_object(val)?;
                Ok(())
            }
        },

        RpcMethod::PolicyEvaluate => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            check_string_field(obj, "action_class")?;
            check_string_field(obj, "required_trust")?;
            let ctx = require_object_field(obj, "context")?;
            check_string_field(ctx, "egress_zone")?;
            check_string_field(ctx, "taint_level")?;
            check_opt_string_field(ctx, "sensitivity_class")?;
            Ok(())
        }
        RpcMethod::PolicyMintSubgrant => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            let req = require_object_field(obj, "request")?;
            check_string_field(req, "max_trust")?;
            require_object_field(req, "budget")?;
            Ok(())
        }
        RpcMethod::VaultResolveRef => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            check_string_field(obj, "requested_mode")?;
            check_opt_string_field(obj, "sensitivity_class")?;
            Ok(())
        }
        RpcMethod::TaskCreate => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            validate_task_spec_shape(obj)
        }
        RpcMethod::TaskAppendJournal => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            validate_journal_entry_shape(obj)
        }
        RpcMethod::TaskGetHandoff | RpcMethod::MemoryQueryPrompt | RpcMethod::MemoryConfirmT2 => {
            require_root_object(params.ok_or("missing required params object")?)?;
            Ok(())
        }
        RpcMethod::TaskAcquireLease => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            check_string_field(obj, "scope")?;
            Ok(())
        }
        RpcMethod::MemoryPut => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            validate_memory_entry_shape(obj)
        }
        RpcMethod::GovernorPauseAll | RpcMethod::MeshRevokePeer => {
            require_root_object(params.ok_or("missing required params object")?)?;
            Ok(())
        }
        RpcMethod::CapabilityInvoke => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            check_string_field(obj, "kind")?;
            Ok(())
        }
        RpcMethod::AgUiSubmitPanelAction => {
            let obj = require_root_object(params.ok_or("missing required params object")?)?;
            check_default_object_field(obj, "form_values")?;
            Ok(())
        }
    }
}

/// Validates that JSON-RPC response `result` for `method` conforms to strict object/string-enum
/// wire shapes (rejecting positional arrays for structs, map-encoded unit enums, and missing
/// `HandoffEnvelope.compaction`), validating nested `AgUiEvent`/`StructuredPanel`/`Card.children`
/// iteratively while preserving unknown additive `N-1` fields.
pub fn validate_method_result_shape(method: RpcMethod, result: &Value) -> ShapeResult {
    let obj = require_root_object(result)?;
    match method {
        RpcMethod::SystemHealth
        | RpcMethod::SystemVersion
        | RpcMethod::SystemShutdown
        | RpcMethod::TaskAppendJournal
        | RpcMethod::GovernorResume
        | RpcMethod::GovernorSnapshot
        | RpcMethod::CapabilityInvoke
        | RpcMethod::MeshRevokePeer
        | RpcMethod::AgUiSubmitPanelAction => Ok(()),

        RpcMethod::PolicyEvaluate => check_string_field(obj, "effect"),
        RpcMethod::PolicyMintSubgrant => {
            check_string_field(obj, "max_trust")?;
            require_object_field(obj, "budget")?;
            Ok(())
        }
        RpcMethod::VaultResolveRef => check_string_field(obj, "mode"),
        RpcMethod::TaskCreate => {
            check_string_field(obj, "state")?;
            let spec = require_object_field(obj, "spec")?;
            validate_task_spec_shape(spec)
        }
        RpcMethod::TaskGetHandoff => {
            require_object_field(obj, "compaction")?;
            Ok(())
        }
        RpcMethod::TaskAcquireLease => check_string_field(obj, "scope"),
        RpcMethod::MemoryPut => check_string_field(obj, "tier"),
        RpcMethod::MemoryQueryPrompt => {
            if let Some(entries) = check_array_of_objects_field(obj, "entries")? {
                for entry in entries {
                    if let Some(eobj) = entry.as_object() {
                        validate_memory_entry_shape(eobj)?;
                    }
                }
            }
            Ok(())
        }
        RpcMethod::MemoryConfirmT2 => validate_memory_entry_shape(obj),
        RpcMethod::GovernorPauseAll => check_string_field(obj, "phase_reached"),
        RpcMethod::CapabilityList => {
            if let Some(caps) = check_array_of_objects_field(obj, "capabilities")? {
                for cap in caps {
                    if let Some(cobj) = cap.as_object() {
                        validate_capability_manifest_shape(cobj)?;
                    }
                }
            }
            Ok(())
        }
        RpcMethod::AgUiPollEvents => {
            if let Some(events) = check_array_of_objects_field(obj, "events")? {
                for env_val in events {
                    if let Some(env) = env_val.as_object() {
                        let event = require_object_field(env, "event")?;
                        validate_agui_event_shape(event)?;
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn params_and_result_shape_validators_reject_arrays_and_map_enums() {
        // 6 no-param/defaultable methods + system.shutdown accept omitted, null, and {}
        for m in [
            RpcMethod::SystemHealth,
            RpcMethod::SystemVersion,
            RpcMethod::GovernorResume,
            RpcMethod::GovernorSnapshot,
            RpcMethod::CapabilityList,
            RpcMethod::AgUiPollEvents,
            RpcMethod::SystemShutdown,
        ] {
            assert!(validate_method_params_shape(m, None).is_ok());
            assert!(validate_method_params_shape(m, Some(&Value::Null)).is_ok());
            assert!(validate_method_params_shape(m, Some(&json!({}))).is_ok());
        }

        // Non-empty object / array rejected on strictly no-param methods
        assert!(
            validate_method_params_shape(RpcMethod::SystemHealth, Some(&json!({"a": 1}))).is_err()
        );
        assert!(validate_method_params_shape(RpcMethod::SystemHealth, Some(&json!([]))).is_err());

        // Positional array params rejected
        assert!(
            validate_method_params_shape(RpcMethod::MemoryQueryPrompt, Some(&json!(["", 10])))
                .is_err()
        );
        assert!(validate_method_params_shape(
            RpcMethod::MemoryQueryPrompt,
            Some(&json!({"query": ""}))
        )
        .is_ok());

        // Map-encoded unit enum rejected on params & result
        assert!(validate_method_params_shape(
            RpcMethod::VaultResolveRef,
            Some(&json!({"vault_ref": "vault://a/b", "requested_mode": {"reverse_proxy_oauth2": null}}))
        )
        .is_err());
        assert!(validate_method_result_shape(
            RpcMethod::PolicyEvaluate,
            &json!({"effect": {"allow": null}, "reason_code": "OK", "explanation": "ok"})
        )
        .is_err());

        // HandoffEnvelope.compaction is strictly required as an object
        assert!(validate_method_result_shape(
            RpcMethod::TaskGetHandoff,
            &json!({"task_id": "t1", "from_cycle": 0, "to_cycle": 1, "fencing_epoch": 1})
        )
        .is_err());
        assert!(validate_method_result_shape(
            RpcMethod::TaskGetHandoff,
            &json!({"task_id": "t1", "compaction": null})
        )
        .is_err());
        assert!(validate_method_result_shape(
            RpcMethod::TaskGetHandoff,
            &json!({"task_id": "t1", "compaction": {"original_tokens": 1, "compacted_tokens": 1, "preserved_requirements_count": 0}, "future_x": true})
        )
        .is_ok());

        // Nested AgUiEvent + deep Card.children validated iteratively without stack overflow
        let mut deep_node = json!({"node_type": "action_button", "action_id": "a", "label": "b", "style": {"danger": null}});
        for _ in 0..80 {
            deep_node = json!({"node_type": "card", "title": "c", "children": [deep_node]});
        }
        let bad_poll = json!({
            "events": [{
                "seq": 1,
                "timestamp_ms": 1,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {"panel_id": "p", "title": "t", "nodes": [deep_node]}
                }
            }],
            "next_seq": 2
        });
        assert!(validate_method_result_shape(RpcMethod::AgUiPollEvents, &bad_poll).is_err());

        // N-1 additive unknown fields on result pass
        let ok_eval =
            json!({"effect": "allow", "reason_code": "OK", "explanation": "ok", "future_audit": 1});
        assert!(validate_method_result_shape(RpcMethod::PolicyEvaluate, &ok_eval).is_ok());
    }
}
