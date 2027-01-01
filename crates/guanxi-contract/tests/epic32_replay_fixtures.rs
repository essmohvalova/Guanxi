//! Integration tests validating Epic #32 JSON fixtures against `#97` replay DTOs.
//!
//! Confirms wire-envelope compatibility with `guanxi_contract::rpc::replay` without claiming
//! that proposed `#35` methods are already part of the frozen 21-variant `RpcMethod` enum or
//! the minimal `#97` allowlist (`task.create`, `task.append_journal`).

use guanxi_contract::parse_json_unique;
use guanxi_contract::rpc::{
    canonicalize_replay_request_payload, validate_operation_get_receipt_params_shape,
    validate_operation_get_receipt_result_shape, validate_receipt_error_object, DeliveryState,
    GetOperationReceiptRequest, IdempotentRpcRequest, OperationKey, OperationReceipt,
    OperationReceiptState, ReplayValidationError, RpcErrorCode, RpcErrorObject, RpcMethod,
    RpcRequest, RpcResponse, VersionCapabilitiesResponse, MAX_OPERATION_KEY_LEN,
    MIN_OPERATION_KEY_LEN, OPERATION_GET_RECEIPT_METHOD, REPLAY_MINIMAL_MUTATING_METHODS,
    RPC_REPLAY_V1_CAPABILITY,
};
use serde_json::{json, Value};

const LIFECYCLE_RAW: &str = include_str!("../../../fixtures/epic32/sessions_lifecycle.json");
const INBOX_RAW: &str = include_str!("../../../fixtures/epic32/sessions_inbox.json");
const BATCH_RAW: &str = include_str!("../../../fixtures/epic32/sessions_batch.json");
const OWNERSHIP_RAW: &str =
    include_str!("../../../fixtures/epic32/ownership_rpc_and_lifecycle.json");

fn capabilities_response(caps: &[&str]) -> VersionCapabilitiesResponse {
    VersionCapabilitiesResponse {
        crate_version: "0.9.0".to_owned(),
        contract_version: "0.9.0".to_owned(),
        schema_namespace: "guanxi.v1".to_owned(),
        ports: Vec::new(),
        capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
    }
}

fn assert_valid_proposed_mutating_envelope(
    label: &str,
    raw_req: &Value,
    caps_with_replay: &VersionCapabilitiesResponse,
) -> IdempotentRpcRequest {
    let req: IdempotentRpcRequest = serde_json::from_value(raw_req.clone())
        .unwrap_or_else(|e| panic!("{label}: failed to parse IdempotentRpcRequest: {e}"));
    req.validate()
        .unwrap_or_else(|e| panic!("{label}: IdempotentRpcRequest::validate failed: {e}"));
    assert!(!req.is_notification(), "{label}: must carry request id");

    let op_key = req
        .operation_key
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: missing top-level operation_key"));
    let key_len = op_key.as_str().len();
    assert!(
        (MIN_OPERATION_KEY_LEN..=MAX_OPERATION_KEY_LEN).contains(&key_len),
        "{label}: operation_key length {key_len} outside 22..=128"
    );
    assert_eq!(
        req.params_schema_version,
        Some(1),
        "{label}: expected top-level params_schema_version=1"
    );

    let params = req
        .params
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: expected params object"));
    if let Some(params_obj) = params.as_object() {
        assert!(
            !params_obj.contains_key("operation_key"),
            "{label}: operation_key must stay at top level, not inside params"
        );
        assert!(
            !params_obj.contains_key("params_schema_version"),
            "{label}: params_schema_version must stay at top level, not inside params"
        );
    }

    canonicalize_replay_request_payload(&req.method, 1, params)
        .unwrap_or_else(|e| panic!("{label}: canonicalization failed: {e}"));

    // Proposed #35 methods are NOT yet in the frozen 21-variant RpcMethod enum or #97 allowlist.
    assert!(
        req.method.parse::<RpcMethod>().is_err(),
        "{label}: future method {} unexpectedly in frozen v0.9 RpcMethod",
        req.method
    );
    assert!(
        !caps_with_replay.allows_idempotent_replay_send(&req.method, true),
        "{label}: future method {} must not pass minimal #97 allowlist yet",
        req.method
    );

    // Reverse N-1: legacy RpcRequest ignores unknown top-level replay fields cleanly.
    let legacy: RpcRequest = serde_json::from_value(raw_req.clone())
        .unwrap_or_else(|e| panic!("{label}: legacy RpcRequest parse failed: {e}"));
    legacy
        .validate()
        .unwrap_or_else(|e| panic!("{label}: legacy RpcRequest validate failed: {e}"));
    assert_eq!(legacy.method, req.method, "{label}: method mismatch");
    let legacy_json = serde_json::to_value(&legacy).unwrap();
    assert!(legacy_json.get("operation_key").is_none());
    assert!(legacy_json.get("params_schema_version").is_none());

    req
}

#[test]
fn all_32_mutating_epic32_requests_match_replay_envelope_contract() {
    let caps_with_replay = capabilities_response(&[RPC_REPLAY_V1_CAPABILITY]);
    let lifecycle = parse_json_unique(LIFECYCLE_RAW).expect("valid unique lifecycle JSON");
    let inbox = parse_json_unique(INBOX_RAW).expect("valid unique inbox JSON");
    let batch = parse_json_unique(BATCH_RAW).expect("valid unique batch JSON");
    let ownership = parse_json_unique(OWNERSHIP_RAW).expect("valid unique ownership JSON");

    let mut mutating_count = 0usize;
    let mut receipt_req_seen = false;

    for (fixture_name, doc) in [
        ("sessions_lifecycle.json", &lifecycle),
        ("sessions_inbox.json", &inbox),
        ("sessions_batch.json", &batch),
    ] {
        let examples = doc["rpc_examples"]
            .as_object()
            .expect("rpc_examples must be an object");
        for (method_name, block) in examples {
            let block_obj = block.as_object().expect("method example must be object");
            for (field_name, req_val) in block_obj {
                if field_name != "request" && !field_name.ends_with("_request") {
                    continue;
                }
                let label = format!("{fixture_name}:{method_name}.{field_name}");
                let obj = req_val.as_object().expect("request must be an object");
                if method_name == OPERATION_GET_RECEIPT_METHOD {
                    assert!(
                        !obj.contains_key("operation_key"),
                        "{label}: operation.get_receipt must not put operation_key at top level"
                    );
                    assert!(
                        !obj.contains_key("params_schema_version"),
                        "{label}: operation.get_receipt must not carry params_schema_version"
                    );
                    let parsed: IdempotentRpcRequest =
                        serde_json::from_value(req_val.clone()).unwrap();
                    parsed.validate().unwrap();
                    assert_eq!(parsed.method, OPERATION_GET_RECEIPT_METHOD);
                    assert!(parsed.operation_key.is_none());
                    assert!(parsed.params_schema_version.is_none());
                    let params_ref = parsed.params.as_ref();
                    assert!(validate_operation_get_receipt_params_shape(params_ref).is_ok());
                    let inner: GetOperationReceiptRequest =
                        serde_json::from_value(parsed.params.unwrap()).unwrap();
                    inner.validate().unwrap();
                    assert_eq!(inner.method, "inbox.decide");
                    assert_eq!(
                        inner.operation_key.as_str(),
                        inbox["rpc_examples"]["inbox.decide"]["request"]["operation_key"]
                            .as_str()
                            .unwrap()
                    );
                    let receipt_allowed = caps_with_replay
                        .allows_idempotent_replay_send(OPERATION_GET_RECEIPT_METHOD, true);
                    assert!(!receipt_allowed);
                    receipt_req_seen = true;
                } else if obj.contains_key("operation_key")
                    || obj.contains_key("params_schema_version")
                {
                    assert_valid_proposed_mutating_envelope(&label, req_val, &caps_with_replay);
                    mutating_count += 1;
                } else {
                    let ro: RpcRequest = serde_json::from_value(req_val.clone())
                        .unwrap_or_else(|e| panic!("{label}: read-only parse failed: {e}"));
                    ro.validate().unwrap();
                    if let Some(params_obj) = ro.params.as_ref().and_then(Value::as_object) {
                        assert!(
                            !params_obj.contains_key("operation_key"),
                            "{label}: unexpected operation_key inside params"
                        );
                        assert!(
                            !params_obj.contains_key("params_schema_version"),
                            "{label}: unexpected params_schema_version inside params"
                        );
                    }
                }
            }
        }
    }

    assert!(receipt_req_seen, "missing operation.get_receipt example");
    assert_eq!(
        mutating_count, 30,
        "expected 23 lifecycle + 2 inbox + 5 batch mutating requests"
    );

    let scenarios = ownership["rpc_scenarios"]
        .as_array()
        .expect("rpc_scenarios must be an array");
    let mut ownership_mutating = 0usize;
    for scn in scenarios {
        let sid = scn["scenario_id"].as_str().expect("scenario_id string");
        let raw_req = &scn["request"];
        let raw_resp = &scn["response"];
        let req_obj = raw_req.as_object().expect("request object");
        let label = format!("ownership_rpc_and_lifecycle.json:{sid}");

        let parsed_resp: RpcResponse = serde_json::from_value(raw_resp.clone())
            .unwrap_or_else(|e| panic!("{label}: response failed strict XOR RpcResponse: {e}"));

        let parsed_req = if req_obj.contains_key("operation_key")
            || req_obj.contains_key("params_schema_version")
        {
            ownership_mutating += 1;
            assert_valid_proposed_mutating_envelope(&label, raw_req, &caps_with_replay)
        } else {
            let compat: IdempotentRpcRequest = serde_json::from_value(raw_req.clone())
                .unwrap_or_else(|e| panic!("{label}: compat IdempotentRpcRequest parse: {e}"));
            compat.validate().unwrap();
            assert!(compat.operation_key.is_none(), "{label}: unexpected op key");
            assert!(
                compat.params_schema_version.is_none(),
                "{label}: unexpected params_schema_version"
            );
            compat
        };

        let resp_id = match parsed_resp {
            RpcResponse::Ok(ok) => ok.id,
            RpcResponse::Err(err) => err.id,
        };
        assert_eq!(resp_id, parsed_req.response_id(), "{label}: id echo");
    }

    assert_eq!(
        ownership_mutating, 2,
        "expected scn-11 and scn-12 mutating replay requests"
    );
    assert_eq!(mutating_count + ownership_mutating, 32);

    // Confirm #97 minimal allowlist remains strictly task.create and task.append_journal.
    let caps_without_replay = capabilities_response(&[]);
    for allowed in REPLAY_MINIMAL_MUTATING_METHODS {
        assert!(caps_with_replay.allows_idempotent_replay_send(allowed, true));
        assert!(!caps_without_replay.allows_idempotent_replay_send(allowed, true));
        assert!(allowed.parse::<RpcMethod>().is_ok());
    }
}

#[test]
fn inbox_receipt_examples_and_projection_separation_validate_with_97_dtos() {
    let inbox = parse_json_unique(INBOX_RAW).expect("valid unique inbox JSON");
    let receipts = inbox["operation_receipt_examples"]
        .as_object()
        .expect("operation_receipt_examples must be an object");

    const RECEIPT_FIELDS: &[&str] = &[
        "receipt_state",
        "delivery_state",
        "replayed",
        "result",
        "approval_id",
        "approval_status",
        "lease_still_current",
    ];
    for (ok_key, expected_delivery, expected_result) in [
        (
            "committed_result",
            Some(DeliveryState::NotSent),
            json!({
                "item_id": "inb-act-01",
                "decision_state": "approved",
                "execution_state": "not_started"
            }),
        ),
        (
            "committed_expired_error_result",
            None,
            json!({
                "item_id": "inb-tofu-01",
                "version": 1,
                "decision_state": "expired",
                "error": {"code": -32003, "message": "expired", "reason": "expired"}
            }),
        ),
    ] {
        let resp: RpcResponse = serde_json::from_value(receipts[ok_key].clone()).unwrap();
        let RpcResponse::Ok(ok_resp) = resp else {
            panic!("{ok_key}: expected RpcResponse::Ok");
        };
        let raw_result = ok_resp.result;
        let result_obj = raw_result
            .as_object()
            .expect("receipt result must be an object");
        for key in result_obj.keys() {
            assert!(
                RECEIPT_FIELDS.contains(&key.as_str()),
                "{ok_key}: unexpected top-level OperationReceipt key `{key}`"
            );
        }
        assert!(
            validate_operation_get_receipt_result_shape(&raw_result).is_ok(),
            "{ok_key}: failed receipt result shape validation"
        );
        let parsed: OperationReceipt = serde_json::from_value(raw_result.clone()).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.receipt_state, OperationReceiptState::Committed);
        assert_eq!(parsed.delivery_state, expected_delivery);
        assert!(parsed.replayed);
        assert_eq!(parsed.result.as_ref(), Some(&expected_result));
        assert_eq!(
            serde_json::to_value(&parsed).unwrap(),
            raw_result,
            "{ok_key}: lossless JSON roundtrip"
        );
        assert!(!parsed.allows_safe_retry());
        assert!(parsed.fits_frame_budget(ok_resp.id.as_ref()));
    }

    for (err_key, expected_code) in [
        ("foreign_profile_error", RpcErrorCode::NOT_FOUND),
        ("revoked_own_profile_error", RpcErrorCode::POLICY_DENIED),
        (
            "v0_9_method_not_found_error",
            RpcErrorCode::METHOD_NOT_FOUND,
        ),
        (
            "conflict_error_proposed_35",
            RpcErrorCode::IDEMPOTENCY_CONFLICT,
        ),
    ] {
        let resp: RpcResponse = serde_json::from_value(receipts[err_key].clone()).unwrap();
        let RpcResponse::Err(err_resp) = resp else {
            panic!("{err_key}: expected RpcResponse::Err");
        };
        assert_eq!(err_resp.error.code, expected_code, "{err_key}: code");
        assert!(
            validate_receipt_error_object(&err_resp.error).is_ok(),
            "{err_key}: failed validate_receipt_error_object"
        );
    }

    // Projection poll method is separate from v0.9 local agui.poll_events.
    let proj = &inbox["agui_poll_negotiation_examples"]["projection_poll_examples"];
    let proj_method = proj["method"].as_str().unwrap();
    assert_eq!(proj_method, "agui.poll_projection_events");
    assert!(proj_method.parse::<RpcMethod>().is_err());
    let proj_req: RpcRequest = serde_json::from_value(proj["request"].clone()).unwrap();
    proj_req.validate().unwrap();
    assert_eq!(proj_req.method, proj_method);
    for err_case in ["since_seq_zero_rejected", "foreign_or_stale_cursor_error"] {
        let err_obj: RpcErrorObject =
            serde_json::from_value(proj[err_case]["error"].clone()).unwrap();
        assert_eq!(err_obj.code, RpcErrorCode::POLICY_DENIED, "{err_case}");
    }
}

#[test]
fn replay_envelope_negative_guards_and_business_param_collision() {
    let batch = parse_json_unique(BATCH_RAW).expect("valid unique batch JSON");
    let valid_val = &batch["rpc_examples"]["session.batch_apply"]["request"];

    // Missing params_schema_version with operation_key -> rejected.
    let mut no_ver = valid_val.clone();
    no_ver
        .as_object_mut()
        .unwrap()
        .remove("params_schema_version");
    let parsed_no_ver: IdempotentRpcRequest = serde_json::from_value(no_ver).unwrap();
    assert_eq!(
        parsed_no_ver.validate(),
        Err(ReplayValidationError::InvalidParamsSchemaVersion)
    );

    // Orphaned params_schema_version without operation_key -> rejected.
    let mut no_key = valid_val.clone();
    no_key.as_object_mut().unwrap().remove("operation_key");
    let parsed_no_key: IdempotentRpcRequest = serde_json::from_value(no_key).unwrap();
    assert_eq!(
        parsed_no_key.validate(),
        Err(ReplayValidationError::InvalidParamsSchemaVersion)
    );

    // Notification (missing id) carrying operation_key -> rejected.
    let mut notif = valid_val.clone();
    notif.as_object_mut().unwrap().remove("id");
    let parsed_notif: IdempotentRpcRequest = serde_json::from_value(notif).unwrap();
    assert_eq!(
        parsed_notif.validate(),
        Err(ReplayValidationError::NotificationNotAllowedForReplay)
    );

    // Invalid key length (21 bytes), disallowed char ':', and schema_version 0.
    assert!(OperationKey::parse(&"k".repeat(MIN_OPERATION_KEY_LEN - 1)).is_err());
    assert!(OperationKey::parse("example:s1-wire-op-bad-01").is_err());
    let mut zero_ver = valid_val.clone();
    zero_ver["params_schema_version"] = json!(0);
    assert!(serde_json::from_value::<IdempotentRpcRequest>(zero_ver).is_err());

    // Duplicate operation_key in raw JSON is rejected.
    let dup_raw = r#"{
        "jsonrpc":"2.0",
        "id":1,
        "method":"inbox.decide",
        "params":{"item_id":"inb-act-01"},
        "operation_key":"example-s1-wire-op-decide-act-01",
        "operation_key":"example-s1-wire-op-decide-act-01",
        "params_schema_version":1
    }"#;
    assert!(serde_json::from_str::<IdempotentRpcRequest>(dup_raw).is_err());

    // Business fields inside params sharing transport key names stay inside canonical digest.
    let p1 = json!({"item_id": "x", "id": 1, "attempt": 1, "connection_seq": 1});
    let p2 = json!({"item_id": "x", "id": 2, "attempt": 1, "connection_seq": 1});
    let p3 = json!({"item_id": "x", "id": 1, "attempt": 2, "connection_seq": 1});
    let c1 = canonicalize_replay_request_payload("inbox.decide", 1, &p1).unwrap();
    let c2 = canonicalize_replay_request_payload("inbox.decide", 1, &p2).unwrap();
    let c3 = canonicalize_replay_request_payload("inbox.decide", 1, &p3).unwrap();
    assert_ne!(c1, c2);
    assert_ne!(c1, c3);
    assert_ne!(
        c1,
        canonicalize_replay_request_payload("inbox.ack_notice", 1, &p1).unwrap()
    );
    assert_ne!(
        c1,
        canonicalize_replay_request_payload("inbox.decide", 2, &p1).unwrap()
    );

    // Non-committed receipts forbid replayed: true and result.
    for bad_state in [
        "rejected_pre_commit",
        "in_progress",
        "expired_ttl",
        "storage_unavailable",
    ] {
        let bad_replayed = json!({"receipt_state": bad_state, "replayed": true});
        assert!(validate_operation_get_receipt_result_shape(&bad_replayed).is_err());
        let parsed: OperationReceipt = serde_json::from_value(bad_replayed).unwrap();
        assert_eq!(
            parsed.validate(),
            Err(ReplayValidationError::ReplayedWithoutCommit)
        );
        let bad_result = json!({"receipt_state": bad_state, "result": {"ok": true}});
        assert!(validate_operation_get_receipt_result_shape(&bad_result).is_err());
    }

    // POLICY_DENIED must never expose receipt_state.
    let leak_err = RpcErrorObject {
        code: RpcErrorCode::POLICY_DENIED,
        message: "policy denied".to_owned(),
        data: Some(json!({"receipt_state": "committed"})),
    };
    assert_eq!(
        validate_receipt_error_object(&leak_err),
        Err(ReplayValidationError::UnexpectedReceiptStateLeak)
    );
}

const PER_METHOD_REPLAY_PREFIX: &str = "rpc_replay_v1:";

fn allows_proposed_35_replay_send(
    caps: &VersionCapabilitiesResponse,
    method: &str,
    client_opt_in: bool,
) -> bool {
    if !client_opt_in || method.is_empty() || method == OPERATION_GET_RECEIPT_METHOD {
        return false;
    }
    if !caps.supports_rpc_replay_v1() {
        return false;
    }
    if REPLAY_MINIMAL_MUTATING_METHODS.contains(&method) {
        return true;
    }
    let per_method_cap = format!("{PER_METHOD_REPLAY_PREFIX}{method}");
    caps.capabilities
        .iter()
        .any(|cap| cap.as_str() == per_method_cap.as_str())
}

#[test]
fn inbox_decide_requires_per_method_opt_in_and_reconciles_after_disconnect() {
    let inbox = parse_json_unique(INBOX_RAW).expect("valid unique inbox JSON");
    let replay_cases = &inbox["operation_key_replay_cases"];

    assert_eq!(
        replay_cases["required_capability_flag"].as_str(),
        Some(RPC_REPLAY_V1_CAPABILITY)
    );
    assert_eq!(
        replay_cases["per_method_capability_prefix"].as_str(),
        Some(PER_METHOD_REPLAY_PREFIX)
    );
    assert_eq!(
        replay_cases["minimal_issue_97_methods"],
        json!(REPLAY_MINIMAL_MUTATING_METHODS)
    );
    assert_eq!(
        replay_cases["inbox_decide_required_capabilities"],
        json!([RPC_REPLAY_V1_CAPABILITY, "rpc_replay_v1:inbox.decide"])
    );

    let caps_empty = capabilities_response(&[]);
    let caps_minimal = capabilities_response(&[RPC_REPLAY_V1_CAPABILITY]);
    let caps_per_method_only = capabilities_response(&["rpc_replay_v1:inbox.decide"]);
    let caps_near_miss =
        capabilities_response(&[RPC_REPLAY_V1_CAPABILITY, "rpc_replay_v1:inbox.decide_extra"]);
    let caps_receipt_opt_in = capabilities_response(&[
        RPC_REPLAY_V1_CAPABILITY,
        "rpc_replay_v1:operation.get_receipt",
    ]);
    let caps_proposed_35 =
        capabilities_response(&[RPC_REPLAY_V1_CAPABILITY, "rpc_replay_v1:inbox.decide"]);

    // Empty capabilities block every mutating replay send.
    for method in ["task.create", "task.append_journal", "inbox.decide"] {
        assert!(!caps_empty.allows_idempotent_replay_send(method, true));
        assert!(!allows_proposed_35_replay_send(&caps_empty, method, true));
    }

    // Minimal #97 flag alone allows only task.create and task.append_journal.
    for method in REPLAY_MINIMAL_MUTATING_METHODS {
        assert!(caps_minimal.allows_idempotent_replay_send(method, true));
        assert!(allows_proposed_35_replay_send(&caps_minimal, method, true));
    }
    for method in [
        "inbox.decide",
        "inbox.ack_notice",
        OPERATION_GET_RECEIPT_METHOD,
    ] {
        assert!(!caps_minimal.allows_idempotent_replay_send(method, true));
        assert!(!allows_proposed_35_replay_send(&caps_minimal, method, true));
    }

    // Missing base flag, near-miss names, and read-only receipt opt-in stay denied.
    assert!(!allows_proposed_35_replay_send(
        &caps_per_method_only,
        "inbox.decide",
        true
    ));
    assert!(!allows_proposed_35_replay_send(
        &caps_near_miss,
        "inbox.decide",
        true
    ));
    assert!(!allows_proposed_35_replay_send(
        &caps_receipt_opt_in,
        OPERATION_GET_RECEIPT_METHOD,
        true
    ));
    assert!(!allows_proposed_35_replay_send(&caps_proposed_35, "", true));

    // Frozen #97 gate still denies inbox.decide even with rpc_replay_v1:inbox.decide.
    assert!(!caps_proposed_35.allows_idempotent_replay_send("inbox.decide", true));
    // Proposed #35 per-method gate allows only inbox.decide when client opts in.
    assert!(allows_proposed_35_replay_send(
        &caps_proposed_35,
        "inbox.decide",
        true
    ));
    assert!(!allows_proposed_35_replay_send(
        &caps_proposed_35,
        "inbox.decide",
        false
    ));
    assert!(!allows_proposed_35_replay_send(
        &caps_proposed_35,
        "inbox.ack_notice",
        true
    ));
    assert!(!allows_proposed_35_replay_send(
        &caps_proposed_35,
        OPERATION_GET_RECEIPT_METHOD,
        true
    ));

    // Negative old-mode fixture check: bare -32602, no fallback, no second effect.
    let old_mode = &replay_cases["old_mode_inbox_decide_rejection"];
    assert_eq!(
        old_mode["advertised_capabilities"],
        json!([RPC_REPLAY_V1_CAPABILITY])
    );
    assert_eq!(old_mode["method"].as_str(), Some("inbox.decide"));
    assert_eq!(
        old_mode["client_may_send_keyed_retry"].as_bool(),
        Some(false)
    );
    assert_eq!(
        old_mode["fallback_to_no_key_allowed"].as_bool(),
        Some(false)
    );
    assert_eq!(
        old_mode["client_local_state_after_disconnect"].as_str(),
        Some("outcome_unknown")
    );
    assert_eq!(old_mode["max_effects"].as_u64(), Some(1));
    let server_err: RpcErrorObject =
        serde_json::from_value(old_mode["server_error_on_keyed_send"].clone())
            .expect("valid bare INVALID_PARAMS error");
    assert_eq!(server_err.code, RpcErrorCode::INVALID_PARAMS);
    assert!(server_err.data.is_none());

    let mut effects = 0u64;
    // Initial inbox.decide commits locally before transport drops the response.
    effects += 1;
    let handle_keyed_retry = |caps: &VersionCapabilitiesResponse| -> Result<u64, &RpcErrorObject> {
        if !allows_proposed_35_replay_send(caps, "inbox.decide", true) {
            return Err(&server_err);
        }
        Ok(effects)
    };
    let rejected = handle_keyed_retry(&caps_minimal).expect_err("minimal mode must reject");
    assert_eq!(rejected.code, RpcErrorCode::INVALID_PARAMS);
    assert!(rejected.data.is_none());
    assert_eq!(effects, 1);
    assert_eq!(handle_keyed_retry(&caps_proposed_35), Ok(1));
    assert_eq!(effects, 1);

    // Positive #35 fixture check: opt-in envelope + operation.get_receipt reconciliation.
    let opt_in = &replay_cases["proposed_35_inbox_decide_opt_in_example"];
    assert_eq!(
        opt_in["advertised_capabilities"],
        json!([RPC_REPLAY_V1_CAPABILITY, "rpc_replay_v1:inbox.decide"])
    );
    assert_eq!(opt_in["method"].as_str(), Some("inbox.decide"));
    assert_eq!(opt_in["disconnect_after_commit"].as_bool(), Some(true));
    assert_eq!(
        opt_in["reconcile_method"].as_str(),
        Some(OPERATION_GET_RECEIPT_METHOD)
    );
    assert_eq!(opt_in["replay_allowed_after_opt_in"].as_bool(), Some(true));
    assert_eq!(opt_in["max_effects"].as_u64(), Some(1));

    let decide_req: IdempotentRpcRequest =
        serde_json::from_value(inbox["rpc_examples"]["inbox.decide"]["request"].clone()).unwrap();
    decide_req.validate().unwrap();
    let decide_key = decide_req.operation_key.as_ref().unwrap().as_str();
    assert_eq!(opt_in["operation_key"].as_str(), Some(decide_key));

    let reconcile_req: IdempotentRpcRequest =
        serde_json::from_value(inbox["rpc_examples"]["operation.get_receipt"]["request"].clone())
            .unwrap();
    reconcile_req.validate().unwrap();
    assert_eq!(reconcile_req.method, OPERATION_GET_RECEIPT_METHOD);
    assert_eq!(
        reconcile_req
            .response_id()
            .as_ref()
            .and_then(|id| serde_json::to_value(id).ok()),
        Some(opt_in["reconcile_request_id"].clone())
    );
    let reconcile_params: GetOperationReceiptRequest =
        serde_json::from_value(reconcile_req.params.unwrap()).unwrap();
    reconcile_params.validate().unwrap();
    assert_eq!(reconcile_params.method, "inbox.decide");
    assert_eq!(reconcile_params.operation_key.as_str(), decide_key);

    let receipt_resp: RpcResponse =
        serde_json::from_value(inbox["operation_receipt_examples"]["committed_result"].clone())
            .unwrap();
    let RpcResponse::Ok(ok_resp) = receipt_resp else {
        panic!("committed_result must be RpcResponse::Ok");
    };
    assert_eq!(
        ok_resp
            .id
            .as_ref()
            .and_then(|id| serde_json::to_value(id).ok()),
        Some(opt_in["reconcile_request_id"].clone())
    );
    let raw_result = ok_resp.result;
    assert!(validate_operation_get_receipt_result_shape(&raw_result).is_ok());
    let receipt: OperationReceipt = serde_json::from_value(raw_result).unwrap();
    receipt.validate().unwrap();
    assert_eq!(receipt.receipt_state, OperationReceiptState::Committed);
    assert_eq!(receipt.delivery_state, Some(DeliveryState::NotSent));
    assert!(receipt.replayed);
    assert_eq!(
        opt_in["reconcile_receipt_state"].as_str(),
        Some("committed")
    );
    assert_eq!(
        opt_in["reconcile_delivery_state"].as_str(),
        Some("not_sent")
    );
    assert_eq!(opt_in["reconcile_replayed"].as_bool(), Some(true));
    let inner = receipt
        .result
        .expect("committed receipt must include result");
    assert_eq!(
        inner["decision_state"].as_str(),
        opt_in["reconcile_decision_state"].as_str()
    );
    assert_eq!(
        inner["execution_state"].as_str(),
        opt_in["reconcile_execution_state"].as_str()
    );
}
