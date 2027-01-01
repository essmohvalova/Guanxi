//! Cross-language parity integration test between Rust `canonicalize_replay_request_payload`
//! (`#97` minimum in `crates/guanxi-contract/src/rpc/replay.rs`) and the shared fixture
//! `fixtures/epic32/replay_canonical_vectors.json` verified by `scripts/tests/test_replay.py`.

use std::fs;
use std::path::Path;

use guanxi_contract::rpc::{
    canonicalize_replay_request_payload, validate_receipt_error_object, AbsentReceiptErrorData,
    AbsentReceiptState, OperationReceipt, OperationReceiptState, ReplayValidationError,
    RpcErrorCode, RpcErrorObject, MAX_REPLAY_CANONICAL_DEPTH,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct CanonicalVectorsFixture {
    parity_vectors: Vec<ParityVector>,
    future_only_default_vectors: Vec<FutureOnlyDefaultVector>,
    rejected_vectors: Vec<RejectedVector>,
    known_fractional_float_divergences: Vec<FractionalDivergenceVector>,
}

#[derive(Debug, Deserialize)]
struct ParityVector {
    id: String,
    method: String,
    params_schema_version: u32,
    raw_params_json: String,
    expected_canonical_json: String,
}

#[derive(Debug, Deserialize)]
struct FutureOnlyDefaultVector {
    id: String,
    method: String,
    params_schema_version: u32,
    raw_params_json: String,
    expected_rust_issue_97_json: String,
    expected_python_future_model_json: String,
}

#[derive(Debug, Deserialize)]
struct RejectedVector {
    id: String,
    method: String,
    params_schema_version: u32,
    raw_params_json: String,
    expected_rust_error: String,
}

#[derive(Debug, Deserialize)]
struct FractionalDivergenceVector {
    id: String,
    method: String,
    params_schema_version: u32,
    raw_params_json: String,
    python_canonical_json: String,
    expected_numeric_value: f64,
}

fn load_vectors() -> CanonicalVectorsFixture {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/epic32/replay_canonical_vectors.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let _: Value = guanxi_contract::parse_json_unique(&raw)
        .unwrap_or_else(|e| panic!("fixture {} must have unique JSON keys: {e}", path.display()));
    serde_json::from_str(&raw).expect("parse replay_canonical_vectors.json")
}

#[test]
fn shared_canonical_vectors_match_rust_issue_97_and_record_future_only_diff() {
    let fixture = load_vectors();
    assert!(!fixture.parity_vectors.is_empty());
    assert!(!fixture.future_only_default_vectors.is_empty());
    assert!(!fixture.rejected_vectors.is_empty());
    assert!(!fixture.known_fractional_float_divergences.is_empty());

    for vec in &fixture.parity_vectors {
        let params: Value = serde_json::from_str(&vec.raw_params_json)
            .unwrap_or_else(|e| panic!("invalid raw_params_json in `{}`: {e}", vec.id));
        let actual =
            canonicalize_replay_request_payload(&vec.method, vec.params_schema_version, &params)
                .unwrap_or_else(|e| panic!("unexpected error for parity vector `{}`: {e}", vec.id));
        assert_eq!(
            actual, vec.expected_canonical_json,
            "canonical JSON mismatch for parity vector `{}`",
            vec.id
        );
        assert!(
            guanxi_contract::parse_json_unique(&actual).is_ok(),
            "canonical JSON for `{}` must parse with unique keys",
            vec.id
        );
    }

    for vec in &fixture.future_only_default_vectors {
        let params: Value = serde_json::from_str(&vec.raw_params_json)
            .unwrap_or_else(|e| panic!("invalid raw_params_json in `{}`: {e}", vec.id));
        let actual =
            canonicalize_replay_request_payload(&vec.method, vec.params_schema_version, &params)
                .unwrap_or_else(|e| panic!("unexpected error for future vector `{}`: {e}", vec.id));
        assert_eq!(
            actual, vec.expected_rust_issue_97_json,
            "Rust #97 output mismatch for future-only vector `{}`",
            vec.id
        );
        assert_ne!(
            actual, vec.expected_python_future_model_json,
            "future-only vector `{}` must explicitly differ from #97 minimum",
            vec.id
        );
    }

    for vec in &fixture.rejected_vectors {
        let params: Value = serde_json::from_str(&vec.raw_params_json)
            .unwrap_or_else(|e| panic!("invalid raw_params_json in `{}`: {e}", vec.id));
        let err = match canonicalize_replay_request_payload(
            &vec.method,
            vec.params_schema_version,
            &params,
        ) {
            Ok(out) => panic!("expected rejection for vector `{}` but got `{out}`", vec.id),
            Err(err) => err,
        };
        let expected = match vec.expected_rust_error.as_str() {
            "UnsafeInteger" => ReplayValidationError::UnsafeInteger,
            "NonFiniteNumber" => ReplayValidationError::NonFiniteNumber,
            "InvalidParamsSchemaVersion" => ReplayValidationError::InvalidParamsSchemaVersion,
            "InvalidMethod" => ReplayValidationError::InvalidMethod,
            "InvalidParamsType" => ReplayValidationError::InvalidParamsType,
            "CanonicalDepthExceeded" => ReplayValidationError::CanonicalDepthExceeded,
            other => panic!("unhandled expected_rust_error `{other}` in `{}`", vec.id),
        };
        assert_eq!(err, expected, "wrong error variant for `{}`", vec.id);
    }

    for vec in &fixture.known_fractional_float_divergences {
        let params: Value = serde_json::from_str(&vec.raw_params_json)
            .unwrap_or_else(|e| panic!("invalid raw_params_json in `{}`: {e}", vec.id));
        let actual =
            canonicalize_replay_request_payload(&vec.method, vec.params_schema_version, &params)
                .unwrap_or_else(|e| {
                    panic!("unexpected error for divergence vector `{}`: {e}", vec.id)
                });
        assert_ne!(
            actual, vec.python_canonical_json,
            "expected documented notation divergence for `{}`",
            vec.id
        );
        let parsed: Value =
            guanxi_contract::parse_json_unique(&actual).expect("valid canonical JSON");
        assert_eq!(
            parsed["params"]["payload"]["tiny"].as_f64(),
            Some(vec.expected_numeric_value),
            "numeric round-trip mismatch for `{}`",
            vec.id
        );
    }
}

#[test]
fn canonical_depth_array_and_receipt_vs_bare_precommit_boundaries() {
    // Container depth bound inside canonicalize_replay_request_payload: 126 ok, 127/128 rejected.
    let nest_objects = |levels: usize| -> Value {
        let mut val = json!({"leaf": 1});
        for _ in 0..levels.saturating_sub(1) {
            val = json!({"n": val});
        }
        val
    };
    let ok_126 = nest_objects(MAX_REPLAY_CANONICAL_DEPTH - 2);
    assert!(canonicalize_replay_request_payload("capability.invoke", 1, &ok_126).is_ok());
    for bad_depth in [MAX_REPLAY_CANONICAL_DEPTH - 1, MAX_REPLAY_CANONICAL_DEPTH] {
        let too_deep = nest_objects(bad_depth);
        assert_eq!(
            canonicalize_replay_request_payload("capability.invoke", 1, &too_deep),
            Err(ReplayValidationError::CanonicalDepthExceeded)
        );
    }

    // Raw Rust canonicalizer also accepts top-level Array/Null while rejecting scalars.
    let arr_params: Value = serde_json::from_str("[1.0,-0.0,{\"b\":2,\"a\":1}]").unwrap();
    assert_eq!(
        canonicalize_replay_request_payload("capability.invoke", 1, &arr_params).unwrap(),
        r#"{"method":"capability.invoke","params":[1,0,{"a":1,"b":2}],"params_schema_version":1}"#
    );
    assert_eq!(
        canonicalize_replay_request_payload("capability.invoke", 1, &Value::Null).unwrap(),
        r#"{"method":"capability.invoke","params":null,"params_schema_version":1}"#
    );
    assert_eq!(
        canonicalize_replay_request_payload("capability.invoke", 1, &json!(true)),
        Err(ReplayValidationError::InvalidParamsType)
    );

    // Distinguish bare pre-commit refusal from stored receipt issuance (`operation.get_receipt`).
    let bare_invalid = RpcErrorObject {
        code: RpcErrorCode::INVALID_PARAMS,
        message: "invalid params".to_owned(),
        data: None,
    };
    assert!(validate_receipt_error_object(&bare_invalid).is_ok());

    let precommit_on_get_receipt = RpcErrorObject {
        code: RpcErrorCode::INVALID_PARAMS,
        message: "rejected".to_owned(),
        data: Some(json!({"receipt_state": "rejected_pre_commit"})),
    };
    assert_eq!(
        validate_receipt_error_object(&precommit_on_get_receipt),
        Err(ReplayValidationError::UnexpectedReceiptStateLeak)
    );

    let absent_on_get_receipt = RpcErrorObject {
        code: RpcErrorCode::NOT_FOUND,
        message: "not found".to_owned(),
        data: Some(
            serde_json::to_value(AbsentReceiptErrorData {
                receipt_state: AbsentReceiptState::Absent,
            })
            .unwrap(),
        ),
    };
    assert!(validate_receipt_error_object(&absent_on_get_receipt).is_ok());

    let committed_stored = OperationReceipt {
        receipt_state: OperationReceiptState::Committed,
        delivery_state: None,
        replayed: true,
        result: Some(json!({"task_id": "t-1", "step_index": 1, "fencing_epoch": 1})),
        approval_id: None,
        approval_status: None,
        lease_still_current: None,
    };
    assert!(committed_stored.validate().is_ok());
    assert!(!committed_stored.allows_safe_retry());
}
