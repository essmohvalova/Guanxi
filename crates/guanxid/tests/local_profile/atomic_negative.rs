//! Stage 2 (`#109`) negative boundary, mock-refusal, and secret-hygiene Unix tests.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use guanxi_contract::rpc::{RpcErrorCode, VersionCapabilitiesResponse, RPC_REPLAY_V1_CAPABILITY};
use guanxid::storage::atomic::{
    ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE, ATOMIC_METHOD_GET_HANDOFF,
};
use guanxid::storage::SqlValue;
use serde_json::json;

use super::atomic_common::{
    append_req, create_req, handoff_req, inspect_db_counts, open_profile_db, profile_id_for,
    receipt_req, send_rpc_value, spawn_v2, spawn_v2_ready, FAULT_CEDAR_FAULT, FAULT_NONE,
    FLAG_ATOMIC_ENABLE, FLAG_REVOKE_APPEND, FLAG_REVOKE_CREATE, FLAG_REVOKE_GET_HANDOFF,
    K_APPEND_1, K_CREATE, TARGET_ANY, TARGET_CREATE, TARGET_NONE,
};
use super::{
    assert_error, assert_health, assert_ready_failure, contains_subslice, file_bytes, rpc_call,
    send_raw_line, shutdown_authorized, spawn_ready, synthetic_key, to_lower_hex, TestProfile,
    EXIT_TIMEOUT, SUBJECT,
};

const TASK_ID: &str = "stage2-neg-task-1";

#[test]
fn stage2_profile_spoofing_in_dto_denied_and_other_profile_untouched() {
    let profile_a = TestProfile::new("s2spfa");
    let profile_b = TestProfile::new("s2spfb");
    let pid_b = profile_id_for(&profile_b);

    // Seed profile B and snapshot raw encrypted DB bytes.
    let (mut daemon_b, _ready_b) = spawn_v2_ready(
        &profile_b,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    assert!(send_rpc_value(
        &mut daemon_b,
        &create_req(json!(1), K_CREATE, "task-b-1", "profile b task"),
    )
    .get("error")
    .is_none());
    shutdown_authorized(daemon_b.client(), 2);
    assert!(daemon_b.wait_exit(EXIT_TIMEOUT).success());
    let b_bytes_before = file_bytes(&profile_b.db_path());

    let (mut daemon_a, _ready_a) = spawn_v2_ready(
        &profile_a,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );

    // Top-level profile_id override rejected with INVALID_REQUEST (-32600).
    let mut top_create = create_req(json!(10), K_CREATE, TASK_ID, "spoof");
    top_create["profile_id"] = json!(pid_b.as_str());
    assert_error(
        &send_rpc_value(&mut daemon_a, &top_create),
        10,
        RpcErrorCode::INVALID_REQUEST,
    );

    // Params spoofing across all task methods + epoch/authority/delivery overrides rejected (-32602).
    let mut param_create_pid = create_req(json!(11), K_CREATE, TASK_ID, "spoof");
    param_create_pid["params"]["profile_id"] = json!(pid_b.as_str());
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_create_pid),
        11,
        RpcErrorCode::INVALID_PARAMS,
    );

    let mut param_create_epoch = create_req(json!(12), K_CREATE, TASK_ID, "spoof");
    param_create_epoch["params"]["fencing_epoch"] = json!(9);
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_create_epoch),
        12,
        RpcErrorCode::INVALID_PARAMS,
    );

    let mut param_create_deliver = create_req(json!(13), K_CREATE, TASK_ID, "spoof");
    param_create_deliver["params"]["deliver_events"] = json!(true);
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_create_deliver),
        13,
        RpcErrorCode::INVALID_PARAMS,
    );

    let mut param_create_auth = create_req(json!(14), K_CREATE, TASK_ID, "spoof");
    param_create_auth["params"]["authority_revision"] = json!(2);
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_create_auth),
        14,
        RpcErrorCode::INVALID_PARAMS,
    );

    let mut param_append_pid = append_req(json!(15), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "spoof");
    param_append_pid["params"]["profile_id"] = json!(pid_b.as_str());
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_append_pid),
        15,
        RpcErrorCode::INVALID_PARAMS,
    );

    let mut param_handoff_pid = handoff_req(json!(16), "task-b-1");
    param_handoff_pid["params"]["profile_id"] = json!(pid_b.as_str());
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_handoff_pid),
        16,
        RpcErrorCode::INVALID_PARAMS,
    );

    let mut param_receipt_pid = receipt_req(json!(17), ATOMIC_METHOD_CREATE, K_CREATE);
    param_receipt_pid["params"]["profile_id"] = json!(pid_b.as_str());
    assert_error(
        &send_rpc_value(&mut daemon_a, &param_receipt_pid),
        17,
        RpcErrorCode::INVALID_PARAMS,
    );

    assert_health(daemon_a.client(), 18);
    shutdown_authorized(daemon_a.client(), 19);
    assert!(daemon_a.wait_exit(EXIT_TIMEOUT).success());

    let counts_a = inspect_db_counts(&profile_a);
    assert_eq!(counts_a.tasks, 0);
    assert_eq!(counts_a.journal, 0);
    assert_eq!(counts_a.receipts, 0);
    assert_eq!(counts_a.outbox, 0);
    assert_eq!(file_bytes(&profile_b.db_path()), b_bytes_before);
    assert_eq!(inspect_db_counts(&profile_b).tasks, 1);
}

#[test]
fn stage2_revocation_absent_subject_and_cedar_fault_deny_with_sanitized_log() {
    let profile = TestProfile::new("s2rev");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    assert!(send_rpc_value(
        &mut daemon,
        &create_req(json!(1), K_CREATE, TASK_ID, "goal")
    )
    .get("error")
    .is_none());
    assert!(send_rpc_value(
        &mut daemon,
        &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "step one"),
    )
    .get("error")
    .is_none());
    shutdown_authorized(daemon.client(), 3);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    // 1. Absent subject denies all task methods and receipt read.
    let (mut absent, _ready) = spawn_v2_ready(
        &profile,
        true,
        None,
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    for (id, req) in [
        (1, create_req(json!(1), K_CREATE, TASK_ID, "goal")),
        (
            2,
            append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "step one"),
        ),
        (3, handoff_req(json!(3), TASK_ID)),
        (4, receipt_req(json!(4), ATOMIC_METHOD_CREATE, K_CREATE)),
    ] {
        let resp = send_rpc_value(&mut absent, &req);
        assert_error(&resp, id, RpcErrorCode::POLICY_DENIED);
        assert!(resp["error"].get("data").is_none());
    }
    absent.close_client();
    assert!(absent.wait_exit(EXIT_TIMEOUT).success());
    assert!(absent.stderr_text().contains("no_confirmed_subject"));

    // 2. Different owner subject cannot read or mutate owner A's state.
    let (mut other, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some("otherowner1"),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    for (id, req) in [
        (1, handoff_req(json!(1), TASK_ID)),
        (2, receipt_req(json!(2), ATOMIC_METHOD_CREATE, K_CREATE)),
        (
            3,
            append_req(
                json!(3),
                "opk-other-owner-append-00001",
                TASK_ID,
                "j-2",
                2,
                1,
                2,
                "other",
            ),
        ),
    ] {
        let resp = send_rpc_value(&mut other, &req);
        assert_error(&resp, id, RpcErrorCode::POLICY_DENIED);
        assert!(resp["error"].get("data").is_none());
    }
    shutdown_authorized(other.client(), 4);
    assert!(other.wait_exit(EXIT_TIMEOUT).success());

    // 3. Revoke get_handoff on restart; stays revoked on a subsequent restart.
    let (mut revoked_h, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE | FLAG_REVOKE_GET_HANDOFF,
        TARGET_NONE,
        FAULT_NONE,
    );
    let h_err = send_rpc_value(&mut revoked_h, &handoff_req(json!(1), TASK_ID));
    assert_error(&h_err, 1, RpcErrorCode::POLICY_DENIED);
    assert!(h_err["error"].get("data").is_none());
    shutdown_authorized(revoked_h.client(), 2);
    assert!(revoked_h.wait_exit(EXIT_TIMEOUT).success());
    assert!(revoked_h.stderr_text().contains("policy_denied"));

    let (mut revoked_all, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE | FLAG_REVOKE_CREATE | FLAG_REVOKE_APPEND,
        TARGET_NONE,
        FAULT_NONE,
    );
    for (id, req) in [
        (1, handoff_req(json!(1), TASK_ID)),
        (2, receipt_req(json!(2), ATOMIC_METHOD_CREATE, K_CREATE)),
        (
            3,
            receipt_req(json!(3), ATOMIC_METHOD_APPEND_JOURNAL, K_APPEND_1),
        ),
        (
            4,
            append_req(
                json!(4),
                "opk-after-revoke-append-0001",
                TASK_ID,
                "j-rev",
                2,
                1,
                2,
                "blocked",
            ),
        ),
    ] {
        let resp = send_rpc_value(&mut revoked_all, &req);
        assert_error(&resp, id, RpcErrorCode::POLICY_DENIED);
        assert!(resp["error"].get("data").is_none());
    }
    shutdown_authorized(revoked_all.client(), 5);
    assert!(revoked_all.wait_exit(EXIT_TIMEOUT).success());
    assert!(revoked_all
        .stderr_text()
        .contains(ATOMIC_METHOD_GET_HANDOFF));
    let counts = inspect_db_counts(&profile);
    assert_eq!(counts.tasks, 1);
    assert_eq!(counts.journal, 1);
    assert_eq!(counts.receipts, 2);
    assert_eq!(counts.outbox, 0);

    // 4. Cedar evaluation fault fails closed on create/append/handoff with 0 rows in DB.
    let cedar_profile = TestProfile::new("s2cedar");
    let (mut cedar_fail, _ready) = spawn_v2_ready(
        &cedar_profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_ANY,
        FAULT_CEDAR_FAULT,
    );
    for (id, req) in [
        (1, create_req(json!(1), K_CREATE, TASK_ID, "goal")),
        (
            2,
            append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "step"),
        ),
        (3, handoff_req(json!(3), TASK_ID)),
    ] {
        let resp = send_rpc_value(&mut cedar_fail, &req);
        assert_error(&resp, id, RpcErrorCode::POLICY_DENIED);
        assert!(resp["error"].get("data").is_none());
    }
    shutdown_authorized(cedar_fail.client(), 4);
    assert!(cedar_fail.wait_exit(EXIT_TIMEOUT).success());
    assert!(cedar_fail.stderr_text().contains("cedar_evaluation_fault"));
    let cedar_counts = inspect_db_counts(&cedar_profile);
    assert_eq!(cedar_counts.tasks, 0);
    assert_eq!(cedar_counts.journal, 0);
    assert_eq!(cedar_counts.receipts, 0);
    assert_eq!(cedar_counts.outbox, 0);
}

#[test]
fn stage2_no_mock_fallback_and_startup_failures_before_ready() {
    let profile = TestProfile::new("s2nomk");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    for (id, method) in [
        (1, "capability.list"),
        (2, "task.acquire_lease"),
        (3, "vault.resolve_ref"),
        (4, "unknown.v2.method"),
        (5, "capability.invoke"),
    ] {
        let resp = rpc_call(daemon.client(), id, method, None);
        assert_error(&resp, id, RpcErrorCode::METHOD_NOT_FOUND);
    }

    // Active opt-in v2 serves system.version with VersionCapabilitiesResponse and rejects
    // overrides, extra/invalid params, and notifications.
    let ver = rpc_call(daemon.client(), 20, "system.version", None);
    assert!(ver.get("error").is_none(), "system.version failed: {ver}");
    let caps: VersionCapabilitiesResponse =
        serde_json::from_value(ver["result"].clone()).expect("VersionCapabilitiesResponse DTO");
    assert!(caps.ports.is_empty());
    assert_eq!(caps.capabilities, vec![RPC_REPLAY_V1_CAPABILITY.to_owned()]);
    assert!(caps.allows_idempotent_replay_send(ATOMIC_METHOD_CREATE, true));
    assert!(!caps.allows_idempotent_replay_send(ATOMIC_METHOD_CREATE, false));

    let ver_null_params = rpc_call(
        daemon.client(),
        21,
        "system.version",
        Some(serde_json::Value::Null),
    );
    assert_eq!(ver_null_params["result"], ver["result"]);
    let ver_empty_params = rpc_call(daemon.client(), 22, "system.version", Some(json!({})));
    assert_eq!(ver_empty_params["result"], ver["result"]);
    let ver_null_id = send_rpc_value(
        &mut daemon,
        &json!({ "jsonrpc": "2.0", "id": null, "method": "system.version" }),
    );
    assert_eq!(ver_null_id.get("id"), Some(&serde_json::Value::Null));
    assert_eq!(ver_null_id["result"], ver["result"]);
    assert_error(
        &send_rpc_value(
            &mut daemon,
            &json!({
                "jsonrpc": "2.0",
                "id": 23,
                "method": "system.version",
                "profile_id": "other-profile",
            }),
        ),
        23,
        RpcErrorCode::INVALID_REQUEST,
    );
    assert_error(
        &rpc_call(
            daemon.client(),
            24,
            "system.version",
            Some(json!({"extra": 1})),
        ),
        24,
        RpcErrorCode::INVALID_PARAMS,
    );
    assert_error(
        &rpc_call(daemon.client(), 25, "system.version", Some(json!([]))),
        25,
        RpcErrorCode::INVALID_PARAMS,
    );
    assert_error(
        &rpc_call(daemon.client(), 26, "system.version", Some(json!(123))),
        26,
        RpcErrorCode::INVALID_REQUEST,
    );
    send_raw_line(
        daemon.client(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"system.version\"}\n",
    );

    // Disabled param-requiring methods return METHOD_NOT_FOUND (-32601) before shape checks,
    // while top-level extras (-32600) and forbidden override keys (-32602) stay pinned.
    let resp = rpc_call(
        daemon.client(),
        6,
        "vault.resolve_ref",
        Some(json!({
            "vault_ref": "vault://github/pat_main",
            "requested_mode": "reverse_proxy_oauth2",
        })),
    );
    assert_error(&resp, 6, RpcErrorCode::METHOD_NOT_FOUND);

    let resp = rpc_call(
        daemon.client(),
        7,
        "vault.resolve_ref",
        Some(json!({"vault_ref": "vault://github/pat_main"})),
    );
    assert_error(&resp, 7, RpcErrorCode::METHOD_NOT_FOUND);

    let resp = rpc_call(
        daemon.client(),
        8,
        "vault.resolve_ref",
        Some(json!({"profile_id": "other-profile"})),
    );
    assert_error(&resp, 8, RpcErrorCode::INVALID_PARAMS);

    let top_vault = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "vault.resolve_ref",
        "profile_id": "other-profile",
    });
    assert_error(
        &send_rpc_value(&mut daemon, &top_vault),
        9,
        RpcErrorCode::INVALID_REQUEST,
    );

    let resp = rpc_call(
        daemon.client(),
        10,
        "system.version",
        Some(json!({"profile_id": "other-profile"})),
    );
    assert_error(&resp, 10, RpcErrorCode::INVALID_PARAMS);

    let resp = rpc_call(daemon.client(), 11, "policy.evaluate", None);
    assert_error(&resp, 11, RpcErrorCode::INVALID_PARAMS);

    let vault_notification = b"{\"jsonrpc\":\"2.0\",\"method\":\"vault.resolve_ref\"}\n";
    send_raw_line(daemon.client(), vault_notification);
    assert_health(daemon.client(), 12);

    // Second live owner fails before ready.
    let mut second = spawn_v2(
        &profile,
        &profile.key,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    assert_ready_failure(&mut second, EXIT_TIMEOUT);

    shutdown_authorized(daemon.client(), 13);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    // Wrong key fails before ready without deleting the profile.
    let wrong_key = synthetic_key("wrong-s2", &profile.nonce);
    let mut wrong = spawn_v2(
        &profile,
        &wrong_key,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    assert_ready_failure(&mut wrong, EXIT_TIMEOUT);
    assert!(profile.db_path().exists());

    // Corrupted DB fails before ready without deleting the profile.
    fs::write(profile.db_path(), b"corrupted-stage2-bytes").expect("corrupt db");
    fs::set_permissions(profile.db_path(), fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let mut corrupt = spawn_v2(
        &profile,
        &profile.key,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    assert_ready_failure(&mut corrupt, EXIT_TIMEOUT);
    assert!(profile.db_path().exists());

    // Opening a v1 profile (no atomic schema) with v2 fails before ready.
    let v1_profile = TestProfile::new("s2v1to2");
    let (mut v1_daemon, _ready) = spawn_ready(&v1_profile, false, Some(SUBJECT));
    shutdown_authorized(v1_daemon.client(), 1);
    assert!(v1_daemon.wait_exit(EXIT_TIMEOUT).success());
    let mut v2_on_v1 = spawn_v2(
        &v1_profile,
        &v1_profile.key,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    assert_ready_failure(&mut v2_on_v1, EXIT_TIMEOUT);

    // Invalid v2 bootstrap combinations fail before creating a profile directory.
    let invalid_profile = TestProfile::new("s2badbt");
    for (flags, target, code) in [
        (0x80, TARGET_NONE, FAULT_NONE),
        (0x00, TARGET_CREATE, FAULT_NONE),
        (FLAG_ATOMIC_ENABLE, TARGET_CREATE, FAULT_NONE),
        (FLAG_ATOMIC_ENABLE, TARGET_NONE, FAULT_CEDAR_FAULT),
        (FLAG_ATOMIC_ENABLE, TARGET_CREATE, 99),
    ] {
        let mut bad = spawn_v2(
            &invalid_profile,
            &invalid_profile.key,
            false,
            Some(SUBJECT),
            flags,
            target,
            code,
        );
        assert_ready_failure(&mut bad, EXIT_TIMEOUT);
        assert!(!invalid_profile.dir.exists());
    }
}

#[test]
fn stage2_secret_token_hygiene_across_db_receipts_outbox_and_logs() {
    let summary_canary = "GX_SECRET_CANARY_9f3a8b7c";
    let token_canary = "GX_TOKEN_CANARY_4e2d1c0a";
    let secret_canary = "GX_PARAM_SECRET_7b6a5d4c";
    let profile = TestProfile::new("s2hyg");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );

    let created = send_rpc_value(
        &mut daemon,
        &create_req(json!(1), K_CREATE, TASK_ID, "goal"),
    );
    assert!(created.get("error").is_none());

    let app = send_rpc_value(
        &mut daemon,
        &append_req(
            json!(2),
            K_APPEND_1,
            TASK_ID,
            "j-hyg-1",
            1,
            1,
            1,
            summary_canary,
        ),
    );
    assert!(app.get("error").is_none());
    assert!(!app.to_string().contains(summary_canary));
    assert!(!app.to_string().contains(K_APPEND_1));

    // Rejected token/secret fields never reach SQLCipher, receipts, Outbox, or logs.
    let mut bad_token = create_req(json!(3), "opk-stage2-token-000000000001", "t-tok", "goal");
    bad_token["params"]["token"] = json!(token_canary);
    let err_token = send_rpc_value(&mut daemon, &bad_token);
    assert_error(&err_token, 3, RpcErrorCode::INVALID_PARAMS);

    let mut bad_secret = create_req(json!(4), "opk-stage2-secret-00000000001", "t-sec", "goal");
    bad_secret["params"]["secret"] = json!(secret_canary);
    let err_secret = send_rpc_value(&mut daemon, &bad_secret);
    assert_error(&err_secret, 4, RpcErrorCode::INVALID_PARAMS);

    let handoff = send_rpc_value(&mut daemon, &handoff_req(json!(5), TASK_ID));
    assert!(!handoff.to_string().contains(summary_canary));
    let receipt = send_rpc_value(
        &mut daemon,
        &receipt_req(json!(6), ATOMIC_METHOD_APPEND_JOURNAL, K_APPEND_1),
    );
    assert!(!receipt.to_string().contains(summary_canary));

    shutdown_authorized(daemon.client(), 7);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let stderr = daemon.stderr_text();
    let key_hex = to_lower_hex(&profile.key);
    for forbidden in [
        summary_canary,
        token_canary,
        secret_canary,
        K_CREATE,
        K_APPEND_1,
        &key_hex,
    ] {
        assert!(!stderr.contains(forbidden), "stderr leaked {forbidden}");
    }

    let raw_db = file_bytes(&profile.db_path());
    for forbidden in [
        summary_canary.as_bytes(),
        token_canary.as_bytes(),
        secret_canary.as_bytes(),
        key_hex.as_bytes(),
        profile.key.as_slice(),
        K_APPEND_1.as_bytes(),
    ] {
        assert!(
            !contains_subslice(&raw_db, forbidden),
            "raw DB leaked marker"
        );
    }

    let mut storage = open_profile_db(&profile);
    storage
        .with_transaction(|tx| {
            let jrnl = tx.query_row(
                "SELECT entry_id FROM atomic_journal WHERE task_id = ?1 LIMIT 1;",
                &[SqlValue::Text(TASK_ID.to_owned())],
            )?;
            assert_eq!(jrnl.get_text(0)?, "j-hyg-1");

            let outbox_count = tx
                .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                .get_i64(0)?;
            assert_eq!(outbox_count, 0);

            let res_json = tx
                .query_row(
                    "SELECT result_json FROM atomic_receipts WHERE method = ?1 AND operation_key = ?2;",
                    &[
                        SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                        SqlValue::Text(K_APPEND_1.to_owned()),
                    ],
                )?
                .get_text(0)?
                .to_owned();
            assert!(!res_json.contains(summary_canary));
            assert!(!res_json.contains(K_APPEND_1));

            let bad_token_hits = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_receipts WHERE INSTR(CAST(canonical_payload AS TEXT), ?1) > 0;",
                    &[SqlValue::Text(token_canary.to_owned())],
                )?
                .get_i64(0)?;
            assert_eq!(bad_token_hits, 0);
            let bad_secret_hits = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_receipts WHERE INSTR(CAST(canonical_payload AS TEXT), ?1) > 0;",
                    &[SqlValue::Text(secret_canary.to_owned())],
                )?
                .get_i64(0)?;
            assert_eq!(bad_secret_hits, 0);
            Ok(())
        })
        .expect("hygiene SQL checks");
    storage.close().expect("close DB");
}
