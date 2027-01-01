//! Stage 3 (`#109`) real-process tests for `bootstrap v3` protected local profile (`#102`–`#108`)
//! on a single `ProfileWriter` with `EpochCheckedDispatchGuard`, real settlement, crash recovery,
//! late ACK, epoch desync checks, and a local controlled receiver (zero network I/O).

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::Stdio;

use guanxi_contract::rpc::{
    AppendJournalAck, DeliveryState, OperationReceipt, OperationReceiptState, RpcErrorCode,
    TaskRecord,
};
use guanxi_contract::task_handoff::HandoffEnvelope;
use guanxi_contract::CONTRACT_VERSION;
use guanxid::authorization::{sha256_bytes, to_lower_hex};
use serde_json::{json, Value};

use super::atomic_common::{
    append_req, create_req, handoff_req, open_profile_db, receipt_req, send_rpc_expect_eof,
    send_rpc_value, spawn_v2_ready, FLAG_ATOMIC_ENABLE, K_APPEND_1, K_APPEND_2, K_CREATE,
    TARGET_NONE,
};
use super::{
    assert_error, assert_health, assert_positive_policy, assert_ready_failure, base_command,
    contains_subslice, encode_bootstrap, file_bytes, rpc_call, send_raw_line, shutdown_authorized,
    spawn_ready, spawn_with_pair, synthetic_key, Daemon, TestProfile, EXIT_TIMEOUT,
    LOCAL_TEST_MODE, LOCAL_TEST_POLICY_VERSION, READY_TIMEOUT, SUBJECT,
};

const FLAG_PROTECTED_ENABLE: u8 = 0x01;
const FLAG_REVOKE_BINDING: u8 = 0x02;
const FLAG_REVOKE_GRANT: u8 = 0x04;
const FLAG_CEDAR_FAULT: u8 = 0x08;
const FLAG_REVOKE_BUILD: u8 = 0x10;
const FLAG_STALE_BINDING_ANCHOR: u8 = 0x20;
const FLAG_REVOKE_POLICY_ACTION: u8 = 0x40;

const FAULT_NONE: u8 = 0;
const FAULT_EXIT_AFTER_DISPATCH_WRITE: u8 = 1;
const FAULT_LOSE_ACK_AFTER_WRITE: u8 = 2;
const FAULT_EXIT_AFTER_COMMIT_BEFORE_FIRST_BYTE: u8 = 3;
const FAULT_EXIT_AFTER_SETTLE_BEFORE_REPLY: u8 = 4;
const FAULT_EXIT_AFTER_TASK_COMMIT_BEFORE_REPLY: u8 = 5;

const PROTECTED_SUBMIT_METHOD: &str = "local_test.protected.submit";
const PROTECTED_SETTLE_ACK_METHOD: &str = "local_test.protected.settle_ack";
const PROTECTED_BINDING_ID: &str = "local-test-domain-binding-1";
const PROTECTED_ORIGIN: &str = "https://local-test.example";
const PROTECTED_METHOD: &str = "POST";
const PROTECTED_PATH: &str = "/local-test/protected/submit";
const PROTECTED_INTENT: &str = "submit:SyntheticProtectedAction";
const PROTECTED_BODY_BYTES: &[u8] = b"guanxi-local-test-protected-synthetic-payload-v1";
const REQ_USD_MICROS: u64 = 10_000;
const REQ_TOKENS: u64 = 1_000;
const REQ_STEPS: u64 = 1;

const TASK_ID: &str = "stage3-task-1";
const OP_PROTECTED_1: &str = "opk-prot-submit-000000000001";
const OP_PROTECTED_2: &str = "opk-prot-submit-000000000002";

#[derive(Clone, Copy)]
struct V3Opts {
    open_existing: bool,
    subject: Option<&'static str>,
    flags: u8,
    fault_code: u8,
    expected_restore_epoch: u8,
    anchor_binding_version: u8,
    anchor_row_seq: u8,
}

impl V3Opts {
    const fn create_new(subject: Option<&'static str>) -> Self {
        Self {
            open_existing: false,
            subject,
            flags: FLAG_PROTECTED_ENABLE,
            fault_code: FAULT_NONE,
            expected_restore_epoch: 1,
            anchor_binding_version: 1,
            anchor_row_seq: 1,
        }
    }

    const fn open_existing(subject: Option<&'static str>) -> Self {
        Self {
            open_existing: true,
            subject,
            flags: FLAG_PROTECTED_ENABLE,
            fault_code: FAULT_NONE,
            expected_restore_epoch: 1,
            anchor_binding_version: 1,
            anchor_row_seq: 1,
        }
    }
}

fn hmac_key_for(profile: &TestProfile, tag: &str) -> [u8; 32] {
    let key = synthetic_key(tag, &profile.nonce);
    assert!(
        key != profile.key,
        "synthetic hmac key must differ from sqlcipher key"
    );
    key
}

fn wrong_hmac_key(valid: &[u8; 32], sqlcipher_key: &[u8; 32]) -> [u8; 32] {
    let mut wrong = *valid;
    wrong[0] ^= 0x5a;
    if wrong == *sqlcipher_key || wrong == [0u8; 32] {
        wrong[1] ^= 0xa5;
    }
    assert!(wrong != *valid, "mutated synthetic hmac key must differ");
    assert!(
        wrong != *sqlcipher_key,
        "mutated synthetic hmac key must differ from sqlcipher key"
    );
    wrong
}

fn encode_bootstrap_v3(
    sqlcipher_key: &[u8; 32],
    nonce: &str,
    hmac_key: &[u8; 32],
    opts: V3Opts,
) -> Vec<u8> {
    let mut base = encode_bootstrap(sqlcipher_key, nonce, opts.open_existing, opts.subject);
    let mut payload = base.split_off(2);
    payload[4] = 3;
    payload.extend_from_slice(hmac_key);
    payload.push(opts.flags);
    payload.push(opts.fault_code);
    payload.push(opts.expected_restore_epoch);
    payload.push(opts.anchor_binding_version);
    payload.push(opts.anchor_row_seq);
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn spawn_v3(profile: &TestProfile, hmac_key: &[u8; 32], opts: V3Opts) -> Daemon {
    spawn_v3_with_keys(profile, &profile.key, hmac_key, opts)
}

fn spawn_v3_with_keys(
    profile: &TestProfile,
    sqlcipher_key: &[u8; 32],
    hmac_key: &[u8; 32],
    opts: V3Opts,
) -> Daemon {
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    let mut daemon = spawn_with_pair(cmd);
    let frame = encode_bootstrap_v3(sqlcipher_key, &profile.nonce, hmac_key, opts);
    daemon.write_stdin(&frame);
    daemon.close_stdin();
    daemon
}

fn spawn_v3_ready(profile: &TestProfile, hmac_key: &[u8; 32], opts: V3Opts) -> (Daemon, Value) {
    let mut daemon = spawn_v3(profile, hmac_key, opts);
    let ready = daemon.expect_ready(READY_TIMEOUT);
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["mode"], LOCAL_TEST_MODE);
    assert_eq!(ready["mock_mode"], false);
    assert_eq!(ready["contract_version"], CONTRACT_VERSION);
    assert_eq!(ready["policy_version"], LOCAL_TEST_POLICY_VERSION);
    assert_eq!(ready["subject_confirmed"], opts.subject.is_some());
    assert_eq!(ready["protected_enabled"], true);
    assert_eq!(ready["settlement_ready"], true);
    assert_eq!(
        ready["dispatch_generation"],
        ready["restore_generation_epoch"]
    );
    let key_hex = to_lower_hex(&profile.key);
    let hmac_hex = to_lower_hex(hmac_key);
    let ready_text = ready.to_string();
    assert!(!ready_text.contains(&key_hex));
    assert!(!ready_text.contains(&hmac_hex));
    assert!(!ready_text.contains(&profile.nonce));
    (daemon, ready)
}

fn valid_params() -> Value {
    json!({
        "origin": PROTECTED_ORIGIN,
        "method": PROTECTED_METHOD,
        "path": PROTECTED_PATH,
        "operation_intent": PROTECTED_INTENT,
        "body_sha256": to_lower_hex(&sha256_bytes(PROTECTED_BODY_BYTES)),
        "sensitivity_class": "personal_pii",
        "taint_level": "clean_user_intent",
        "amount_usd_micros": REQ_USD_MICROS,
        "tokens": REQ_TOKENS,
        "steps": REQ_STEPS,
        "peer_scope": "owner_local_only",
    })
}

fn submit_req(id: Value, op_key: &str, params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": PROTECTED_SUBMIT_METHOD,
        "operation_key": op_key,
        "params": params,
    })
}

fn settle_ack_req(id: Value, op_key: &str, confirmation_id: &str, usd: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": PROTECTED_SETTLE_ACK_METHOD,
        "operation_key": op_key,
        "params": {
            "confirmation_id": confirmation_id,
            "actual_usd_micros": usd,
            "actual_tokens": REQ_TOKENS,
            "actual_steps": REQ_STEPS,
        },
    })
}

fn read_receiver_records(profile: &TestProfile) -> Vec<Value> {
    let path = profile.dir.join("receiver.jsonl");
    if !path.exists() {
        return Vec::new();
    }
    let text = fs::read_to_string(&path).expect("read receiver.jsonl");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("receiver JSON line"))
        .collect()
}

fn rewrite_receiver_bytes(profile: &TestProfile, bytes: &[u8]) {
    let path = profile.dir.join("receiver.jsonl");
    let _ = fs::remove_file(&path);
    fs::write(&path, bytes).expect("write receiver.jsonl");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod receiver.jsonl");
}

fn rewrite_receiver_records(profile: &TestProfile, records: &[Value]) {
    let mut out = Vec::new();
    for record in records {
        let line = serde_json::to_vec(record).expect("serialize receiver record");
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    rewrite_receiver_bytes(profile, &out);
}

struct ProtectedDbCounts {
    bindings: i64,
    trust_journal: i64,
    grants: i64,
    grant_revocations: i64,
    reservations: i64,
    dispatch_events: i64,
    dispatch_attempts: i64,
    dispatch_settlements: i64,
    receipts: i64,
    outbox: i64,
    dispatch_outbox: i64,
}

fn inspect_protected_counts(profile: &TestProfile) -> ProtectedDbCounts {
    let mut storage = open_profile_db(profile);
    let counts = storage
        .with_transaction(|tx| {
            let bindings = tx
                .query_row("SELECT COUNT(*) FROM domain_trust_bindings;", &[])?
                .get_i64(0)?;
            let trust_journal = tx
                .query_row("SELECT COUNT(*) FROM domain_trust_journal;", &[])?
                .get_i64(0)?;
            let grants = tx
                .query_row("SELECT COUNT(*) FROM guanxi_grants;", &[])?
                .get_i64(0)?;
            let grant_revocations = tx
                .query_row("SELECT COUNT(*) FROM guanxi_grant_revocations;", &[])?
                .get_i64(0)?;
            let reservations = tx
                .query_row("SELECT COUNT(*) FROM _guanxi_budget_reservations;", &[])?
                .get_i64(0)?;
            let dispatch_events = tx
                .query_row("SELECT COUNT(*) FROM dispatch_events;", &[])?
                .get_i64(0)?;
            let dispatch_attempts = tx
                .query_row("SELECT COUNT(*) FROM dispatch_attempts;", &[])?
                .get_i64(0)?;
            let dispatch_settlements = tx
                .query_row("SELECT COUNT(*) FROM dispatch_settlements;", &[])?
                .get_i64(0)?;
            let receipts = tx
                .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                .get_i64(0)?;
            let outbox = tx
                .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                .get_i64(0)?;
            let dispatch_outbox = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_outbox WHERE topic = 'domain_trust.dispatch_requested';",
                    &[],
                )?
                .get_i64(0)?;
            Ok(ProtectedDbCounts {
                bindings,
                trust_journal,
                grants,
                grant_revocations,
                reservations,
                dispatch_events,
                dispatch_attempts,
                dispatch_settlements,
                receipts,
                outbox,
                dispatch_outbox,
            })
        })
        .expect("inspect protected SQLCipher counts");
    storage.close().expect("close inspected DB");
    counts
}

fn inspect_reservation_state(profile: &TestProfile, op_key: &str) -> (String, i64, i64, i64) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT state, request_usd_micros, request_tokens, request_steps
                 FROM _guanxi_budget_reservations
                 WHERE method = 'vault.use_domain_binding' AND operation_key = ?1;",
                &[guanxid::storage::SqlValue::Text(op_key.to_owned())],
            )?;
            Ok((
                r.get_text(0)?.to_owned(),
                r.get_i64(1)?,
                r.get_i64(2)?,
                r.get_i64(3)?,
            ))
        })
        .expect("inspect reservation row");
    storage.close().expect("close DB");
    row
}

fn inspect_binding_spend(profile: &TestProfile) -> (i64, i64, i64, i64) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT spent_usd_micros, spent_tokens, spent_steps, locked
                 FROM _guanxi_budget_accounts
                 WHERE account_kind = 'binding' AND account_id = ?1;",
                &[guanxid::storage::SqlValue::Text(
                    PROTECTED_BINDING_ID.to_owned(),
                )],
            )?;
            Ok((r.get_i64(0)?, r.get_i64(1)?, r.get_i64(2)?, r.get_i64(3)?))
        })
        .expect("inspect binding account spend");
    storage.close().expect("close DB");
    row
}

fn inspect_dispatch_state(profile: &TestProfile, op_key: &str) -> (String, String, String) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT e.state, e.reservation_state, a.state
                 FROM dispatch_events e
                 JOIN dispatch_attempts a ON a.event_id = e.event_id AND a.attempt_no = e.current_attempt
                 WHERE e.method = 'vault.use_domain_binding' AND e.operation_key = ?1;",
                &[guanxid::storage::SqlValue::Text(op_key.to_owned())],
            )?;
            Ok((
                r.get_text(0)?.to_owned(),
                r.get_text(1)?.to_owned(),
                r.get_text(2)?.to_owned(),
            ))
        })
        .expect("inspect dispatch state");
    storage.close().expect("close DB");
    row
}

fn inspect_dispatch_outbox_state(profile: &TestProfile) -> String {
    let mut storage = open_profile_db(profile);
    let state = storage
        .with_transaction(|tx| {
            tx.query_row(
                "SELECT delivery_state FROM atomic_outbox WHERE topic = 'domain_trust.dispatch_requested';",
                &[],
            )?
            .get_text(0)
            .map(str::to_owned)
        })
        .expect("inspect dispatch outbox state");
    storage.close().expect("close DB");
    state
}

fn inspect_binding_state(profile: &TestProfile) -> (i64, i64, i64, i64) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT version, row_sequence, revoked,
                        CASE WHEN revoked_at_ms IS NULL THEN 0 ELSE 1 END
                 FROM domain_trust_bindings
                 WHERE binding_id = 'local-test-domain-binding-1';",
                &[],
            )?;
            Ok((r.get_i64(0)?, r.get_i64(1)?, r.get_i64(2)?, r.get_i64(3)?))
        })
        .expect("inspect binding row");
    storage.close().expect("close DB");
    row
}

fn inspect_grant_revocation(profile: &TestProfile) -> (i64, String, String) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT version, kind, reason_code FROM guanxi_grant_revocations
                 WHERE grant_id = 'local-test-root-grant-1';",
                &[],
            )?;
            Ok((
                r.get_i64(0)?,
                r.get_text(1)?.to_owned(),
                r.get_text(2)?.to_owned(),
            ))
        })
        .expect("inspect grant revocation row");
    storage.close().expect("close DB");
    row
}

fn inspect_restore_state(profile: &TestProfile) -> (String, i64, i64, String) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT m.mode, m.admission_open, m.generation_epoch, COALESCE(b.last_reason, '')
                 FROM restore_meta m
                 JOIN restore_boot b ON b.singleton_id = m.singleton_id
                 WHERE m.singleton_id = 1;",
                &[],
            )?;
            Ok((
                r.get_text(0)?.to_owned(),
                r.get_i64(1)?,
                r.get_i64(2)?,
                r.get_text(3)?.to_owned(),
            ))
        })
        .expect("inspect restore state");
    storage.close().expect("close DB");
    row
}

fn inspect_dispatch_meta_gen(profile: &TestProfile) -> i64 {
    let mut storage = open_profile_db(profile);
    let gen = storage
        .with_transaction(|tx| {
            tx.query_row(
                "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                &[],
            )?
            .get_i64(0)
        })
        .expect("inspect dispatch generation");
    storage.close().expect("close DB");
    gen
}

fn has_denied_reason(stderr: &str, expected_reason: &str) -> bool {
    stderr.lines().any(|line| {
        serde_json::from_str::<Value>(line).is_ok_and(|value| {
            value["event"] == "protected_denied"
                && value["reason"] == expected_reason
                && value["post_commit_held"] == false
        })
    })
}

fn has_settle_event_reason(stderr: &str, expected_reason: &str, post_commit_held: bool) -> bool {
    stderr.lines().any(|line| {
        serde_json::from_str::<Value>(line).is_ok_and(|value| {
            value["event"] == "protected_denied"
                && value["method"] == PROTECTED_SETTLE_ACK_METHOD
                && value["reason"] == expected_reason
                && value["post_commit_held"] == post_commit_held
        })
    })
}

fn has_cedar_fault_reason(stderr: &str, expected_error_class: &str) -> bool {
    stderr.lines().any(|line| {
        serde_json::from_str::<Value>(line).is_ok_and(|value| {
            value["event"] == "protected_denied"
                && value["reason"] == "cedar_evaluation_fault"
                && value["error_class"] == expected_error_class
                && value["raw_allow_suppressed"] == true
                && value["post_commit_held"] == false
        })
    })
}

#[test]
fn stage3_submit_requires_receipt_compatible_operation_keys() {
    let profile = TestProfile::new("s3keys");
    let hmac = hmac_key_for(&profile, "hmac-s3keys");
    let (mut daemon, _) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));

    for (id, key) in [
        (1, "a".repeat(21)),
        (2, "a".repeat(129)),
        (3, "a".repeat(21) + ":"),
    ] {
        let response = send_rpc_value(&mut daemon, &submit_req(json!(id), &key, valid_params()));
        assert_error(&response, id, RpcErrorCode::INVALID_PARAMS);
    }
    assert!(read_receiver_records(&profile).is_empty());

    for (id, key) in [(4, "a".repeat(22)), (6, "b".repeat(128))] {
        let response = send_rpc_value(&mut daemon, &submit_req(json!(id), &key, valid_params()));
        assert_eq!(response["result"]["status"], "delivered");
        let receipt = send_rpc_value(
            &mut daemon,
            &receipt_req(json!(id + 1), "vault.use_domain_binding", &key),
        );
        assert_eq!(receipt["result"]["receipt_state"], "committed");
        assert_eq!(receipt["result"]["delivery_state"], "acked");
    }

    shutdown_authorized(daemon.client(), 8);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(read_receiver_records(&profile).len(), 2);
    let counts = inspect_protected_counts(&profile);
    assert_eq!(counts.reservations, 2);
    assert_eq!(counts.dispatch_events, 2);
    assert_eq!(counts.dispatch_outbox, 2);
    assert_eq!(counts.receipts, 3); // Binding bootstrap and the two accepted submissions.
}

#[test]
fn stage3_protected_submit_settle_restart_replay_and_tasks() {
    let profile = TestProfile::new("s3pos");
    let hmac = hmac_key_for(&profile, "hmac-s3pos");
    let (mut daemon, ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
    assert_eq!(ready["restore_generation_epoch"], 1);
    assert_eq!(ready["restore_mode"], "safe_mode");
    assert_eq!(ready["dispatch_generation"], 1);
    assert_eq!(ready["recovered_events"], 0);

    assert_health(daemon.client(), 1);
    assert_positive_policy(daemon.client(), 2);

    // Task commands use separate operation keys distinct from request_id and from delivery.
    let created = send_rpc_value(
        &mut daemon,
        &create_req(json!(3), K_CREATE, TASK_ID, "stage3 goal"),
    );
    assert!(created.get("error").is_none(), "create failed: {created}");
    let created_rec: TaskRecord =
        serde_json::from_value(created["result"].clone()).expect("TaskRecord");
    assert_eq!(created_rec.spec.task_id.as_str(), TASK_ID);
    assert_eq!(created_rec.fencing_epoch.get(), 1);

    let reused_key = send_rpc_value(
        &mut daemon,
        &append_req(json!(4), K_CREATE, TASK_ID, "j-bad", 1, 1, 1, "bad"),
    );
    assert_error(&reused_key, 4, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    let app1 = send_rpc_value(
        &mut daemon,
        &append_req(json!(5), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "step one"),
    );
    assert!(app1.get("error").is_none(), "append 1 failed: {app1}");
    let ack1: AppendJournalAck =
        serde_json::from_value(app1["result"].clone()).expect("AppendJournalAck 1");
    assert_eq!(ack1.step_index, 1);

    let app2 = send_rpc_value(
        &mut daemon,
        &append_req(json!(6), K_APPEND_2, TASK_ID, "j-2", 2, 1, 2, "step two"),
    );
    assert!(app2.get("error").is_none(), "append 2 failed: {app2}");

    // Cross-method reuse of task.create key for protected delivery is rejected.
    let reuse_for_delivery =
        send_rpc_value(&mut daemon, &submit_req(json!(7), K_CREATE, valid_params()));
    assert_error(&reuse_for_delivery, 7, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    let delivered = send_rpc_value(
        &mut daemon,
        &submit_req(json!(8), OP_PROTECTED_1, valid_params()),
    );
    assert!(
        delivered.get("error").is_none(),
        "protected submit failed: {delivered}"
    );
    assert_eq!(delivered["result"]["status"], "delivered");
    assert_eq!(delivered["result"]["reservation_state"], "settled");
    assert_eq!(delivered["result"]["settlement_status"], "settled");
    assert_eq!(delivered["result"]["replayed"], false);
    assert_eq!(delivered["result"]["restore_generation_epoch"], 1);
    assert_eq!(delivered["result"]["dispatch_generation"], 1);
    assert_eq!(delivered["result"]["actual_usd_micros"], REQ_USD_MICROS);
    assert_eq!(delivered["result"]["actual_tokens"], REQ_TOKENS);
    assert_eq!(delivered["result"]["actual_steps"], REQ_STEPS);

    // Authorized caller still gets IDEMPOTENCY_CONFLICT when reusing a protected key in task.*.
    let auth_create_conflict = send_rpc_value(
        &mut daemon,
        &create_req(json!(10), OP_PROTECTED_1, "stage3-auth-conflict", "nope"),
    );
    assert_error(
        &auth_create_conflict,
        10,
        RpcErrorCode::IDEMPOTENCY_CONFLICT,
    );
    let auth_append_conflict = send_rpc_value(
        &mut daemon,
        &append_req(
            json!(11),
            OP_PROTECTED_1,
            "missing-auth-task",
            "j-auth-bad",
            1,
            1,
            1,
            "nope",
        ),
    );
    assert_error(
        &auth_append_conflict,
        11,
        RpcErrorCode::IDEMPOTENCY_CONFLICT,
    );

    shutdown_authorized(daemon.client(), 9);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let rx = read_receiver_records(&profile);
    assert_eq!(rx.len(), 1);
    assert_eq!(rx[0]["operation_key"], OP_PROTECTED_1);
    assert_eq!(rx[0]["origin"], PROTECTED_ORIGIN);
    assert_eq!(rx[0]["path"], PROTECTED_PATH);
    assert_eq!(rx[0]["usd_micros"], REQ_USD_MICROS);

    let counts = inspect_protected_counts(&profile);
    assert_eq!(counts.bindings, 1);
    assert_eq!(counts.trust_journal, 1);
    assert_eq!(counts.grants, 1);
    assert_eq!(counts.reservations, 1);
    assert_eq!(counts.dispatch_events, 1);
    assert_eq!(counts.dispatch_attempts, 1);
    assert_eq!(counts.dispatch_settlements, 1);
    assert_eq!(counts.receipts, 5); // #103 + create + 2 appends + submit
    assert_eq!(counts.outbox, 2); // #103 binding + 1 delivery (0 for tasks)
    assert_eq!(counts.dispatch_outbox, 1);
    assert_eq!(inspect_dispatch_outbox_state(&profile), "acked");
    assert_eq!(
        inspect_reservation_state(&profile, OP_PROTECTED_1),
        (
            "settled".to_owned(),
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
        )
    );
    assert_eq!(
        inspect_dispatch_state(&profile, OP_PROTECTED_1),
        (
            "acknowledged".to_owned(),
            "settled".to_owned(),
            "acknowledged".to_owned(),
        )
    );
    assert_eq!(
        inspect_binding_spend(&profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );

    // Restart: verify handoff, receipts, and replays with brand-new request_ids.
    let (mut restarted, _ready) =
        spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    let handoff_resp = send_rpc_value(&mut restarted, &handoff_req(json!(1), TASK_ID));
    assert!(handoff_resp.get("error").is_none());
    let handoff: HandoffEnvelope =
        serde_json::from_value(handoff_resp["result"].clone()).expect("HandoffEnvelope");
    assert!(handoff.validate().is_ok());
    assert_eq!(handoff.from_cycle, 0);
    assert_eq!(handoff.to_cycle, 2);
    assert_eq!(handoff.fencing_epoch.get(), 1);
    assert_eq!(
        handoff.confirmed_progress,
        vec![
            "seq=1:step=1:entry=j-1".to_owned(),
            "seq=2:step=2:entry=j-2".to_owned(),
        ]
    );

    let r_task = send_rpc_value(
        &mut restarted,
        &receipt_req(json!(2), "task.create", K_CREATE),
    );
    let rec_task: OperationReceipt =
        serde_json::from_value(r_task["result"].clone()).expect("task receipt");
    assert_eq!(rec_task.receipt_state, OperationReceiptState::Committed);
    assert_eq!(rec_task.delivery_state, None);

    let r_disp = send_rpc_value(
        &mut restarted,
        &receipt_req(json!(3), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    let rec_disp: OperationReceipt =
        serde_json::from_value(r_disp["result"].clone()).expect("dispatch receipt");
    assert_eq!(rec_disp.receipt_state, OperationReceiptState::Committed);
    assert_eq!(rec_disp.delivery_state, Some(DeliveryState::Acked));
    assert_eq!(r_disp["result"]["result"]["reservation_state"], "settled");
    assert!(r_disp["result"]["result"]
        .get("reconciliation_required")
        .is_none());

    let replay_submit = send_rpc_value(
        &mut restarted,
        &submit_req(json!("replay-new-id"), OP_PROTECTED_1, valid_params()),
    );
    assert!(replay_submit.get("error").is_none(), "{replay_submit}");
    assert_eq!(replay_submit["result"]["status"], "delivered");
    assert_eq!(replay_submit["result"]["reservation_state"], "settled");
    assert_eq!(replay_submit["result"]["settlement_status"], "settled");
    assert_eq!(replay_submit["result"]["replayed"], true);
    assert_eq!(
        replay_submit["result"]["confirmation_id"],
        delivered["result"]["confirmation_id"]
    );

    let replay_create = send_rpc_value(
        &mut restarted,
        &create_req(json!("replay-create-id"), K_CREATE, TASK_ID, "stage3 goal"),
    );
    assert_eq!(replay_create["result"], created["result"]);

    let mut mutated = valid_params();
    mutated["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
    let conflict = send_rpc_value(
        &mut restarted,
        &submit_req(json!(4), OP_PROTECTED_1, mutated),
    );
    assert_error(&conflict, 4, RpcErrorCode::IDEMPOTENCY_CONFLICT);
    assert!(conflict["error"].get("data").is_none());

    shutdown_authorized(restarted.client(), 5);
    assert!(restarted.wait_exit(EXIT_TIMEOUT).success());

    assert_eq!(read_receiver_records(&profile).len(), 1);
    assert_eq!(inspect_protected_counts(&profile).dispatch_settlements, 1);
    assert_eq!(inspect_protected_counts(&profile).dispatch_outbox, 1);
    assert_eq!(
        inspect_binding_spend(&profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );
    let stderr = restarted.stderr_text();
    let key_hex = to_lower_hex(&profile.key);
    let hmac_hex = to_lower_hex(&hmac);
    for forbidden in [&key_hex, &hmac_hex, &OP_PROTECTED_1.to_owned()] {
        assert!(!stderr.contains(forbidden), "stderr leaked marker");
    }
    let raw_db = file_bytes(&profile.db_path());
    assert!(!contains_subslice(&raw_db, &profile.key));
    assert!(!contains_subslice(&raw_db, &hmac));
    assert!(!contains_subslice(&raw_db, key_hex.as_bytes()));
    assert!(!contains_subslice(&raw_db, hmac_hex.as_bytes()));
}

#[test]
fn stage3_unknown_outcome_after_first_byte_holds_reserve_and_late_ack_settles_once() {
    // Sub-case A: crash strictly after FirstByte + receiver fsync, before record_outcome/settle.
    let crash_profile = TestProfile::new("s3crsh");
    let crash_hmac = hmac_key_for(&crash_profile, "hmac-s3crsh");
    let mut crash_opts = V3Opts::create_new(Some(SUBJECT));
    crash_opts.fault_code = FAULT_EXIT_AFTER_DISPATCH_WRITE;
    let (mut crash_daemon, _ready) = spawn_v3_ready(&crash_profile, &crash_hmac, crash_opts);
    send_rpc_expect_eof(
        &mut crash_daemon,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(crash_daemon.wait_exit(EXIT_TIMEOUT).code(), Some(86));

    let rx_records = read_receiver_records(&crash_profile);
    assert_eq!(rx_records.len(), 1);
    let conf_id = rx_records[0]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    assert_eq!(inspect_protected_counts(&crash_profile).reservations, 1);
    assert_eq!(inspect_protected_counts(&crash_profile).dispatch_outbox, 1);
    assert_eq!(inspect_dispatch_outbox_state(&crash_profile), "not_sent");
    assert_eq!(inspect_binding_spend(&crash_profile), (0, 0, 0, 0));

    let (mut restarted, _ready) = spawn_v3_ready(
        &crash_profile,
        &crash_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let r_mid = send_rpc_value(
        &mut restarted,
        &receipt_req(json!(1), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    let rec_mid: OperationReceipt =
        serde_json::from_value(r_mid["result"].clone()).expect("mid receipt");
    assert_eq!(rec_mid.delivery_state, Some(DeliveryState::MaybeSent));
    assert_eq!(
        r_mid["result"]["result"]["reservation_state"],
        "possible_send"
    );
    assert_eq!(
        r_mid["result"]["result"]["outcome_reason"],
        "delivery_outcome_unknown"
    );
    assert_eq!(r_mid["result"]["result"]["reconciliation_required"], true);
    assert_eq!(
        r_mid["result"]["result"]["reconciliation_path"],
        "local_test.protected.settle_ack"
    );

    let replay = send_rpc_value(
        &mut restarted,
        &submit_req(json!("replay-after-fb"), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(replay["id"], json!("replay-after-fb"));
    assert!(replay.get("result").is_none());
    assert_eq!(
        replay["error"]["code"],
        json!(RpcErrorCode::FENCING_CONFLICT.code())
    );
    let replay_msg = replay["error"]["message"].as_str().expect("replay message");
    assert!(!replay_msg.contains("policy denied"), "{replay_msg}");
    assert!(!replay_msg.contains(OP_PROTECTED_1), "{replay_msg}");
    assert!(!replay_msg.contains(&conf_id), "{replay_msg}");
    assert!(replay_msg.contains("post_commit_held"), "{replay_msg}");
    assert!(
        replay_msg.contains("reservation_state=possible_send"),
        "{replay_msg}"
    );
    assert!(replay_msg.contains("operation.get_receipt"), "{replay_msg}");
    assert!(
        replay_msg.contains(PROTECTED_SETTLE_ACK_METHOD),
        "{replay_msg}"
    );
    assert!(replay["error"].get("data").is_none());
    let mut mutated = valid_params();
    mutated["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
    let conflict = send_rpc_value(
        &mut restarted,
        &submit_req(json!(3), OP_PROTECTED_1, mutated),
    );
    assert_error(&conflict, 3, RpcErrorCode::IDEMPOTENCY_CONFLICT);
    let conflict_msg = conflict["error"]["message"]
        .as_str()
        .expect("conflict message");
    assert!(!conflict_msg.contains("policy denied"), "{conflict_msg}");
    assert!(
        conflict_msg.contains("idempotency conflict"),
        "{conflict_msg}"
    );
    shutdown_authorized(restarted.client(), 4);
    assert!(restarted.wait_exit(EXIT_TIMEOUT).success());

    assert_eq!(read_receiver_records(&crash_profile).len(), 1);
    assert_eq!(
        inspect_reservation_state(&crash_profile, OP_PROTECTED_1).0,
        "possible_send"
    );

    // Late ACK on a fresh process closes exactly one settlement and one charge.
    let (mut late_daemon, _ready) = spawn_v3_ready(
        &crash_profile,
        &crash_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let late = send_rpc_value(
        &mut late_daemon,
        &settle_ack_req(json!(1), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(late["result"]["status"], "settled");
    let dup_late = send_rpc_value(
        &mut late_daemon,
        &settle_ack_req(json!(2), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(dup_late["result"]["status"], "duplicate_settled");

    shutdown_authorized(late_daemon.client(), 3);
    assert!(late_daemon.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(read_receiver_records(&crash_profile).len(), 1);
    assert_eq!(
        inspect_protected_counts(&crash_profile).dispatch_settlements,
        1
    );
    assert_eq!(inspect_dispatch_outbox_state(&crash_profile), "acked");
    assert_eq!(
        inspect_binding_spend(&crash_profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );

    // Sub-case B: response lost -> ambiguous outcome -> replay transitions to manual_reconcile
    // without resend -> grant revoked -> late ACK still settles once without restoring grant.
    let lost_profile = TestProfile::new("s3lost");
    let lost_hmac = hmac_key_for(&lost_profile, "hmac-s3lost");
    let mut lost_opts = V3Opts::create_new(Some(SUBJECT));
    lost_opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    let (mut lost_daemon, _ready) = spawn_v3_ready(&lost_profile, &lost_hmac, lost_opts);
    let lost_resp = send_rpc_value(
        &mut lost_daemon,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&lost_resp, 1, RpcErrorCode::INTERNAL_ERROR);
    let lost_msg = lost_resp["error"]["message"]
        .as_str()
        .expect("lost message");
    assert!(!lost_msg.contains("policy denied"), "{lost_msg}");
    assert!(!lost_msg.contains(OP_PROTECTED_1), "{lost_msg}");
    assert!(
        lost_msg.contains("reason=delivery_outcome_unknown"),
        "{lost_msg}"
    );
    assert!(
        lost_msg.contains("reservation_state=possible_send"),
        "{lost_msg}"
    );
    assert!(lost_msg.contains("operation.get_receipt"), "{lost_msg}");
    assert!(lost_msg.contains(PROTECTED_SETTLE_ACK_METHOD), "{lost_msg}");
    assert!(lost_resp["error"].get("data").is_none());
    shutdown_authorized(lost_daemon.client(), 2);
    assert!(lost_daemon.wait_exit(EXIT_TIMEOUT).success());

    assert_eq!(
        inspect_dispatch_state(&lost_profile, OP_PROTECTED_1),
        (
            "unknown".to_owned(),
            "held".to_owned(),
            "unknown".to_owned(),
        )
    );
    let lost_rx = read_receiver_records(&lost_profile);
    assert_eq!(lost_rx.len(), 1);
    let lost_conf = lost_rx[0]["confirmation_id"]
        .as_str()
        .expect("conf id")
        .to_owned();
    assert!(!lost_msg.contains(&lost_conf), "{lost_msg}");

    let (mut lost_replay, _ready) = spawn_v3_ready(
        &lost_profile,
        &lost_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let lost_receipt = send_rpc_value(
        &mut lost_replay,
        &receipt_req(json!(0), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    assert_eq!(lost_receipt["result"]["delivery_state"], "maybe_sent");
    assert_eq!(
        lost_receipt["result"]["result"]["reservation_state"],
        "possible_send"
    );
    assert_eq!(
        lost_receipt["result"]["result"]["outcome_reason"],
        "delivery_outcome_unknown"
    );
    assert_eq!(
        lost_receipt["result"]["result"]["reconciliation_required"],
        true
    );
    assert_eq!(
        lost_receipt["result"]["result"]["reconciliation_path"],
        "local_test.protected.settle_ack"
    );
    let r2 = send_rpc_value(
        &mut lost_replay,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&r2, 1, RpcErrorCode::FENCING_CONFLICT);
    let r2_msg = r2["error"]["message"].as_str().expect("r2 message");
    assert!(!r2_msg.contains("policy denied"), "{r2_msg}");
    assert!(!r2_msg.contains("disputed"), "{r2_msg}");
    assert!(!r2_msg.contains(OP_PROTECTED_1), "{r2_msg}");
    assert!(!r2_msg.contains(&lost_conf), "{r2_msg}");
    assert!(r2_msg.contains("post_commit_held"), "{r2_msg}");
    assert!(
        r2_msg.contains("reservation_state=possible_send"),
        "{r2_msg}"
    );
    assert!(r2_msg.contains("operation.get_receipt"), "{r2_msg}");
    assert!(r2_msg.contains(PROTECTED_SETTLE_ACK_METHOD), "{r2_msg}");
    shutdown_authorized(lost_replay.client(), 2);
    assert!(lost_replay.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(
        inspect_dispatch_state(&lost_profile, OP_PROTECTED_1),
        (
            "manual_reconcile".to_owned(),
            "held".to_owned(),
            "unknown".to_owned(),
        )
    );
    assert_eq!(read_receiver_records(&lost_profile).len(), 1);

    // Revoke grant on restart; late ACK settles once while fresh op_key, replay, and receipt
    // remain denied without leaking reserve state or existence.
    let mut rev_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_opts.flags |= FLAG_REVOKE_GRANT;
    let (mut rev_daemon, _ready) = spawn_v3_ready(&lost_profile, &lost_hmac, rev_opts);
    let fresh_denied = send_rpc_value(
        &mut rev_daemon,
        &submit_req(json!(1), OP_PROTECTED_2, valid_params()),
    );
    assert_error(&fresh_denied, 1, RpcErrorCode::POLICY_DENIED);
    for (id, req) in [
        (10u64, submit_req(json!(10), OP_PROTECTED_1, valid_params())),
        (
            11,
            receipt_req(json!(11), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
    ] {
        let hidden = send_rpc_value(&mut rev_daemon, &req);
        assert_error(&hidden, id, RpcErrorCode::POLICY_DENIED);
        assert_eq!(hidden["error"]["message"], "policy denied");
        assert!(hidden.get("result").is_none());
        assert!(hidden["error"].get("data").is_none());
        let hidden_text = hidden.to_string();
        assert!(!hidden_text.contains(&lost_conf));
        assert!(!hidden_text.contains("reservation_state"));
        assert!(!hidden_text.contains("possible_send"));
    }
    // Forged confirmation_id, undercharged spend, and mismatched tokens/steps are rejected before
    // `settle_ack_checked_tx` without settling or releasing the held reserve.
    for (id, conf, usd, tokens, steps) in [
        (2u64, "invented-ack", REQ_USD_MICROS, REQ_TOKENS, REQ_STEPS),
        (3, lost_conf.as_str(), 1, REQ_TOKENS, REQ_STEPS),
        (
            4,
            lost_conf.as_str(),
            REQ_USD_MICROS,
            REQ_TOKENS + 1,
            REQ_STEPS,
        ),
        (
            5,
            lost_conf.as_str(),
            REQ_USD_MICROS,
            REQ_TOKENS,
            REQ_STEPS + 1,
        ),
    ] {
        let bad = send_rpc_value(
            &mut rev_daemon,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": PROTECTED_SETTLE_ACK_METHOD,
                "operation_key": OP_PROTECTED_1,
                "params": {
                    "confirmation_id": conf,
                    "actual_usd_micros": usd,
                    "actual_tokens": tokens,
                    "actual_steps": steps,
                },
            }),
        );
        assert_error(&bad, id, RpcErrorCode::FENCING_CONFLICT);
        assert!(bad["error"].get("data").is_none());
    }
    let late_rev = send_rpc_value(
        &mut rev_daemon,
        &settle_ack_req(json!(6), OP_PROTECTED_1, &lost_conf, REQ_USD_MICROS),
    );
    assert_eq!(late_rev["result"]["status"], "settled");
    shutdown_authorized(rev_daemon.client(), 7);
    assert!(rev_daemon.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_settle_event_reason(
        &rev_daemon.stderr_text(),
        "receiver_receipt_mismatch",
        true
    ));
    assert_eq!(read_receiver_records(&lost_profile).len(), 1);
    assert_eq!(
        inspect_protected_counts(&lost_profile).dispatch_settlements,
        1
    );
    assert_eq!(
        inspect_binding_spend(&lost_profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );
}

#[test]
fn stage3_crash_after_commit_before_first_byte_and_post_settle_replay() {
    // A. Crash strictly after SQLCipher COMMIT, before FirstByte/receiver write.
    let pre_fb = TestProfile::new("s3pfb");
    let pre_fb_hmac = hmac_key_for(&pre_fb, "hmac-s3pfb");
    let mut pre_fb_opts = V3Opts::create_new(Some(SUBJECT));
    pre_fb_opts.fault_code = FAULT_EXIT_AFTER_COMMIT_BEFORE_FIRST_BYTE;
    let (mut d1, _ready) = spawn_v3_ready(&pre_fb, &pre_fb_hmac, pre_fb_opts);
    send_rpc_expect_eof(
        &mut d1,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(d1.wait_exit(EXIT_TIMEOUT).code(), Some(86));
    assert!(read_receiver_records(&pre_fb).is_empty());
    assert_eq!(inspect_protected_counts(&pre_fb).reservations, 1);
    assert_eq!(inspect_protected_counts(&pre_fb).dispatch_outbox, 1);

    let (mut d1_rst, _ready) =
        spawn_v3_ready(&pre_fb, &pre_fb_hmac, V3Opts::open_existing(Some(SUBJECT)));
    // Astra P1 repro: client cannot fabricate an ACK when the receiver has no record.
    let invented_ack = send_rpc_value(
        &mut d1_rst,
        &settle_ack_req(json!(1), OP_PROTECTED_1, "invented-ack", 1),
    );
    assert_error(&invented_ack, 1, RpcErrorCode::FENCING_CONFLICT);
    assert!(invented_ack.get("result").is_none());
    assert!(invented_ack["error"].get("data").is_none());
    let rec_after_fake = send_rpc_value(
        &mut d1_rst,
        &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    let rec_mid_pfb: OperationReceipt =
        serde_json::from_value(rec_after_fake["result"].clone()).expect("pfb receipt");
    assert_eq!(rec_mid_pfb.delivery_state, Some(DeliveryState::MaybeSent));
    assert_eq!(
        rec_after_fake["result"]["result"]["reservation_state"],
        "possible_send"
    );
    assert_eq!(
        rec_after_fake["result"]["result"]["reconciliation_path"],
        "manual_reconcile"
    );
    let replay_pfb = send_rpc_value(
        &mut d1_rst,
        &submit_req(json!(3), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&replay_pfb, 3, RpcErrorCode::FENCING_CONFLICT);
    let message = replay_pfb["error"]["message"].as_str().expect("guidance");
    assert!(message.contains("reservation_state=possible_send"));
    assert!(message.contains("manual reconciliation"));
    assert!(!message.contains(PROTECTED_SETTLE_ACK_METHOD));
    shutdown_authorized(d1_rst.client(), 4);
    assert!(d1_rst.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_settle_event_reason(
        &d1_rst.stderr_text(),
        "receiver_receipt_missing",
        true
    ));
    assert!(read_receiver_records(&pre_fb).is_empty());
    assert_eq!(inspect_protected_counts(&pre_fb).dispatch_settlements, 0);
    assert_eq!(
        inspect_reservation_state(&pre_fb, OP_PROTECTED_1).0,
        "possible_send"
    );
    assert_eq!(inspect_binding_spend(&pre_fb), (0, 0, 0, 0));

    // B. Crash strictly after settle_ack COMMIT before RPC reply -> replay returns settled result.
    let post_settle = TestProfile::new("s3pst");
    let post_hmac = hmac_key_for(&post_settle, "hmac-s3pst");
    let mut post_opts = V3Opts::create_new(Some(SUBJECT));
    post_opts.fault_code = FAULT_EXIT_AFTER_SETTLE_BEFORE_REPLY;
    let (mut d2, _ready) = spawn_v3_ready(&post_settle, &post_hmac, post_opts);
    send_rpc_expect_eof(
        &mut d2,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(d2.wait_exit(EXIT_TIMEOUT).code(), Some(86));
    assert_eq!(read_receiver_records(&post_settle).len(), 1);
    let (mut d2_rst, _ready) = spawn_v3_ready(
        &post_settle,
        &post_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let replay_set = send_rpc_value(
        &mut d2_rst,
        &submit_req(json!(99), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(replay_set["result"]["status"], "delivered");
    assert_eq!(replay_set["result"]["reservation_state"], "settled");
    assert_eq!(replay_set["result"]["replayed"], true);
    shutdown_authorized(d2_rst.client(), 100);
    assert!(d2_rst.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(read_receiver_records(&post_settle).len(), 1);
    assert_eq!(
        inspect_protected_counts(&post_settle).dispatch_settlements,
        1
    );

    // C. Crash strictly after task.create COMMIT before reply -> replay returns exact TaskRecord.
    let task_crash = TestProfile::new("s3tsk");
    let task_hmac = hmac_key_for(&task_crash, "hmac-s3tsk");
    let mut task_opts = V3Opts::create_new(Some(SUBJECT));
    task_opts.fault_code = FAULT_EXIT_AFTER_TASK_COMMIT_BEFORE_REPLY;
    let (mut d3, _ready) = spawn_v3_ready(&task_crash, &task_hmac, task_opts);
    send_rpc_expect_eof(
        &mut d3,
        &create_req(json!(1), K_CREATE, TASK_ID, "crash task"),
    );
    assert_eq!(d3.wait_exit(EXIT_TIMEOUT).code(), Some(86));
    let (mut d3_rst, _ready) = spawn_v3_ready(
        &task_crash,
        &task_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let replayed_task = send_rpc_value(
        &mut d3_rst,
        &create_req(json!(2), K_CREATE, TASK_ID, "crash task"),
    );
    assert!(replayed_task.get("error").is_none());
    assert_eq!(replayed_task["result"]["spec"]["task_id"], TASK_ID);
    shutdown_authorized(d3_rst.client(), 3);
    assert!(d3_rst.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_protected_counts(&task_crash).dispatch_outbox, 0);
}

#[test]
fn stage3_late_ack_overrun_disputes_and_locks_budget() {
    let profile = TestProfile::new("s3ovr");
    let hmac = hmac_key_for(&profile, "hmac-s3ovr");
    let mut opts = V3Opts::create_new(Some(SUBJECT));
    opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    let (mut daemon, _ready) = spawn_v3_ready(&profile, &hmac, opts);
    let resp = send_rpc_value(
        &mut daemon,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&resp, 1, RpcErrorCode::INTERNAL_ERROR);
    let mut records = read_receiver_records(&profile);
    let conf_id = records[0]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();
    // Client alone cannot trigger a budget dispute/lock with an invented overrun amount.
    let forged_overrun = send_rpc_value(
        &mut daemon,
        &settle_ack_req(json!(2), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS + 1),
    );
    assert_error(&forged_overrun, 2, RpcErrorCode::FENCING_CONFLICT);
    assert!(forged_overrun["error"].get("data").is_none());
    shutdown_authorized(daemon.client(), 3);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
    let d1_stderr = daemon.stderr_text();
    assert!(has_settle_event_reason(
        &d1_stderr,
        "receiver_receipt_mismatch",
        true
    ));
    assert!(!has_settle_event_reason(
        &d1_stderr,
        "budget_disputed",
        true
    ));
    assert_eq!(inspect_binding_spend(&profile).3, 0);
    assert_eq!(
        inspect_dispatch_state(&profile, OP_PROTECTED_1),
        (
            "unknown".to_owned(),
            "held".to_owned(),
            "unknown".to_owned(),
        )
    );

    // Model a real receiver-side overrun by recording actual cost above the reservation.
    records[0]["usd_micros"] = json!(REQ_USD_MICROS + 1);
    rewrite_receiver_records(&profile, &records);

    let (mut overrun_daemon, _ready) =
        spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    let overrun = send_rpc_value(
        &mut overrun_daemon,
        &settle_ack_req(json!(1), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS + 1),
    );
    assert_error(&overrun, 1, RpcErrorCode::FENCING_CONFLICT);
    let overrun_receipt = send_rpc_value(
        &mut overrun_daemon,
        &receipt_req(json!(3), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    assert_eq!(overrun_receipt["result"]["delivery_state"], "maybe_sent");
    assert_eq!(
        overrun_receipt["result"]["result"]["reservation_state"],
        "disputed"
    );
    assert_eq!(
        overrun_receipt["result"]["result"]["outcome_reason"],
        "settlement_disputed"
    );
    assert_eq!(
        overrun_receipt["result"]["result"]["reconciliation_required"],
        true
    );
    assert_eq!(
        overrun_receipt["result"]["result"]["reconciliation_path"],
        "manual_reconcile"
    );
    let overrun_replay = send_rpc_value(
        &mut overrun_daemon,
        &submit_req(json!(4), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&overrun_replay, 4, RpcErrorCode::FENCING_CONFLICT);
    let overrun_msg = overrun_replay["error"]["message"]
        .as_str()
        .expect("overrun replay message");
    assert!(!overrun_msg.contains("policy denied"), "{overrun_msg}");
    assert!(!overrun_msg.contains("post_commit_held"), "{overrun_msg}");
    assert!(!overrun_msg.contains("possible_send"), "{overrun_msg}");
    // This profile is blocked *before* looking up any key. Only the authenticated receipt
    // above may disclose the specific dispute, even to the same caller.
    assert!(overrun_msg.contains("admission_blocked"), "{overrun_msg}");
    assert!(
        overrun_msg.contains("reservation_state=unknown"),
        "{overrun_msg}"
    );
    assert!(
        overrun_msg.contains("Manual reconciliation"),
        "{overrun_msg}"
    );
    assert!(!overrun_msg.contains(PROTECTED_SETTLE_ACK_METHOD));
    let blocked_new = send_rpc_value(
        &mut overrun_daemon,
        &submit_req(json!(5), OP_PROTECTED_2, valid_params()),
    );
    assert_error(&blocked_new, 5, RpcErrorCode::FENCING_CONFLICT);
    assert_eq!(blocked_new["error"], overrun_replay["error"]);
    assert!(
        overrun_msg.contains("operation.get_receipt"),
        "{overrun_msg}"
    );
    shutdown_authorized(overrun_daemon.client(), 2);
    assert!(overrun_daemon.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_settle_event_reason(
        &overrun_daemon.stderr_text(),
        "budget_disputed",
        true
    ));
    assert_eq!(inspect_binding_spend(&profile).3, 1);
    assert_eq!(
        inspect_dispatch_state(&profile, OP_PROTECTED_1),
        (
            "manual_reconcile".to_owned(),
            "held".to_owned(),
            "disputed".to_owned(),
        )
    );
}

#[test]
fn stage3_single_parameter_mutations_and_spoofing_leave_zero_effects() {
    let profile = TestProfile::new("s3mut");
    let hmac_key = hmac_key_for(&profile, "hmac-s3mut");
    let (mut daemon, _ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::create_new(Some(SUBJECT)));

    let mutations: Vec<(&str, &str, Value, RpcErrorCode)> = vec![
        (
            "origin",
            "origin",
            json!("https://evil.example"),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "method",
            "method",
            json!("DELETE"),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "path",
            "path",
            json!("/local-test/other"),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "intent",
            "operation_intent",
            json!("other:Intent"),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "body",
            "body_sha256",
            json!(to_lower_hex(&sha256_bytes(b"mutated-body"))),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "amount",
            "amount_usd_micros",
            json!(REQ_USD_MICROS + 1),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "tokens",
            "tokens",
            json!(REQ_TOKENS + 1),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "steps",
            "steps",
            json!(REQ_STEPS + 1),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "bank_card",
            "sensitivity_class",
            json!("bank_card"),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "taint",
            "taint_level",
            json!("untrusted_web"),
            RpcErrorCode::POLICY_DENIED,
        ),
        (
            "peer_scope",
            "peer_scope",
            json!("guest_peer"),
            RpcErrorCode::POLICY_DENIED,
        ),
    ];

    let mut next_id = 1u64;
    for (label, field, value, expected_code) in mutations {
        let mut params = valid_params();
        params[field] = value;
        let op_key = format!("opk-mut-{next_id:020}");
        let resp = send_rpc_value(&mut daemon, &submit_req(json!(next_id), &op_key, params));
        assert_error(&resp, next_id, expected_code);
        assert!(resp["error"].get("data").is_none(), "{label}: {resp}");
        next_id += 1;
    }

    let mut top_spoof = submit_req(json!(next_id), OP_PROTECTED_2, valid_params());
    top_spoof["profile_id"] = json!("other-profile");
    assert_error(
        &send_rpc_value(&mut daemon, &top_spoof),
        next_id,
        RpcErrorCode::INVALID_REQUEST,
    );
    next_id += 1;

    for key in [
        "profile_id",
        "owner_user_id",
        "grant_id",
        "binding_id",
        "policy_sha256",
        "fencing_epoch",
        "authority_revision",
        "approval_id",
        "consent",
    ] {
        let mut params = valid_params();
        params[key] = json!("spoofed");
        let resp = send_rpc_value(
            &mut daemon,
            &submit_req(json!(next_id), OP_PROTECTED_2, params),
        );
        assert_error(&resp, next_id, RpcErrorCode::INVALID_PARAMS);
        next_id += 1;
    }

    let same_id = send_rpc_value(
        &mut daemon,
        &submit_req(json!(OP_PROTECTED_2), OP_PROTECTED_2, valid_params()),
    );
    assert_eq!(same_id["id"], json!(OP_PROTECTED_2));
    assert_eq!(
        same_id["error"]["code"],
        json!(RpcErrorCode::INVALID_PARAMS.code())
    );

    let mut bad_ack = settle_ack_req(json!(next_id), OP_PROTECTED_2, "conf-1", REQ_USD_MICROS);
    bad_ack["params"]["profile_id"] = json!("other-profile");
    assert_error(
        &send_rpc_value(&mut daemon, &bad_ack),
        next_id,
        RpcErrorCode::INVALID_PARAMS,
    );
    next_id += 1;

    let notif = json!({
        "jsonrpc": "2.0",
        "method": PROTECTED_SUBMIT_METHOD,
        "operation_key": OP_PROTECTED_2,
        "params": valid_params(),
    });
    let mut wire = serde_json::to_vec(&notif).expect("serialize notif");
    wire.push(b'\n');
    send_raw_line(daemon.client(), &wire);
    assert_health(daemon.client(), next_id);

    shutdown_authorized(daemon.client(), next_id + 1);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let counts = inspect_protected_counts(&profile);
    assert!(read_receiver_records(&profile).is_empty());
    assert_eq!(counts.reservations, 0);
    assert_eq!(counts.dispatch_events, 0);
    assert_eq!(counts.dispatch_attempts, 0);
    assert_eq!(counts.dispatch_settlements, 0);
    assert_eq!(counts.dispatch_outbox, 0);
    assert_eq!(counts.outbox, 1);
}

#[test]
fn stage3_revocation_cedar_fault_absent_subject_and_isolation() {
    let profile = TestProfile::new("s3rev");
    let hmac_key = hmac_key_for(&profile, "hmac-s3rev");
    let (mut init_daemon, _ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(init_daemon.client(), 1);
    assert!(init_daemon.wait_exit(EXIT_TIMEOUT).success());

    // 1. Absent subject denies protected/task/policy/shutdown (with and without id).
    let (mut absent, absent_ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::open_existing(None));
    assert_eq!(absent_ready["restore_generation_epoch"], 1);
    assert_eq!(absent_ready["restore_mode"], "safe_mode");
    assert_eq!(absent_ready["dispatch_generation"], 1);
    assert_health(absent.client(), 1);
    assert_error(
        &send_rpc_value(
            &mut absent,
            &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
        ),
        2,
        RpcErrorCode::POLICY_DENIED,
    );
    assert_error(
        &send_rpc_value(
            &mut absent,
            &settle_ack_req(json!(3), OP_PROTECTED_1, "conf-1", REQ_USD_MICROS),
        ),
        3,
        RpcErrorCode::POLICY_DENIED,
    );
    assert_error(
        &send_rpc_value(
            &mut absent,
            &create_req(json!(4), K_CREATE, TASK_ID, "goal"),
        ),
        4,
        RpcErrorCode::POLICY_DENIED,
    );
    assert_error(
        &rpc_call(absent.client(), 5, "system.shutdown", None),
        5,
        RpcErrorCode::POLICY_DENIED,
    );
    send_raw_line(
        absent.client(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"system.shutdown\"}\n",
    );
    assert_health(absent.client(), 6);
    absent.close_client();
    assert!(absent.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &absent.stderr_text(),
        "no_confirmed_subject"
    ));

    // 2. Wrong owner fails closed before ready.
    let mut wrong_owner = spawn_v3(
        &profile,
        &hmac_key,
        V3Opts::open_existing(Some("otherowner1")),
    );
    assert_ready_failure(&mut wrong_owner, EXIT_TIMEOUT);

    // 3. Stale independent binding anchor denied with zero effects.
    let mut stale_opts = V3Opts::open_existing(Some(SUBJECT));
    stale_opts.flags |= FLAG_STALE_BINDING_ANCHOR;
    let (mut stale, _ready) = spawn_v3_ready(&profile, &hmac_key, stale_opts);
    assert_error(
        &send_rpc_value(
            &mut stale,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    shutdown_authorized(stale.client(), 2);
    assert!(stale.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &stale.stderr_text(),
        "hmac_or_binding_invalid"
    ));

    // 4a. Real Cedar evaluation fault (IntegerOverflow suppressing raw Allow) is distinct from revocation.
    let mut cedar_opts = V3Opts::open_existing(Some(SUBJECT));
    cedar_opts.flags |= FLAG_CEDAR_FAULT;
    let (mut cedar, _ready) = spawn_v3_ready(&profile, &hmac_key, cedar_opts);
    assert_error(
        &send_rpc_value(
            &mut cedar,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    assert_error(
        &rpc_call(cedar.client(), 2, "vault.resolve_ref", None),
        2,
        RpcErrorCode::METHOD_NOT_FOUND,
    );
    shutdown_authorized(cedar.client(), 3);
    assert!(cedar.wait_exit(EXIT_TIMEOUT).success());
    let cedar_stderr = cedar.stderr_text();
    assert!(has_cedar_fault_reason(&cedar_stderr, "integer_overflow"));
    assert!(!has_denied_reason(&cedar_stderr, "revoked"));

    // 4b. PolicyStore action revocation denied; unsupported method never falls back to mock.
    let mut action_rev_opts = V3Opts::open_existing(Some(SUBJECT));
    action_rev_opts.flags |= FLAG_REVOKE_POLICY_ACTION;
    let (mut action_rev, _ready) = spawn_v3_ready(&profile, &hmac_key, action_rev_opts);
    assert_error(
        &send_rpc_value(
            &mut action_rev,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    assert_error(
        &rpc_call(action_rev.client(), 2, "vault.resolve_ref", None),
        2,
        RpcErrorCode::METHOD_NOT_FOUND,
    );
    shutdown_authorized(action_rev.client(), 3);
    assert!(action_rev.wait_exit(EXIT_TIMEOUT).success());
    let action_rev_stderr = action_rev.stderr_text();
    assert!(has_denied_reason(&action_rev_stderr, "revoked"));
    assert!(!has_denied_reason(
        &action_rev_stderr,
        "cedar_evaluation_fault"
    ));

    // 5. Revoked grant persists across restart with zero effects.
    let mut rev_grant_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_grant_opts.flags |= FLAG_REVOKE_GRANT;
    let (mut rev_grant, _ready) = spawn_v3_ready(&profile, &hmac_key, rev_grant_opts);
    assert_error(
        &send_rpc_value(
            &mut rev_grant,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    shutdown_authorized(rev_grant.client(), 2);
    assert!(rev_grant.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&rev_grant.stderr_text(), "revoked"));
    assert_eq!(
        inspect_grant_revocation(&profile),
        (1, "revoked".to_owned(), "LOCAL_TEST_REVOKED".to_owned())
    );
    assert_eq!(inspect_binding_state(&profile), (1, 1, 0, 0));

    let (mut rev_grant_after, _ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::open_existing(Some(SUBJECT)));
    assert_error(
        &send_rpc_value(
            &mut rev_grant_after,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    shutdown_authorized(rev_grant_after.client(), 2);
    assert!(rev_grant_after.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&rev_grant_after.stderr_text(), "revoked"));

    let counts = inspect_protected_counts(&profile);
    assert_eq!(counts.grant_revocations, 1);
    assert_eq!(counts.trust_journal, 1);
    assert_eq!(counts.reservations, 0);
    assert_eq!(counts.dispatch_events, 0);
    assert_eq!(counts.dispatch_outbox, 0);
    assert!(read_receiver_records(&profile).is_empty());

    let inspect_grant_revoke_rows = |p: &TestProfile| -> (i64, i64, i64, i64) {
        let mut storage = open_profile_db(p);
        let rows = storage
            .with_transaction(|tx| {
                let rev = tx
                    .query_row("SELECT COUNT(*) FROM guanxi_grant_revocations;", &[])?
                    .get_i64(0)?;
                let audit = tx
                    .query_row(
                        "SELECT COUNT(*) FROM guanxi_grant_audit WHERE event_kind = 'revoke';",
                        &[],
                    )?
                    .get_i64(0)?;
                let receipt = tx
                    .query_row(
                        "SELECT COUNT(*) FROM atomic_receipts WHERE method = 'grant.revoke';",
                        &[],
                    )?
                    .get_i64(0)?;
                let outbox = tx
                    .query_row(
                        "SELECT COUNT(*) FROM atomic_outbox WHERE topic = 'grant.revoked';",
                        &[],
                    )?
                    .get_i64(0)?;
                Ok((rev, audit, receipt, outbox))
            })
            .expect("inspect grant revoke rows");
        storage.close().expect("close DB");
        rows
    };
    assert_eq!(inspect_grant_revoke_rows(&profile), (1, 1, 1, 1));

    // Replaying FLAG_REVOKE_GRANT on restart is idempotent (no duplicate audit/outbox/receipt).
    let (mut rev_grant_repeat, _ready) = spawn_v3_ready(&profile, &hmac_key, rev_grant_opts);
    assert_error(
        &send_rpc_value(
            &mut rev_grant_repeat,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    shutdown_authorized(rev_grant_repeat.client(), 2);
    assert!(rev_grant_repeat.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &rev_grant_repeat.stderr_text(),
        "revoked"
    ));
    assert_eq!(inspect_grant_revoke_rows(&profile), (1, 1, 1, 1));

    // 6. Revoked binding on isolated profile persists across restart with zero effects.
    let bind_profile = TestProfile::new("s3rvb");
    let bind_hmac = hmac_key_for(&bind_profile, "hmac-s3rvb");
    let (mut bind_init, _ready) =
        spawn_v3_ready(&bind_profile, &bind_hmac, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(bind_init.client(), 1);
    assert!(bind_init.wait_exit(EXIT_TIMEOUT).success());

    let mut rev_bind_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_bind_opts.flags |= FLAG_REVOKE_BINDING;
    let (mut rev_bind, _ready) = spawn_v3_ready(&bind_profile, &bind_hmac, rev_bind_opts);
    assert_error(
        &send_rpc_value(
            &mut rev_bind,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    shutdown_authorized(rev_bind.client(), 2);
    assert!(rev_bind.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&rev_bind.stderr_text(), "revoked"));
    assert_eq!(inspect_binding_state(&bind_profile), (2, 2, 1, 1));

    let (mut rev_bind_after, _ready) = spawn_v3_ready(
        &bind_profile,
        &bind_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    assert_error(
        &send_rpc_value(
            &mut rev_bind_after,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::POLICY_DENIED,
    );
    shutdown_authorized(rev_bind_after.client(), 2);
    assert!(rev_bind_after.wait_exit(EXIT_TIMEOUT).success());
    let rev_bind_after_stderr = rev_bind_after.stderr_text();
    assert!(has_denied_reason(&rev_bind_after_stderr, "revoked"));
    assert!(!has_denied_reason(
        &rev_bind_after_stderr,
        "hmac_or_binding_invalid"
    ));
    let bind_key_hex = to_lower_hex(&bind_profile.key);
    let bind_hmac_hex = to_lower_hex(&bind_hmac);
    for forbidden in [
        bind_key_hex.as_str(),
        bind_hmac_hex.as_str(),
        OP_PROTECTED_1,
    ] {
        assert!(
            !rev_bind_after_stderr.contains(forbidden),
            "stderr leaked marker"
        );
    }
    let bind_counts = inspect_protected_counts(&bind_profile);
    assert_eq!(bind_counts.grant_revocations, 0);
    assert_eq!(bind_counts.trust_journal, 2);
    assert_eq!(bind_counts.outbox, 2);
    assert_eq!(bind_counts.dispatch_outbox, 0);
    assert_eq!(bind_counts.reservations, 0);
    assert_eq!(bind_counts.dispatch_events, 0);
    assert!(read_receiver_records(&bind_profile).is_empty());
}

#[test]
fn stage3_startup_failures_before_ready_epoch_hmac_owner_and_v1_v2() {
    let bad_profile = TestProfile::new("s3bad");
    let good_hmac = hmac_key_for(&bad_profile, "hmac-s3bad");
    for (label, sql_key, hmac, opts) in [
        (
            "zero-hmac",
            bad_profile.key,
            [0u8; 32],
            V3Opts::create_new(Some(SUBJECT)),
        ),
        (
            "same-key",
            bad_profile.key,
            bad_profile.key,
            V3Opts::create_new(Some(SUBJECT)),
        ),
        (
            "no-subject-create",
            bad_profile.key,
            good_hmac,
            V3Opts::create_new(None),
        ),
        (
            "bad-epoch-create",
            bad_profile.key,
            good_hmac,
            V3Opts {
                expected_restore_epoch: 2,
                ..V3Opts::create_new(Some(SUBJECT))
            },
        ),
        (
            "missing-opt-in",
            bad_profile.key,
            good_hmac,
            V3Opts {
                flags: 0,
                ..V3Opts::create_new(Some(SUBJECT))
            },
        ),
        (
            "bad-fault",
            bad_profile.key,
            good_hmac,
            V3Opts {
                fault_code: 99,
                ..V3Opts::create_new(Some(SUBJECT))
            },
        ),
    ] {
        let mut daemon = spawn_v3_with_keys(&bad_profile, &sql_key, &hmac, opts);
        assert_ready_failure(&mut daemon, EXIT_TIMEOUT);
        assert!(!bad_profile.dir.exists(), "{label} created profile dir");
    }

    let mut trunc_payload = Vec::with_capacity(50);
    trunc_payload.extend_from_slice(b"GXLP");
    trunc_payload.push(3);
    trunc_payload.push(0);
    trunc_payload.push(1);
    trunc_payload.push(8);
    trunc_payload.extend_from_slice(&bad_profile.key);
    trunc_payload.extend_from_slice(b"abcd1234");
    trunc_payload.push(20);
    trunc_payload.push(b'a');
    let mut trunc_frame = Vec::with_capacity(trunc_payload.len() + 2);
    trunc_frame.extend_from_slice(&(trunc_payload.len() as u16).to_be_bytes());
    trunc_frame.extend_from_slice(&trunc_payload);
    let mut trunc_cmd = base_command();
    trunc_cmd.stdin(Stdio::piped());
    let mut trunc = spawn_with_pair(trunc_cmd);
    trunc.write_stdin(&trunc_frame);
    trunc.close_stdin();
    assert_ready_failure(&mut trunc, EXIT_TIMEOUT);
    let trunc_stderr = trunc.stderr_text();
    assert!(trunc_stderr.contains("bootstrap payload is truncated"));
    assert!(!trunc_stderr.contains("panicked"));
    assert!(!bad_profile.dir.exists());

    // Live profile blocks second owner, wrong HMAC, stale epoch, dispatch epoch desync, revoked build.
    let profile = TestProfile::new("s3fail");
    let hmac_key = hmac_key_for(&profile, "hmac-s3fail");
    let (mut first, _ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::create_new(Some(SUBJECT)));
    let mut second = spawn_v3(&profile, &hmac_key, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut second, EXIT_TIMEOUT);
    shutdown_authorized(first.client(), 1);
    assert!(first.wait_exit(EXIT_TIMEOUT).success());

    let wrong_hmac = wrong_hmac_key(&hmac_key, &profile.key);
    let mut bad_hmac = spawn_v3(&profile, &wrong_hmac, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut bad_hmac, EXIT_TIMEOUT);
    assert!(bad_hmac
        .stderr_text()
        .contains("domain trust binding hmac verification failed"));

    for bad_epoch in [0u8, 2u8] {
        let mut opts = V3Opts::open_existing(Some(SUBJECT));
        opts.expected_restore_epoch = bad_epoch;
        let mut stale = spawn_v3(&profile, &hmac_key, opts);
        assert_ready_failure(&mut stale, EXIT_TIMEOUT);
        if bad_epoch == 2 {
            assert!(stale.stderr_text().contains("restore:fencing_conflict"));
        }
    }

    // Dispatch generation > restore epoch fails closed via verify_admission_epoch_tx.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_dispatch_meta SET generation = 9 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("inject dispatch desync");
        storage.close().expect("close DB");
    }
    let mut desync = spawn_v3(&profile, &hmac_key, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut desync, EXIT_TIMEOUT);
    assert!(desync.stderr_text().contains("restore:state_corrupt"));

    // Restore epoch 2 with dispatch generation 1 syncs via dispatch::advance_generation_tx (1 -> 2).
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_dispatch_meta SET generation = 1 WHERE singleton_id = 1;",
                    &[],
                )?;
                tx.execute(
                    "UPDATE restore_meta SET generation_epoch = 2 WHERE singleton_id = 1;",
                    &[],
                )?;
                tx.execute(
                    "UPDATE restore_boot SET attempt_epoch = 2 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("prepare epoch catch-up");
        storage.close().expect("close DB");
    }
    let mut sync_opts = V3Opts::open_existing(Some(SUBJECT));
    sync_opts.expected_restore_epoch = 2;
    let (mut synced, synced_ready) = spawn_v3_ready(&profile, &hmac_key, sync_opts);
    assert_eq!(synced_ready["restore_generation_epoch"], 2);
    assert_eq!(synced_ready["dispatch_generation"], 2);
    shutdown_authorized(synced.client(), 1);
    assert!(synced.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_dispatch_meta_gen(&profile), 2);

    // Revoked build durably transitions `#108` to `protected` (epoch 3, admission closed).
    let mut revoked_build_opts = V3Opts::open_existing(Some(SUBJECT));
    revoked_build_opts.flags |= FLAG_REVOKE_BUILD;
    revoked_build_opts.expected_restore_epoch = 2;
    let mut rev_build = spawn_v3(&profile, &hmac_key, revoked_build_opts);
    assert_ready_failure(&mut rev_build, EXIT_TIMEOUT);
    assert!(rev_build
        .stderr_text()
        .contains("restore build revoked or entered protected mode"));
    assert_eq!(
        inspect_restore_state(&profile),
        ("protected".to_owned(), 0, 3, "revoked_build".to_owned())
    );
    let mut reopen_protected = spawn_v3(&profile, &hmac_key, sync_opts);
    assert_ready_failure(&mut reopen_protected, EXIT_TIMEOUT);
    assert!(reopen_protected
        .stderr_text()
        .contains("restore build revoked or entered protected mode"));

    // Corrupted DB fails before ready without deleting the profile.
    fs::write(profile.db_path(), b"corrupted-stage3-bytes").expect("corrupt db");
    fs::set_permissions(profile.db_path(), fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let mut corrupt = spawn_v3(&profile, &hmac_key, sync_opts);
    assert_ready_failure(&mut corrupt, EXIT_TIMEOUT);
    assert!(profile.db_path().exists());

    // Absent-subject OpenExisting never bypasses HMAC, epoch, revocation, or build checks.
    let no_subj = TestProfile::new("s3ns");
    let no_subj_hmac = hmac_key_for(&no_subj, "hmac-s3ns");
    let (mut ns_init, _ready) =
        spawn_v3_ready(&no_subj, &no_subj_hmac, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(ns_init.client(), 1);
    assert!(ns_init.wait_exit(EXIT_TIMEOUT).success());

    let ns_wrong = wrong_hmac_key(&no_subj_hmac, &no_subj.key);
    let mut ns_bad_hmac = spawn_v3(&no_subj, &ns_wrong, V3Opts::open_existing(None));
    assert_ready_failure(&mut ns_bad_hmac, EXIT_TIMEOUT);
    assert!(ns_bad_hmac
        .stderr_text()
        .contains("domain trust binding hmac verification failed"));

    let mut ns_bad_epoch_opts = V3Opts::open_existing(None);
    ns_bad_epoch_opts.expected_restore_epoch = 2;
    let mut ns_bad_epoch = spawn_v3(&no_subj, &no_subj_hmac, ns_bad_epoch_opts);
    assert_ready_failure(&mut ns_bad_epoch, EXIT_TIMEOUT);
    assert!(ns_bad_epoch
        .stderr_text()
        .contains("restore:fencing_conflict"));

    let mut ns_rev_opts = V3Opts::open_existing(None);
    ns_rev_opts.flags |= FLAG_REVOKE_BINDING | FLAG_REVOKE_GRANT;
    let mut ns_rev = spawn_v3(&no_subj, &no_subj_hmac, ns_rev_opts);
    assert_ready_failure(&mut ns_rev, EXIT_TIMEOUT);
    assert!(ns_rev
        .stderr_text()
        .contains("protected revocation flags require confirmed subject"));

    // Opening v1 or v2 profiles with v3 fails before ready.
    let v1_profile = TestProfile::new("s3v1");
    let (mut v1_daemon, _ready) = spawn_ready(&v1_profile, false, Some(SUBJECT));
    shutdown_authorized(v1_daemon.client(), 1);
    assert!(v1_daemon.wait_exit(EXIT_TIMEOUT).success());
    let v1_hmac = hmac_key_for(&v1_profile, "hmac-s3v1");
    assert_ready_failure(
        &mut spawn_v3(&v1_profile, &v1_hmac, V3Opts::open_existing(Some(SUBJECT))),
        EXIT_TIMEOUT,
    );

    let v2_profile = TestProfile::new("s3v2");
    let (mut v2_daemon, _ready) = spawn_v2_ready(
        &v2_profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        0,
    );
    shutdown_authorized(v2_daemon.client(), 1);
    assert!(v2_daemon.wait_exit(EXIT_TIMEOUT).success());
    let v2_hmac = hmac_key_for(&v2_profile, "hmac-s3v2");
    assert_ready_failure(
        &mut spawn_v3(&v2_profile, &v2_hmac, V3Opts::open_existing(Some(SUBJECT))),
        EXIT_TIMEOUT,
    );
}

#[test]
fn stage3_open_existing_preflight_does_not_burn_boot_attempts() {
    let profile = TestProfile::new("s3pfb2");
    let hmac = hmac_key_for(&profile, "hmac-s3pfb2");
    let (mut init_daemon, _ready) =
        spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(init_daemon.client(), 1);
    assert!(init_daemon.wait_exit(EXIT_TIMEOUT).success());

    // Place profile in recoverable safe_mode / started / consecutive_failures = 2.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE restore_meta SET admission_open = 0 WHERE singleton_id = 1;",
                    &[],
                )?;
                tx.execute(
                    "UPDATE restore_boot SET phase = 'started', consecutive_failures = 2, last_reason = 'prior_boot_unconfirmed' WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("seed unconfirmed boot attempts");
        storage.close().expect("close DB");
    }

    let read_boot_state = |p: &TestProfile| -> (String, i64, i64, String, i64) {
        let mut storage = open_profile_db(p);
        let row = storage
            .with_transaction(|tx| {
                let r = tx.query_row(
                    "SELECT m.mode, m.admission_open, m.generation_epoch, b.phase, b.consecutive_failures
                     FROM restore_meta m
                     JOIN restore_boot b ON b.singleton_id = m.singleton_id
                     WHERE m.singleton_id = 1;",
                    &[],
                )?;
                Ok((
                    r.get_text(0)?.to_owned(),
                    r.get_i64(1)?,
                    r.get_i64(2)?,
                    r.get_text(3)?.to_owned(),
                    r.get_i64(4)?,
                ))
            })
            .expect("read boot state");
        storage.close().expect("close DB");
        row
    };

    let expected_unchanged = ("safe_mode".to_owned(), 0, 1, "started".to_owned(), 2);

    // 1. Unauthorized revocation flag without subject must fail before boot_begin_tx.
    let mut rev_flag_opts = V3Opts::open_existing(None);
    rev_flag_opts.flags |= FLAG_REVOKE_BINDING;
    let mut rev_flag = spawn_v3(&profile, &hmac, rev_flag_opts);
    assert_ready_failure(&mut rev_flag, EXIT_TIMEOUT);
    assert!(rev_flag
        .stderr_text()
        .contains("protected revocation flags require confirmed subject"));
    assert_eq!(read_boot_state(&profile), expected_unchanged);

    // 2. Valid subject with wrong HMAC must fail before boot_begin_tx.
    let wrong_hmac = wrong_hmac_key(&hmac, &profile.key);
    let mut bad_hmac = spawn_v3(&profile, &wrong_hmac, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut bad_hmac, EXIT_TIMEOUT);
    assert!(bad_hmac
        .stderr_text()
        .contains("domain trust binding hmac verification failed"));
    assert_eq!(read_boot_state(&profile), expected_unchanged);

    // 3. Valid subject with wrong expected_restore_epoch must fail before boot_begin_tx.
    let mut bad_epoch_opts = V3Opts::open_existing(Some(SUBJECT));
    bad_epoch_opts.expected_restore_epoch = 2;
    let mut bad_epoch = spawn_v3(&profile, &hmac, bad_epoch_opts);
    assert_ready_failure(&mut bad_epoch, EXIT_TIMEOUT);
    assert!(bad_epoch.stderr_text().contains("restore:fencing_conflict"));
    assert_eq!(read_boot_state(&profile), expected_unchanged);

    // 4. dispatch_gen > restore_epoch must fail before boot_begin_tx.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_dispatch_meta SET generation = 9 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("inject dispatch desync");
        storage.close().expect("close DB");
    }
    let mut desync = spawn_v3(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut desync, EXIT_TIMEOUT);
    assert!(desync.stderr_text().contains("restore:state_corrupt"));
    assert_eq!(read_boot_state(&profile), expected_unchanged);

    // 5. Restoring dispatch_gen allows the authorized 3rd boot attempt to enter protected mode.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_dispatch_meta SET generation = 1 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("restore dispatch generation");
        storage.close().expect("close DB");
    }
    let mut third = spawn_v3(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut third, EXIT_TIMEOUT);
    assert!(third
        .stderr_text()
        .contains("restore build revoked or entered protected mode"));
    assert_eq!(
        inspect_restore_state(&profile),
        (
            "protected".to_owned(),
            0,
            2,
            "boot_retry_exhausted".to_owned()
        )
    );
}

#[test]
fn stage3_duplicate_settle_ack_conflict_disputes_and_locks_budget() {
    let profile = TestProfile::new("s3dup");
    let hmac = hmac_key_for(&profile, "hmac-s3dup");
    let (mut daemon, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
    let delivered = send_rpc_value(
        &mut daemon,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(delivered["result"]["status"], "delivered");
    let conf_id = delivered["result"]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();

    // Matching duplicate ACK returns persisted values without locking or extra charge.
    let exact_dup = send_rpc_value(
        &mut daemon,
        &settle_ack_req(json!(2), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(exact_dup["result"]["status"], "duplicate_settled");
    assert_eq!(exact_dup["result"]["actual_usd_micros"], REQ_USD_MICROS);
    assert_eq!(exact_dup["result"]["actual_tokens"], REQ_TOKENS);
    assert_eq!(exact_dup["result"]["actual_steps"], REQ_STEPS);

    // Client alone cannot dispute a settled operation with fabricated tokens/steps.
    let forged_conflict = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": PROTECTED_SETTLE_ACK_METHOD,
        "operation_key": OP_PROTECTED_1,
        "params": {
            "confirmation_id": conf_id,
            "actual_usd_micros": REQ_USD_MICROS,
            "actual_tokens": 20_000,
            "actual_steps": 5,
        },
    });
    let forged_resp = send_rpc_value(&mut daemon, &forged_conflict);
    assert_error(&forged_resp, 3, RpcErrorCode::FENCING_CONFLICT);
    assert!(forged_resp["error"].get("data").is_none());
    let still_dup = send_rpc_value(
        &mut daemon,
        &settle_ack_req(json!(4), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(still_dup["result"]["status"], "duplicate_settled");

    // Same confirmation_id and usd_micros with conflicting tokens/steps in the receiver's own
    // record must dispute and lock.
    let mut records = read_receiver_records(&profile);
    records[0]["tokens"] = json!(20_000);
    records[0]["steps"] = json!(5);
    rewrite_receiver_records(&profile, &records);

    let conflict_ack = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": PROTECTED_SETTLE_ACK_METHOD,
        "operation_key": OP_PROTECTED_1,
        "params": {
            "confirmation_id": conf_id,
            "actual_usd_micros": REQ_USD_MICROS,
            "actual_tokens": 20_000,
            "actual_steps": 5,
        },
    });
    let conflict_resp = send_rpc_value(&mut daemon, &conflict_ack);
    assert_error(&conflict_resp, 5, RpcErrorCode::FENCING_CONFLICT);
    assert!(conflict_resp["error"].get("data").is_none());

    // Subsequent matching receiver ACK and submit replay stay fenced; fresh submit is blocked.
    let mut repeat_conflict = conflict_ack;
    repeat_conflict["id"] = json!(6);
    let after_conflict = send_rpc_value(&mut daemon, &repeat_conflict);
    assert_error(&after_conflict, 6, RpcErrorCode::FENCING_CONFLICT);
    let replay_submit = send_rpc_value(
        &mut daemon,
        &submit_req(json!(7), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&replay_submit, 7, RpcErrorCode::FENCING_CONFLICT);
    let dup_msg = replay_submit["error"]["message"]
        .as_str()
        .expect("disputed replay message");
    assert!(!dup_msg.contains("policy denied"), "{dup_msg}");
    assert!(!dup_msg.contains("post_commit_held"), "{dup_msg}");
    assert!(!dup_msg.contains("possible_send"), "{dup_msg}");
    assert!(dup_msg.contains("reservation_state=disputed"), "{dup_msg}");
    assert!(dup_msg.contains("manual reconciliation"), "{dup_msg}");
    let dup_receipt = send_rpc_value(
        &mut daemon,
        &receipt_req(json!(10), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    assert_eq!(dup_receipt["result"]["delivery_state"], "acked");
    assert_eq!(
        dup_receipt["result"]["result"]["reservation_state"],
        "disputed"
    );
    assert_eq!(
        dup_receipt["result"]["result"]["outcome_reason"],
        "settlement_disputed"
    );
    assert_eq!(
        dup_receipt["result"]["result"]["reconciliation_required"],
        true
    );
    assert_eq!(
        dup_receipt["result"]["result"]["reconciliation_path"],
        "manual_reconcile"
    );
    let fresh_submit = send_rpc_value(
        &mut daemon,
        &submit_req(json!(8), OP_PROTECTED_2, valid_params()),
    );
    assert_error(&fresh_submit, 8, RpcErrorCode::POLICY_DENIED);

    shutdown_authorized(daemon.client(), 9);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let stderr = daemon.stderr_text();
    assert!(has_settle_event_reason(
        &stderr,
        "receiver_receipt_mismatch",
        true
    ));
    assert!(has_settle_event_reason(&stderr, "budget_disputed", true));
    assert_eq!(read_receiver_records(&profile).len(), 1);
    assert_eq!(inspect_protected_counts(&profile).dispatch_settlements, 1);
    assert_eq!(
        inspect_binding_spend(&profile),
        (REQ_USD_MICROS as i64, 20_000, 5, 1)
    );

    let mut storage = open_profile_db(&profile);
    let reservation = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT state, dispute_reason, actual_usd_micros, actual_tokens, actual_steps
                 FROM _guanxi_budget_reservations
                 WHERE method = 'vault.use_domain_binding' AND operation_key = ?1;",
                &[guanxid::storage::SqlValue::Text(OP_PROTECTED_1.to_owned())],
            )?;
            Ok((
                r.get_text(0)?.to_owned(),
                r.get_text(1)?.to_owned(),
                r.get_i64(2)?,
                r.get_i64(3)?,
                r.get_i64(4)?,
            ))
        })
        .expect("inspect disputed budget reservation");
    storage.close().expect("close DB");
    assert_eq!(
        reservation,
        (
            "disputed".to_owned(),
            "conflicting_confirmation".to_owned(),
            REQ_USD_MICROS as i64,
            20_000,
            5,
        )
    );
}

#[test]
fn stage3_revoked_grant_binding_and_anchor_hide_replay_and_receipt() {
    let assert_hidden = |resp: &Value, id: u64, conf_id: &str| {
        assert_error(resp, id, RpcErrorCode::POLICY_DENIED);
        assert_eq!(resp["error"]["message"], "policy denied");
        assert!(resp.get("result").is_none(), "result leaked: {resp}");
        assert!(
            resp["error"].get("data").is_none(),
            "error data leaked: {resp}"
        );
        let text = resp.to_string();
        assert!(!text.contains(conf_id), "confirmation_id leaked: {resp}");
        assert!(
            !text.contains("reservation_state"),
            "reservation_state leaked: {resp}"
        );
    };

    // 1. Grant revoked after settlement hides both submit replay and receipt (in-proc & restart).
    let grant_profile = TestProfile::new("s3rvpg");
    let grant_hmac = hmac_key_for(&grant_profile, "hmac-s3rvpg");
    let (mut d1, _ready) = spawn_v3_ready(
        &grant_profile,
        &grant_hmac,
        V3Opts::create_new(Some(SUBJECT)),
    );
    let delivered = send_rpc_value(
        &mut d1,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(delivered["result"]["status"], "delivered");
    let grant_conf = delivered["result"]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    shutdown_authorized(d1.client(), 2);
    assert!(d1.wait_exit(EXIT_TIMEOUT).success());

    let mut rev_grant_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_grant_opts.flags |= FLAG_REVOKE_GRANT;
    let (mut d2, _ready) = spawn_v3_ready(&grant_profile, &grant_hmac, rev_grant_opts);
    assert_hidden(
        &send_rpc_value(
            &mut d2,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        &grant_conf,
    );
    assert_hidden(
        &send_rpc_value(
            &mut d2,
            &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        2,
        &grant_conf,
    );
    shutdown_authorized(d2.client(), 3);
    assert!(d2.wait_exit(EXIT_TIMEOUT).success());

    let (mut d3, _ready) = spawn_v3_ready(
        &grant_profile,
        &grant_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    assert_hidden(
        &send_rpc_value(
            &mut d3,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        &grant_conf,
    );
    assert_hidden(
        &send_rpc_value(
            &mut d3,
            &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        2,
        &grant_conf,
    );
    shutdown_authorized(d3.client(), 3);
    assert!(d3.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&d3.stderr_text(), "revoked"));
    assert_eq!(read_receiver_records(&grant_profile).len(), 1);
    assert_eq!(
        inspect_protected_counts(&grant_profile).dispatch_settlements,
        1
    );
    assert_eq!(
        inspect_binding_spend(&grant_profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );

    // 2. Binding revoked after settlement hides both paths (in-proc, old anchor & v2 anchor).
    let bind_profile = TestProfile::new("s3rvpb");
    let bind_hmac = hmac_key_for(&bind_profile, "hmac-s3rvpb");
    let (mut b1, _ready) =
        spawn_v3_ready(&bind_profile, &bind_hmac, V3Opts::create_new(Some(SUBJECT)));
    let b_del = send_rpc_value(
        &mut b1,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(b_del["result"]["status"], "delivered");
    let bind_conf = b_del["result"]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    shutdown_authorized(b1.client(), 2);
    assert!(b1.wait_exit(EXIT_TIMEOUT).success());

    let mut rev_bind_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_bind_opts.flags |= FLAG_REVOKE_BINDING;
    let (mut b2, _ready) = spawn_v3_ready(&bind_profile, &bind_hmac, rev_bind_opts);
    assert_hidden(
        &send_rpc_value(
            &mut b2,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        &bind_conf,
    );
    assert_hidden(
        &send_rpc_value(
            &mut b2,
            &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        2,
        &bind_conf,
    );
    shutdown_authorized(b2.client(), 3);
    assert!(b2.wait_exit(EXIT_TIMEOUT).success());

    for (anchor_version, anchor_seq) in [(1u8, 1u8), (2u8, 2u8)] {
        let mut opts = V3Opts::open_existing(Some(SUBJECT));
        opts.anchor_binding_version = anchor_version;
        opts.anchor_row_seq = anchor_seq;
        let (mut b_rst, _ready) = spawn_v3_ready(&bind_profile, &bind_hmac, opts);
        assert_hidden(
            &send_rpc_value(
                &mut b_rst,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            ),
            1,
            &bind_conf,
        );
        assert_hidden(
            &send_rpc_value(
                &mut b_rst,
                &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
            ),
            2,
            &bind_conf,
        );
        shutdown_authorized(b_rst.client(), 3);
        assert!(b_rst.wait_exit(EXIT_TIMEOUT).success());
        assert!(has_denied_reason(&b_rst.stderr_text(), "revoked"));
    }
    assert_eq!(read_receiver_records(&bind_profile).len(), 1);
    assert_eq!(
        inspect_protected_counts(&bind_profile).dispatch_settlements,
        1
    );
    assert_eq!(
        inspect_binding_spend(&bind_profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );

    // 3. Stale freshness anchor and Cedar revocation hide both paths on a settled operation.
    let fresh_profile = TestProfile::new("s3rvpf");
    let fresh_hmac = hmac_key_for(&fresh_profile, "hmac-s3rvpf");
    let (mut f1, _ready) = spawn_v3_ready(
        &fresh_profile,
        &fresh_hmac,
        V3Opts::create_new(Some(SUBJECT)),
    );
    let f_del = send_rpc_value(
        &mut f1,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(f_del["result"]["status"], "delivered");
    let fresh_conf = f_del["result"]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    shutdown_authorized(f1.client(), 2);
    assert!(f1.wait_exit(EXIT_TIMEOUT).success());

    let mut stale_opts = V3Opts::open_existing(Some(SUBJECT));
    stale_opts.flags |= FLAG_STALE_BINDING_ANCHOR;
    let (mut f2, _ready) = spawn_v3_ready(&fresh_profile, &fresh_hmac, stale_opts);
    assert_hidden(
        &send_rpc_value(
            &mut f2,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        &fresh_conf,
    );
    assert_hidden(
        &send_rpc_value(
            &mut f2,
            &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        2,
        &fresh_conf,
    );
    shutdown_authorized(f2.client(), 3);
    assert!(f2.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &f2.stderr_text(),
        "hmac_or_binding_invalid"
    ));

    let mut cedar_opts = V3Opts::open_existing(Some(SUBJECT));
    cedar_opts.flags |= FLAG_CEDAR_FAULT;
    let (mut f4, _ready) = spawn_v3_ready(&fresh_profile, &fresh_hmac, cedar_opts);
    assert_hidden(
        &send_rpc_value(
            &mut f4,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        &fresh_conf,
    );
    assert_hidden(
        &send_rpc_value(
            &mut f4,
            &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        2,
        &fresh_conf,
    );
    shutdown_authorized(f4.client(), 3);
    assert!(f4.wait_exit(EXIT_TIMEOUT).success());
    let f4_stderr = f4.stderr_text();
    assert!(has_cedar_fault_reason(&f4_stderr, "integer_overflow"));
    assert!(!has_denied_reason(&f4_stderr, "revoked"));

    let mut action_rev_opts = V3Opts::open_existing(Some(SUBJECT));
    action_rev_opts.flags |= FLAG_REVOKE_POLICY_ACTION;
    let (mut f3, _ready) = spawn_v3_ready(&fresh_profile, &fresh_hmac, action_rev_opts);
    assert_hidden(
        &send_rpc_value(
            &mut f3,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        &fresh_conf,
    );
    assert_hidden(
        &send_rpc_value(
            &mut f3,
            &receipt_req(json!(2), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        2,
        &fresh_conf,
    );
    shutdown_authorized(f3.client(), 3);
    assert!(f3.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&f3.stderr_text(), "revoked"));
    assert_eq!(read_receiver_records(&fresh_profile).len(), 1);
    assert_eq!(
        inspect_protected_counts(&fresh_profile).dispatch_settlements,
        1
    );
}

#[test]
fn stage3_no_idempotency_oracle_after_restart_with_revoked_grant_binding_or_foreign_profile() {
    let assert_no_oracle = |resp: &Value, id: u64, conf_id: &str| {
        assert_error(resp, id, RpcErrorCode::POLICY_DENIED);
        assert!(resp.get("result").is_none(), "result leaked: {resp}");
        assert!(
            resp["error"].get("data").is_none(),
            "error data leaked: {resp}"
        );
        assert!(
            !resp.to_string().contains(conf_id),
            "confirmation_id leaked: {resp}"
        );
    };

    let run_matrix = |daemon: &mut Daemon, conf_id: &str| {
        // 1. Matching replay of settled key.
        assert_no_oracle(
            &send_rpc_value(
                daemon,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            ),
            1,
            conf_id,
        );
        // 2. Mutated replay of settled key (must NOT return IDEMPOTENCY_CONFLICT).
        let mut mutated = valid_params();
        mutated["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
        assert_no_oracle(
            &send_rpc_value(daemon, &submit_req(json!(2), OP_PROTECTED_1, mutated)),
            2,
            conf_id,
        );
        // 3. Cross-method reuse of task.create key (must NOT return IDEMPOTENCY_CONFLICT).
        assert_no_oracle(
            &send_rpc_value(daemon, &submit_req(json!(3), K_CREATE, valid_params())),
            3,
            conf_id,
        );
        // 4. Unknown fresh key returns identical POLICY_DENIED.
        assert_no_oracle(
            &send_rpc_value(
                daemon,
                &submit_req(json!(4), OP_PROTECTED_2, valid_params()),
            ),
            4,
            conf_id,
        );
        // 5. Foreign profile override in top-level and params rejected without leak.
        let mut top_spoof = submit_req(json!(5), OP_PROTECTED_1, valid_params());
        top_spoof["profile_id"] = json!("foreign-profile");
        assert_error(
            &send_rpc_value(daemon, &top_spoof),
            5,
            RpcErrorCode::INVALID_REQUEST,
        );
        let mut params_spoof = valid_params();
        params_spoof["profile_id"] = json!("foreign-profile");
        assert_error(
            &send_rpc_value(daemon, &submit_req(json!(6), OP_PROTECTED_1, params_spoof)),
            6,
            RpcErrorCode::INVALID_PARAMS,
        );
    };

    let run_reverse_oracle = |daemon: &mut Daemon, conf_id: &str| {
        // task.append_journal on absent task must match for existing and unseen protected keys.
        let app_existing = send_rpc_value(
            daemon,
            &append_req(
                json!(11),
                OP_PROTECTED_1,
                "missing-oracle-task",
                "j-ora-1",
                1,
                1,
                1,
                "probe",
            ),
        );
        let app_missing = send_rpc_value(
            daemon,
            &append_req(
                json!(12),
                OP_PROTECTED_2,
                "missing-oracle-task",
                "j-ora-2",
                1,
                1,
                1,
                "probe",
            ),
        );
        assert_error(&app_existing, 11, RpcErrorCode::NOT_FOUND);
        assert_error(&app_missing, 12, RpcErrorCode::NOT_FOUND);
        assert_eq!(app_existing["error"], app_missing["error"]);
        assert!(app_existing["error"].get("data").is_none());
        assert!(!app_existing.to_string().contains(conf_id));

        // task.create on an already-existing task must match for existing and unseen protected keys.
        let cr_existing = send_rpc_value(
            daemon,
            &create_req(json!(13), OP_PROTECTED_1, TASK_ID, "probe task"),
        );
        let cr_missing = send_rpc_value(
            daemon,
            &create_req(json!(14), OP_PROTECTED_2, TASK_ID, "probe task"),
        );
        assert!(cr_existing.get("result").is_none());
        assert!(cr_missing.get("result").is_none());
        assert_eq!(cr_existing["error"], cr_missing["error"]);
        assert_ne!(
            cr_existing["error"]["code"],
            json!(RpcErrorCode::IDEMPOTENCY_CONFLICT.code())
        );
        assert!(cr_existing["error"].get("data").is_none());
        assert!(!cr_existing.to_string().contains(conf_id));
    };

    // A. Revoked grant persists across restart without oracle on matching/mutated/cross-method/unknown keys.
    let grant_profile = TestProfile::new("s3orcg");
    let grant_hmac = hmac_key_for(&grant_profile, "hmac-s3orcg");
    let (mut g1, _ready) = spawn_v3_ready(
        &grant_profile,
        &grant_hmac,
        V3Opts::create_new(Some(SUBJECT)),
    );
    assert!(send_rpc_value(
        &mut g1,
        &create_req(json!(1), K_CREATE, TASK_ID, "oracle task")
    )
    .get("error")
    .is_none());
    let g_del = send_rpc_value(
        &mut g1,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    let g_conf = g_del["result"]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();
    shutdown_authorized(g1.client(), 3);
    assert!(g1.wait_exit(EXIT_TIMEOUT).success());

    let mut rev_g_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_g_opts.flags |= FLAG_REVOKE_GRANT;
    let (mut g2, _ready) = spawn_v3_ready(&grant_profile, &grant_hmac, rev_g_opts);
    shutdown_authorized(g2.client(), 1);
    assert!(g2.wait_exit(EXIT_TIMEOUT).success());

    let (mut g3, _ready) = spawn_v3_ready(
        &grant_profile,
        &grant_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    run_matrix(&mut g3, &g_conf);
    run_reverse_oracle(&mut g3, &g_conf);
    // Independent allowed task.* commands still work after grant revocation, and
    // create/append key separation remains enforced.
    let g3_sep = send_rpc_value(
        &mut g3,
        &append_req(json!(15), K_CREATE, TASK_ID, "j-sep", 1, 1, 1, "bad"),
    );
    assert_error(&g3_sep, 15, RpcErrorCode::IDEMPOTENCY_CONFLICT);
    let g3_app = send_rpc_value(
        &mut g3,
        &append_req(json!(16), K_APPEND_1, TASK_ID, "j-ok", 1, 1, 1, "allowed"),
    );
    assert!(
        g3_app.get("error").is_none(),
        "task.append failed: {g3_app}"
    );
    let g3_cr1 = send_rpc_value(
        &mut g3,
        &create_req(json!(17), OP_PROTECTED_1, "ora-fresh-1", "fresh one"),
    );
    let g3_cr2 = send_rpc_value(
        &mut g3,
        &create_req(json!(18), OP_PROTECTED_2, "ora-fresh-2", "fresh two"),
    );
    assert!(
        g3_cr1.get("error").is_none(),
        "task.create 1 failed: {g3_cr1}"
    );
    assert!(
        g3_cr2.get("error").is_none(),
        "task.create 2 failed: {g3_cr2}"
    );
    // Still cannot replay protected submit or read protected receipt after task.create reused key.
    assert_no_oracle(
        &send_rpc_value(
            &mut g3,
            &submit_req(json!(19), OP_PROTECTED_1, valid_params()),
        ),
        19,
        &g_conf,
    );
    assert_no_oracle(
        &send_rpc_value(
            &mut g3,
            &receipt_req(json!(20), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
        20,
        &g_conf,
    );
    shutdown_authorized(g3.client(), 7);
    assert!(g3.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&g3.stderr_text(), "revoked"));
    assert_eq!(read_receiver_records(&grant_profile).len(), 1);
    assert_eq!(inspect_protected_counts(&grant_profile).reservations, 1);
    assert_eq!(inspect_protected_counts(&grant_profile).dispatch_events, 1);

    // B. Revoked binding across restart (both old anchor 1/1 and v2 anchor 2/2) has zero oracle.
    let bind_profile = TestProfile::new("s3orcb");
    let bind_hmac = hmac_key_for(&bind_profile, "hmac-s3orcb");
    let (mut b1, _ready) =
        spawn_v3_ready(&bind_profile, &bind_hmac, V3Opts::create_new(Some(SUBJECT)));
    assert!(send_rpc_value(
        &mut b1,
        &create_req(json!(1), K_CREATE, TASK_ID, "oracle task")
    )
    .get("error")
    .is_none());
    let b_del = send_rpc_value(
        &mut b1,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    let b_conf = b_del["result"]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();
    shutdown_authorized(b1.client(), 3);
    assert!(b1.wait_exit(EXIT_TIMEOUT).success());

    let mut rev_b_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_b_opts.flags |= FLAG_REVOKE_BINDING;
    let (mut b2, _ready) = spawn_v3_ready(&bind_profile, &bind_hmac, rev_b_opts);
    shutdown_authorized(b2.client(), 1);
    assert!(b2.wait_exit(EXIT_TIMEOUT).success());

    for (ver, seq) in [(1u8, 1u8), (2u8, 2u8)] {
        let mut opts = V3Opts::open_existing(Some(SUBJECT));
        opts.anchor_binding_version = ver;
        opts.anchor_row_seq = seq;
        let (mut b_rst, _ready) = spawn_v3_ready(&bind_profile, &bind_hmac, opts);
        run_matrix(&mut b_rst, &b_conf);
        run_reverse_oracle(&mut b_rst, &b_conf);
        shutdown_authorized(b_rst.client(), 7);
        assert!(b_rst.wait_exit(EXIT_TIMEOUT).success());
        assert!(has_denied_reason(&b_rst.stderr_text(), "revoked"));
    }
    assert_eq!(read_receiver_records(&bind_profile).len(), 1);
    assert_eq!(inspect_protected_counts(&bind_profile).reservations, 1);

    // C. Stale binding anchor has zero oracle.
    let stale_profile = TestProfile::new("s3orcs");
    let stale_hmac = hmac_key_for(&stale_profile, "hmac-s3orcs");
    let (mut s1, _ready) = spawn_v3_ready(
        &stale_profile,
        &stale_hmac,
        V3Opts::create_new(Some(SUBJECT)),
    );
    assert!(send_rpc_value(
        &mut s1,
        &create_req(json!(1), K_CREATE, TASK_ID, "oracle task")
    )
    .get("error")
    .is_none());
    let s_del = send_rpc_value(
        &mut s1,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    let s_conf = s_del["result"]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();
    shutdown_authorized(s1.client(), 3);
    assert!(s1.wait_exit(EXIT_TIMEOUT).success());

    let mut stale_opts = V3Opts::open_existing(Some(SUBJECT));
    stale_opts.flags |= FLAG_STALE_BINDING_ANCHOR;
    let (mut s2, _ready) = spawn_v3_ready(&stale_profile, &stale_hmac, stale_opts);
    run_matrix(&mut s2, &s_conf);
    run_reverse_oracle(&mut s2, &s_conf);
    shutdown_authorized(s2.client(), 7);
    assert!(s2.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &s2.stderr_text(),
        "hmac_or_binding_invalid"
    ));
    assert_eq!(read_receiver_records(&stale_profile).len(), 1);

    // D. Neighboring profile cannot read or discover profile A's settled operation.
    let other_profile = TestProfile::new("s3orco");
    let other_hmac = hmac_key_for(&other_profile, "hmac-s3orco");
    let (mut other, _ready) = spawn_v3_ready(
        &other_profile,
        &other_hmac,
        V3Opts::create_new(Some(SUBJECT)),
    );
    let miss_receipt = send_rpc_value(
        &mut other,
        &receipt_req(json!(1), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    assert_error(&miss_receipt, 1, RpcErrorCode::NOT_FOUND);
    assert!(!miss_receipt.to_string().contains(&g_conf));
    assert!(!miss_receipt.to_string().contains(&b_conf));
    shutdown_authorized(other.client(), 2);
    assert!(other.wait_exit(EXIT_TIMEOUT).success());
    assert!(read_receiver_records(&other_profile).is_empty());
}

#[test]
fn stage3_real_cedar_fault_distinct_from_revocation_and_keeps_late_ack() {
    let profile = TestProfile::new("s3cf");
    let hmac = hmac_key_for(&profile, "hmac-s3cf");
    let mut lost_opts = V3Opts::create_new(Some(SUBJECT));
    lost_opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    let (mut d1, _ready) = spawn_v3_ready(&profile, &hmac, lost_opts);
    assert_error(
        &send_rpc_value(
            &mut d1,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::INTERNAL_ERROR,
    );
    shutdown_authorized(d1.client(), 2);
    assert!(d1.wait_exit(EXIT_TIMEOUT).success());
    let conf_id = read_receiver_records(&profile)[0]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();

    // Absent subject with FLAG_CEDAR_FAULT fails closed before ready.
    let mut no_subj_opts = V3Opts::open_existing(None);
    no_subj_opts.flags |= FLAG_CEDAR_FAULT;
    let mut no_subj = spawn_v3(&profile, &hmac, no_subj_opts);
    assert_ready_failure(&mut no_subj, EXIT_TIMEOUT);
    assert!(no_subj
        .stderr_text()
        .contains("protected revocation flags require confirmed subject"));

    // Under real Cedar evaluation fault: submit, mutated replay, task.create, and receipt are
    // denied with sanitized `cedar_evaluation_fault` / `integer_overflow` (not `revoked`),
    // zero new effects, no raw Cedar error text leaked; late ACK still settles once.
    let mut fault_opts = V3Opts::open_existing(Some(SUBJECT));
    fault_opts.flags |= FLAG_CEDAR_FAULT;
    let (mut fault_daemon, _ready) = spawn_v3_ready(&profile, &hmac, fault_opts);
    let mut mutated = valid_params();
    mutated["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
    for (id, req) in [
        (1u64, submit_req(json!(1), OP_PROTECTED_2, valid_params())),
        (2, submit_req(json!(2), OP_PROTECTED_1, valid_params())),
        (3, submit_req(json!(3), OP_PROTECTED_1, mutated)),
        (4, create_req(json!(4), K_CREATE, TASK_ID, "blocked task")),
        (
            5,
            receipt_req(json!(5), "vault.use_domain_binding", OP_PROTECTED_1),
        ),
    ] {
        let resp = send_rpc_value(&mut fault_daemon, &req);
        assert_error(&resp, id, RpcErrorCode::POLICY_DENIED);
        assert!(resp.get("result").is_none());
        assert!(resp["error"].get("data").is_none());
        assert!(!resp.to_string().contains(&conf_id));
    }
    let late = send_rpc_value(
        &mut fault_daemon,
        &settle_ack_req(json!(6), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(late["result"]["status"], "settled");
    shutdown_authorized(fault_daemon.client(), 7);
    assert!(fault_daemon.wait_exit(EXIT_TIMEOUT).success());

    let stderr = fault_daemon.stderr_text();
    assert!(has_cedar_fault_reason(&stderr, "integer_overflow"));
    assert!(!has_denied_reason(&stderr, "revoked"));
    let key_hex = to_lower_hex(&profile.key);
    let hmac_hex = to_lower_hex(&hmac);
    for forbidden in [
        key_hex.as_str(),
        hmac_hex.as_str(),
        OP_PROTECTED_1,
        OP_PROTECTED_2,
        conf_id.as_str(),
        "forbid_overflow_probe",
        "integer overflow while",
    ] {
        assert!(
            !stderr.contains(forbidden),
            "sensitive field in test daemon diagnostics"
        );
    }
    let counts = inspect_protected_counts(&profile);
    assert_eq!(counts.grant_revocations, 0);
    assert_eq!(inspect_binding_state(&profile).2, 0);
    assert_eq!(read_receiver_records(&profile).len(), 1);
    assert_eq!(counts.reservations, 1);
    assert_eq!(counts.dispatch_events, 1);
    assert_eq!(counts.dispatch_settlements, 1);
    assert_eq!(
        inspect_binding_spend(&profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );
}

#[test]
fn stage3_epoch_revalidation_on_restart_negative_and_late_ack() {
    let profile = TestProfile::new("s3epch");
    let hmac = hmac_key_for(&profile, "hmac-s3epch");
    let mut lost_opts = V3Opts::create_new(Some(SUBJECT));
    lost_opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    let (mut d1, _ready) = spawn_v3_ready(&profile, &hmac, lost_opts);
    assert_error(
        &send_rpc_value(
            &mut d1,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::INTERNAL_ERROR,
    );
    shutdown_authorized(d1.client(), 2);
    assert!(d1.wait_exit(EXIT_TIMEOUT).success());
    let conf_id = read_receiver_records(&profile)[0]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();

    // Advance restore epoch 1 -> 2 while leaving dispatch_meta.generation at 1.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE restore_meta SET generation_epoch = 2 WHERE singleton_id = 1;",
                    &[],
                )?;
                tx.execute(
                    "UPDATE restore_boot SET attempt_epoch = 2 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("bump restore epoch to 2");
        storage.close().expect("close DB");
    }

    // 1. Stale expected_restore_epoch = 1 fails closed before ready without syncing dispatch.
    let mut stale_epoch = spawn_v3(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut stale_epoch, EXIT_TIMEOUT);
    assert!(stale_epoch
        .stderr_text()
        .contains("restore:fencing_conflict"));
    assert_eq!(inspect_dispatch_meta_gen(&profile), 1);

    // 2. Absent subject with expected_restore_epoch = 2 cannot sync dispatch generation.
    let mut no_subj_opts = V3Opts::open_existing(None);
    no_subj_opts.expected_restore_epoch = 2;
    let mut no_subj = spawn_v3(&profile, &hmac, no_subj_opts);
    assert_ready_failure(&mut no_subj, EXIT_TIMEOUT);
    assert!(no_subj.stderr_text().contains("restore:fencing_conflict"));
    assert_eq!(inspect_dispatch_meta_gen(&profile), 1);

    // 3. Confirmed subject with epoch 2 syncs dispatch generation (1 -> 2); epoch-1 held replay
    //    stays fenced with zero resend while late ACK still settles once.
    let mut epoch2_opts = V3Opts::open_existing(Some(SUBJECT));
    epoch2_opts.expected_restore_epoch = 2;
    let (mut d2, ready2) = spawn_v3_ready(&profile, &hmac, epoch2_opts);
    assert_eq!(ready2["restore_generation_epoch"], 2);
    assert_eq!(ready2["dispatch_generation"], 2);
    assert_error(
        &send_rpc_value(
            &mut d2,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::FENCING_CONFLICT,
    );
    assert_eq!(read_receiver_records(&profile).len(), 1);
    let late = send_rpc_value(
        &mut d2,
        &settle_ack_req(json!(2), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(late["result"]["status"], "settled");
    shutdown_authorized(d2.client(), 3);
    assert!(d2.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_dispatch_meta_gen(&profile), 2);
    assert_eq!(inspect_protected_counts(&profile).dispatch_settlements, 1);
    assert_eq!(read_receiver_records(&profile).len(), 1);

    // 4. Advance restore epoch 2 -> 3; reopening with stale epoch 2 fails closed.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE restore_meta SET generation_epoch = 3 WHERE singleton_id = 1;",
                    &[],
                )?;
                tx.execute(
                    "UPDATE restore_boot SET attempt_epoch = 3 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("bump restore epoch to 3");
        storage.close().expect("close DB");
    }
    let mut stale2 = spawn_v3(&profile, &hmac, epoch2_opts);
    assert_ready_failure(&mut stale2, EXIT_TIMEOUT);
    assert!(stale2.stderr_text().contains("restore:fencing_conflict"));
    assert_eq!(inspect_dispatch_meta_gen(&profile), 2);
    assert_eq!(read_receiver_records(&profile).len(), 1);
}

#[test]
fn stage3_rejects_missing_partial_ambiguous_insecure_and_mismatched_receiver_receipts() {
    let profile = TestProfile::new("s3rxng");
    let hmac = hmac_key_for(&profile, "hmac-s3rxng");
    let mut opts = V3Opts::create_new(Some(SUBJECT));
    opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    let (mut d1, _ready) = spawn_v3_ready(&profile, &hmac, opts);
    assert_error(
        &send_rpc_value(
            &mut d1,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        ),
        1,
        RpcErrorCode::INTERNAL_ERROR,
    );
    shutdown_authorized(d1.client(), 2);
    assert!(d1.wait_exit(EXIT_TIMEOUT).success());

    let rx_path = profile.dir.join("receiver.jsonl");
    let backup_path = profile.dir.join("receiver.backup");
    let orig_bytes = fs::read(&rx_path).expect("read receiver.jsonl");
    let orig_text = String::from_utf8(orig_bytes.clone()).expect("utf8 receiver.jsonl");
    let orig_records = read_receiver_records(&profile);
    assert_eq!(orig_records.len(), 1);
    let conf_id = orig_records[0]["confirmation_id"]
        .as_str()
        .expect("conf_id")
        .to_owned();
    fs::write(&backup_path, &orig_bytes).expect("write backup");
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600)).expect("chmod backup");

    let (mut d2, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    let assert_refused = |daemon: &mut Daemon, id: u64| {
        let resp = send_rpc_value(
            daemon,
            &settle_ack_req(json!(id), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
        );
        assert_error(&resp, id, RpcErrorCode::FENCING_CONFLICT);
        assert!(resp.get("result").is_none());
        assert!(resp["error"].get("data").is_none());
    };

    // 1. Empty receiver log.
    rewrite_receiver_bytes(&profile, b"");
    assert_refused(&mut d2, 1);

    // 2. Partial/truncated line without trailing newline.
    rewrite_receiver_bytes(&profile, &orig_bytes[..orig_bytes.len() - 10]);
    assert_refused(&mut d2, 2);

    // 3. Incomplete JSON record missing required attempt binding.
    let mut missing_attempt = orig_records[0].clone();
    missing_attempt
        .as_object_mut()
        .expect("record object")
        .remove("attempt_id");
    rewrite_receiver_records(&profile, &[missing_attempt]);
    assert_refused(&mut d2, 3);

    // 4. Duplicate JSON key inside a line.
    let dup_key = format!("{{\"usd_micros\":1,{}", &orig_text[1..]);
    rewrite_receiver_bytes(&profile, dup_key.as_bytes());
    assert_refused(&mut d2, 4);

    // 5. Ambiguous duplicate records for the same operation_key.
    rewrite_receiver_records(
        &profile,
        &[orig_records[0].clone(), orig_records[0].clone()],
    );
    assert_refused(&mut d2, 5);

    // 6. Insecure permissions (group/world readable).
    rewrite_receiver_bytes(&profile, &orig_bytes);
    fs::set_permissions(&rx_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert_refused(&mut d2, 6);

    // 7. Symlink rejected by O_NOFOLLOW.
    fs::remove_file(&rx_path).expect("remove rx");
    symlink(&backup_path, &rx_path).expect("symlink rx");
    assert_refused(&mut d2, 7);

    // 8. Hardlink rejected by nlink != 1.
    fs::remove_file(&rx_path).expect("remove symlink");
    fs::hard_link(&backup_path, &rx_path).expect("hardlink rx");
    assert_refused(&mut d2, 8);

    // 9. FIFO rejected without blocking by O_NONBLOCK + !is_file().
    fs::remove_file(&rx_path).expect("remove hardlink");
    let c_path = CString::new(rx_path.as_os_str().as_bytes()).expect("c path");
    // SAFETY: `c_path` is a valid NUL-terminated path and mode 0o600 is valid.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
    assert_refused(&mut d2, 9);

    // 10. Oversized file (> 256 KiB).
    let oversized = vec![b'a'; 256 * 1024 + 1];
    rewrite_receiver_bytes(&profile, &oversized);
    assert_refused(&mut d2, 10);

    // 11. Valid JSON/confirmation_id/cost with tampered attempt_id rejected before settlement.
    let mut bad_attempt = orig_records[0].clone();
    bad_attempt["attempt_id"] = json!("att:forged:1");
    rewrite_receiver_records(&profile, &[bad_attempt]);
    assert_refused(&mut d2, 11);

    // 12. Valid JSON/confirmation_id/cost with tampered binding_version rejected before settlement.
    let mut bad_binding = orig_records[0].clone();
    bad_binding["binding_version"] = json!(99);
    rewrite_receiver_records(&profile, &[bad_binding]);
    assert_refused(&mut d2, 12);

    // 13. Restoring the original verified receiver record settles once, and valid repeat matches.
    rewrite_receiver_bytes(&profile, &orig_bytes);
    let settled = send_rpc_value(
        &mut d2,
        &settle_ack_req(json!(13), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(settled["result"]["status"], "settled");
    let dup = send_rpc_value(
        &mut d2,
        &settle_ack_req(json!(14), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(dup["result"]["status"], "duplicate_settled");

    shutdown_authorized(d2.client(), 15);
    assert!(d2.wait_exit(EXIT_TIMEOUT).success());

    let stderr = d2.stderr_text();
    for expected in [
        "receiver_receipt_missing",
        "receiver_log_corrupt",
        "receiver_log_ambiguous",
        "receiver_log_invalid",
        "receiver_log_too_large",
        "receipt_scope_mismatch",
    ] {
        assert!(
            has_settle_event_reason(&stderr, expected, true),
            "missing stderr reason: {expected}"
        );
    }
    let key_hex = to_lower_hex(&profile.key);
    let hmac_hex = to_lower_hex(&hmac);
    for forbidden in [
        key_hex.as_str(),
        hmac_hex.as_str(),
        OP_PROTECTED_1,
        conf_id.as_str(),
    ] {
        assert!(
            !stderr.contains(forbidden),
            "sensitive field in test daemon diagnostics"
        );
    }
    assert_eq!(inspect_protected_counts(&profile).dispatch_settlements, 1);
    assert_eq!(
        inspect_binding_spend(&profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );
}
mod persistence_and_compat {
    use super::*;

    fn table_exists_in_db(profile: &TestProfile, name: &str) -> bool {
        let mut storage = open_profile_db(profile);
        let exists = storage
            .with_transaction(|tx| {
                Ok(tx
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1;",
                        &[guanxid::storage::SqlValue::Text(name.to_owned())],
                    )?
                    .get_i64(0)?
                    == 1)
            })
            .expect("check table existence");
        storage.close().expect("close DB");
        exists
    }

    fn inspect_grant_revoke_authority(profile: &TestProfile) -> Option<(i64, i64)> {
        let mut storage = open_profile_db(profile);
        let row = storage
            .with_transaction(|tx| {
                let count = tx
                    .query_row(
                        "SELECT COUNT(*) FROM atomic_authority WHERE method = 'grant.revoke';",
                        &[],
                    )?
                    .get_i64(0)?;
                if count == 0 {
                    return Ok(None);
                }
                let r = tx.query_row(
                    "SELECT revision, revoked FROM atomic_authority WHERE method = 'grant.revoke';",
                    &[],
                )?;
                Ok(Some((r.get_i64(0)?, r.get_i64(1)?)))
            })
            .expect("inspect grant.revoke authority");
        storage.close().expect("close DB");
        row
    }

    fn simulate_e23d462_legacy_v1(profile: &TestProfile) {
        let mut storage = open_profile_db(profile);
        storage
            .with_transaction(|tx| {
                tx.execute("DROP TABLE local_test_policy_revocations;", &[])?;
                tx.execute("DROP TABLE local_test_protected_schema;", &[])?;
                tx.execute(
                    "DELETE FROM atomic_authority WHERE method = 'grant.revoke';",
                    &[],
                )?;
                Ok(())
            })
            .expect("simulate legacy e23d462 v1 profile");
        storage.close().expect("close DB");
    }

    fn inspect_policy_revocations(profile: &TestProfile) -> Vec<(String, String, i64)> {
        let mut storage = open_profile_db(profile);
        let rows = storage
            .with_transaction(|tx| {
                let count = tx
                    .query_row("SELECT COUNT(*) FROM local_test_policy_revocations;", &[])?
                    .get_i64(0)? as usize;
                let mut out = Vec::with_capacity(count);
                for offset in 0..count {
                    let r = tx.query_row(
                        "SELECT target_kind, target_id, revocation_epoch
                         FROM local_test_policy_revocations
                         ORDER BY revocation_epoch ASC, target_kind ASC, target_id ASC
                         LIMIT 1 OFFSET ?1;",
                        &[guanxid::storage::SqlValue::Integer(offset as i64)],
                    )?;
                    out.push((
                        r.get_text(0)?.to_owned(),
                        r.get_text(1)?.to_owned(),
                        r.get_i64(2)?,
                    ));
                }
                Ok(out)
            })
            .expect("inspect policy revocations");
        storage.close().expect("close DB");
        rows
    }

    fn inspect_protected_schema_version(profile: &TestProfile) -> i64 {
        let mut storage = open_profile_db(profile);
        let ver = storage
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT version FROM local_test_protected_schema WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)
            })
            .expect("inspect protected schema version");
        storage.close().expect("close DB");
        ver
    }

    #[test]
    fn stage3_policy_action_revocation_0x41_persists_across_restart_0x01() {
        let profile = TestProfile::new("s3polr");
        let hmac = hmac_key_for(&profile, "hmac-s3polr");

        // Fresh profile launched with 0x41 denies submit and persists revocation in SQLCipher.
        let mut create_opts = V3Opts::create_new(Some(SUBJECT));
        create_opts.flags |= FLAG_REVOKE_POLICY_ACTION;
        let (mut d1, _ready) = spawn_v3_ready(&profile, &hmac, create_opts);
        let resp1 = send_rpc_value(
            &mut d1,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&resp1, 1, RpcErrorCode::POLICY_DENIED);
        assert_health(d1.client(), 2);
        shutdown_authorized(d1.client(), 3);
        assert!(d1.wait_exit(EXIT_TIMEOUT).success());
        assert!(has_denied_reason(&d1.stderr_text(), "revoked"));

        assert_eq!(inspect_protected_schema_version(&profile), 2);
        assert_eq!(
            inspect_policy_revocations(&profile),
            vec![("action".to_owned(), "domain.send".to_owned(), 1)]
        );
        assert!(read_receiver_records(&profile).is_empty());
        assert_eq!(inspect_protected_counts(&profile).reservations, 0);
        assert_eq!(inspect_protected_counts(&profile).dispatch_events, 0);

        // Restart with 0x01 (without FLAG_REVOKE_POLICY_ACTION): same submit stays denied.
        let (mut d2, _ready) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        let resp2 = send_rpc_value(
            &mut d2,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&resp2, 1, RpcErrorCode::POLICY_DENIED);
        shutdown_authorized(d2.client(), 2);
        assert!(d2.wait_exit(EXIT_TIMEOUT).success());
        assert!(has_denied_reason(&d2.stderr_text(), "revoked"));

        // Repeating 0x41 on OpenExisting is idempotent (no duplicate row or epoch bump).
        let mut repeat_opts = V3Opts::open_existing(Some(SUBJECT));
        repeat_opts.flags |= FLAG_REVOKE_POLICY_ACTION;
        let (mut d3, _ready) = spawn_v3_ready(&profile, &hmac, repeat_opts);
        let resp3 = send_rpc_value(
            &mut d3,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&resp3, 1, RpcErrorCode::POLICY_DENIED);
        shutdown_authorized(d3.client(), 2);
        assert!(d3.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(
            inspect_policy_revocations(&profile),
            vec![("action".to_owned(), "domain.send".to_owned(), 1)]
        );
        assert!(read_receiver_records(&profile).is_empty());
        assert_eq!(inspect_protected_counts(&profile).reservations, 0);
        assert_eq!(inspect_protected_counts(&profile).dispatch_events, 0);
    }

    #[test]
    fn stage3_legacy_e23d462_v1_migrates_once_and_preserves_revocations() {
        // A. Legacy e23d462 v1 opened with 0x05 migrates to v2, revokes grant, and stays revoked on 0x01.
        let legacy = TestProfile::new("s3leg1");
        let legacy_hmac = hmac_key_for(&legacy, "hmac-s3leg1");
        let (mut init, _ready) =
            spawn_v3_ready(&legacy, &legacy_hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());

        simulate_e23d462_legacy_v1(&legacy);
        assert_eq!(inspect_grant_revoke_authority(&legacy), None);

        // OpenExisting(None) does not migrate or add grant.revoke.
        let (mut absent, _ready) =
            spawn_v3_ready(&legacy, &legacy_hmac, V3Opts::open_existing(None));
        absent.close_client();
        assert!(absent.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(inspect_grant_revoke_authority(&legacy), None);
        assert!(!table_exists_in_db(&legacy, "local_test_protected_schema"));

        let mut revoke_opts = V3Opts::open_existing(Some(SUBJECT));
        revoke_opts.flags |= FLAG_REVOKE_GRANT;
        let (mut migrated, _ready) = spawn_v3_ready(&legacy, &legacy_hmac, revoke_opts);
        let denied1 = send_rpc_value(
            &mut migrated,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&denied1, 1, RpcErrorCode::POLICY_DENIED);
        shutdown_authorized(migrated.client(), 2);
        assert!(migrated.wait_exit(EXIT_TIMEOUT).success());
        assert!(has_denied_reason(&migrated.stderr_text(), "revoked"));

        assert_eq!(inspect_protected_schema_version(&legacy), 2);
        assert_eq!(inspect_grant_revoke_authority(&legacy), Some((1, 0)));
        assert_eq!(
            inspect_grant_revocation(&legacy),
            (1, "revoked".to_owned(), "LOCAL_TEST_REVOKED".to_owned())
        );

        let (mut after, _ready) =
            spawn_v3_ready(&legacy, &legacy_hmac, V3Opts::open_existing(Some(SUBJECT)));
        let denied2 = send_rpc_value(
            &mut after,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&denied2, 1, RpcErrorCode::POLICY_DENIED);
        shutdown_authorized(after.client(), 2);
        assert!(after.wait_exit(EXIT_TIMEOUT).success());
        assert!(has_denied_reason(&after.stderr_text(), "revoked"));
        assert!(read_receiver_records(&legacy).is_empty());

        // B. Existing revocations (task.create, grant.revoke, binding) survive v1 -> v2 migration.
        let preserved = TestProfile::new("s3leg2");
        let preserved_hmac = hmac_key_for(&preserved, "hmac-s3leg2");
        let mut p_init_opts = V3Opts::create_new(Some(SUBJECT));
        p_init_opts.flags |= FLAG_REVOKE_BINDING;
        let (mut p_init, _ready) = spawn_v3_ready(&preserved, &preserved_hmac, p_init_opts);
        shutdown_authorized(p_init.client(), 1);
        assert!(p_init.wait_exit(EXIT_TIMEOUT).success());

        {
            let mut storage = open_profile_db(&preserved);
            storage
                .with_transaction(|tx| {
                    tx.execute("DROP TABLE local_test_policy_revocations;", &[])?;
                    tx.execute("DROP TABLE local_test_protected_schema;", &[])?;
                    tx.execute(
                        "UPDATE atomic_authority SET revoked = 1 WHERE method IN ('task.create', 'grant.revoke');",
                        &[],
                    )?;
                    Ok(())
                })
                .expect("seed legacy revoked authorities");
            storage.close().expect("close DB");
        }
        let (mut p_mig, _ready) = spawn_v3_ready(
            &preserved,
            &preserved_hmac,
            V3Opts::open_existing(Some(SUBJECT)),
        );
        let task_denied = send_rpc_value(
            &mut p_mig,
            &create_req(json!(1), K_CREATE, TASK_ID, "blocked after migration"),
        );
        assert_error(&task_denied, 1, RpcErrorCode::POLICY_DENIED);
        shutdown_authorized(p_mig.client(), 2);
        assert!(p_mig.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(inspect_protected_schema_version(&preserved), 2);
        assert_eq!(inspect_grant_revoke_authority(&preserved), Some((1, 1)));
        assert_eq!(inspect_binding_state(&preserved).2, 1);

        // C. Already-migrated v2 profile MUST NOT restore deleted grant.revoke authority.
        let v2_missing = TestProfile::new("s3v2m");
        let v2_hmac = hmac_key_for(&v2_missing, "hmac-s3v2m");
        let (mut v2_init, _ready) =
            spawn_v3_ready(&v2_missing, &v2_hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(v2_init.client(), 1);
        assert!(v2_init.wait_exit(EXIT_TIMEOUT).success());

        {
            let mut storage = open_profile_db(&v2_missing);
            storage
                .with_transaction(|tx| {
                    tx.execute(
                        "DELETE FROM atomic_authority WHERE method = 'grant.revoke';",
                        &[],
                    )?;
                    Ok(())
                })
                .expect("delete grant.revoke on v2");
            storage.close().expect("close DB");
        }
        let mut v2_rev_opts = V3Opts::open_existing(Some(SUBJECT));
        v2_rev_opts.flags |= FLAG_REVOKE_GRANT;
        let mut v2_fail = spawn_v3(&v2_missing, &v2_hmac, v2_rev_opts);
        assert_ready_failure(&mut v2_fail, EXIT_TIMEOUT);
        assert_eq!(inspect_grant_revoke_authority(&v2_missing), None);

        // D. Unsupported or partial protected schema state fails closed before ready.
        for sql in [
            "UPDATE local_test_protected_schema SET version = 99 WHERE singleton_id = 1;",
            "DROP TABLE local_test_policy_revocations;",
        ] {
            let bad = TestProfile::new("s3v2b");
            let bad_hmac = hmac_key_for(&bad, "hmac-s3v2b");
            let (mut b_init, _ready) =
                spawn_v3_ready(&bad, &bad_hmac, V3Opts::create_new(Some(SUBJECT)));
            shutdown_authorized(b_init.client(), 1);
            assert!(b_init.wait_exit(EXIT_TIMEOUT).success());
            let mut storage = open_profile_db(&bad);
            storage
                .with_transaction(|tx| {
                    tx.execute(sql, &[])?;
                    Ok(())
                })
                .expect("corrupt schema state");
            storage.close().expect("close DB");
            let mut bad_open = spawn_v3(&bad, &bad_hmac, V3Opts::open_existing(Some(SUBJECT)));
            assert_ready_failure(&mut bad_open, EXIT_TIMEOUT);
        }

        let partial = TestProfile::new("s3v2p");
        let partial_hmac = hmac_key_for(&partial, "hmac-s3v2p");
        let (mut pt_init, _ready) =
            spawn_v3_ready(&partial, &partial_hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(pt_init.client(), 1);
        assert!(pt_init.wait_exit(EXIT_TIMEOUT).success());
        {
            let mut storage = open_profile_db(&partial);
            storage
                .with_transaction(|tx| {
                    tx.execute("DROP TABLE local_test_protected_schema;", &[])?;
                    Ok(())
                })
                .expect("drop schema version table");
            storage.close().expect("close DB");
        }
        let mut partial_open = spawn_v3(
            &partial,
            &partial_hmac,
            V3Opts::open_existing(Some(SUBJECT)),
        );
        assert_ready_failure(&mut partial_open, EXIT_TIMEOUT);
    }

    #[test]
    fn stage3_expired_meta_mismatch_fails_closed_before_ready_or_reconcile() {
        let profile = TestProfile::new("s3expf");
        let hmac = hmac_key_for(&profile, "hmac-s3expf");
        let (mut init, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());

        // Age only local_test_protected_meta past 24h without matching domain_trust_bindings
        // HMAC-authenticated policy_sha256/verified_at_ms/expires_at_ms: subprocess must fail
        // closed without emitting either "ready" or "reconcile_only".
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                let t0 = tx
                    .query_row(
                        "SELECT fixture_t0_ms FROM local_test_protected_meta WHERE singleton_id = 1;",
                        &[],
                    )?
                    .get_i64(0)?;
                let aged_t0 = t0.saturating_sub(25 * 3_600_000).max(60_001);
                tx.execute(
                    "UPDATE local_test_protected_meta SET fixture_t0_ms = ?1 WHERE singleton_id = 1;",
                    &[guanxid::storage::SqlValue::Integer(aged_t0)],
                )?;
                Ok(())
            })
            .expect("age protected meta");
        storage.close().expect("close DB");

        let mut reopen = spawn_v3(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        assert_ready_failure(&mut reopen, EXIT_TIMEOUT);
        assert!(
            !reopen
                .stderr_text()
                .contains("\"status\":\"reconcile_only\""),
            "must not emit reconcile_only on metadata mismatch: {}",
            reopen.stderr_text()
        );
    }
}

#[test]
fn stage3_key_collision_under_stale_anchor_preserves_replay_after_recovery() {
    let assert_conflict = |resp: &Value, id: u64| {
        assert_error(resp, id, RpcErrorCode::IDEMPOTENCY_CONFLICT);
        assert!(resp.get("result").is_none(), "result leaked: {resp}");
        assert!(
            resp["error"].get("data").is_none(),
            "error data leaked: {resp}"
        );
    };

    // Case A: submit(K) + stale-anchor task.create(K, new task_id), then normal restart.
    let profile_a = TestProfile::new("s3col1");
    let hmac_a = hmac_key_for(&profile_a, "hmac-s3col1");
    let (mut a1, _ready) = spawn_v3_ready(&profile_a, &hmac_a, V3Opts::create_new(Some(SUBJECT)));
    let a_submit = send_rpc_value(
        &mut a1,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(a_submit["result"]["status"], "delivered");
    let a_conf = a_submit["result"]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    let a_event = a_submit["result"]["event_id"]
        .as_str()
        .expect("event_id")
        .to_owned();
    shutdown_authorized(a1.client(), 2);
    assert!(a1.wait_exit(EXIT_TIMEOUT).success());

    let mut stale_a = V3Opts::open_existing(Some(SUBJECT));
    stale_a.flags |= FLAG_STALE_BINDING_ANCHOR;
    let (mut a2, _ready) = spawn_v3_ready(&profile_a, &hmac_a, stale_a);
    let stale_create = send_rpc_value(
        &mut a2,
        &create_req(json!(1), OP_PROTECTED_1, "stale-colliding-task", "stale"),
    );
    assert!(
        stale_create.get("error").is_none(),
        "stale-anchor task.create failed: {stale_create}"
    );
    shutdown_authorized(a2.client(), 2);
    assert!(a2.wait_exit(EXIT_TIMEOUT).success());

    let (mut a3, _ready) =
        spawn_v3_ready(&profile_a, &hmac_a, V3Opts::open_existing(Some(SUBJECT)));
    let re_create = send_rpc_value(
        &mut a3,
        &create_req(json!(1), OP_PROTECTED_1, "stale-colliding-task", "stale"),
    );
    assert!(
        re_create.get("error").is_none(),
        "task.create replay failed after anchor recovery: {re_create}"
    );
    assert_eq!(re_create["result"], stale_create["result"]);

    let re_submit = send_rpc_value(
        &mut a3,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(re_submit["result"]["status"], "delivered");
    assert_eq!(re_submit["result"]["replayed"], true);
    assert_eq!(re_submit["result"]["confirmation_id"], a_conf);

    // Own-method payload mismatch and fresh cross-method reuse still return IDEMPOTENCY_CONFLICT.
    assert_conflict(
        &send_rpc_value(
            &mut a3,
            &create_req(json!(3), OP_PROTECTED_1, "other-colliding-task", "stale"),
        ),
        3,
    );
    let mut mutated = valid_params();
    mutated["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
    assert_conflict(
        &send_rpc_value(&mut a3, &submit_req(json!(4), OP_PROTECTED_1, mutated)),
        4,
    );
    assert_conflict(
        &send_rpc_value(
            &mut a3,
            &append_req(
                json!(5),
                OP_PROTECTED_1,
                "stale-colliding-task",
                "j-col-1",
                1,
                1,
                1,
                "colliding append",
            ),
        ),
        5,
    );

    let r_trust = send_rpc_value(
        &mut a3,
        &receipt_req(json!(6), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    assert_eq!(r_trust["result"]["receipt_state"], "committed");
    assert_eq!(r_trust["result"]["result"]["event_id"], a_event);
    let r_create = send_rpc_value(
        &mut a3,
        &receipt_req(json!(7), "task.create", OP_PROTECTED_1),
    );
    assert_eq!(r_create["result"]["receipt_state"], "committed");
    assert_eq!(r_create["result"]["result"], stale_create["result"]);
    shutdown_authorized(a3.client(), 8);
    assert!(a3.wait_exit(EXIT_TIMEOUT).success());

    assert_eq!(read_receiver_records(&profile_a).len(), 1);
    let counts_a = inspect_protected_counts(&profile_a);
    assert_eq!(counts_a.reservations, 1);
    assert_eq!(counts_a.dispatch_events, 1);
    assert_eq!(counts_a.dispatch_settlements, 1);
    assert_eq!(counts_a.receipts, 3); // initial binding + submit + create

    // Case B: submit(K) + stale-anchor task.append_journal(K, ...), then normal restart.
    let profile_b = TestProfile::new("s3col2");
    let hmac_b = hmac_key_for(&profile_b, "hmac-s3col2");
    let (mut b1, _ready) = spawn_v3_ready(&profile_b, &hmac_b, V3Opts::create_new(Some(SUBJECT)));
    assert!(send_rpc_value(
        &mut b1,
        &create_req(json!(1), K_CREATE, TASK_ID, "append collision task")
    )
    .get("error")
    .is_none());
    let b_submit = send_rpc_value(
        &mut b1,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(b_submit["result"]["status"], "delivered");
    let b_conf = b_submit["result"]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    shutdown_authorized(b1.client(), 3);
    assert!(b1.wait_exit(EXIT_TIMEOUT).success());

    let mut stale_b = V3Opts::open_existing(Some(SUBJECT));
    stale_b.flags |= FLAG_STALE_BINDING_ANCHOR;
    let (mut b2, _ready) = spawn_v3_ready(&profile_b, &hmac_b, stale_b);
    let stale_append = send_rpc_value(
        &mut b2,
        &append_req(
            json!(1),
            OP_PROTECTED_1,
            TASK_ID,
            "j-stale-1",
            1,
            1,
            1,
            "stale append",
        ),
    );
    assert!(
        stale_append.get("error").is_none(),
        "stale-anchor task.append_journal failed: {stale_append}"
    );
    shutdown_authorized(b2.client(), 2);
    assert!(b2.wait_exit(EXIT_TIMEOUT).success());

    let (mut b3, _ready) =
        spawn_v3_ready(&profile_b, &hmac_b, V3Opts::open_existing(Some(SUBJECT)));
    let re_append = send_rpc_value(
        &mut b3,
        &append_req(
            json!(1),
            OP_PROTECTED_1,
            TASK_ID,
            "j-stale-1",
            1,
            1,
            1,
            "stale append",
        ),
    );
    assert!(
        re_append.get("error").is_none(),
        "task.append_journal replay failed after anchor recovery: {re_append}"
    );
    assert_eq!(re_append["result"], stale_append["result"]);

    let re_submit_b = send_rpc_value(
        &mut b3,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    assert_eq!(re_submit_b["result"]["status"], "delivered");
    assert_eq!(re_submit_b["result"]["replayed"], true);
    assert_eq!(re_submit_b["result"]["confirmation_id"], b_conf);

    assert_conflict(
        &send_rpc_value(
            &mut b3,
            &append_req(
                json!(3),
                OP_PROTECTED_1,
                TASK_ID,
                "j-stale-2",
                1,
                1,
                1,
                "mutated append",
            ),
        ),
        3,
    );
    let mut mutated_b = valid_params();
    mutated_b["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
    assert_conflict(
        &send_rpc_value(&mut b3, &submit_req(json!(4), OP_PROTECTED_1, mutated_b)),
        4,
    );
    assert_conflict(
        &send_rpc_value(
            &mut b3,
            &create_req(json!(5), OP_PROTECTED_1, "other-after-append", "bad"),
        ),
        5,
    );

    // Subsequent distinct append advances task version cleanly (2 -> 3) with zero duplicate entry.
    let next_append = send_rpc_value(
        &mut b3,
        &append_req(
            json!(6),
            K_APPEND_1,
            TASK_ID,
            "j-after-2",
            2,
            1,
            2,
            "next append",
        ),
    );
    assert!(
        next_append.get("error").is_none(),
        "next append after recovery failed: {next_append}"
    );
    let handoff = send_rpc_value(&mut b3, &handoff_req(json!(7), TASK_ID));
    assert_eq!(handoff["result"]["to_cycle"], 2);
    assert_eq!(
        handoff["result"]["confirmed_progress"],
        json!([
            "seq=1:step=1:entry=j-stale-1",
            "seq=2:step=2:entry=j-after-2"
        ])
    );
    shutdown_authorized(b3.client(), 8);
    assert!(b3.wait_exit(EXIT_TIMEOUT).success());

    assert_eq!(read_receiver_records(&profile_b).len(), 1);
    let counts_b = inspect_protected_counts(&profile_b);
    assert_eq!(counts_b.reservations, 1);
    assert_eq!(counts_b.dispatch_events, 1);
    assert_eq!(counts_b.dispatch_settlements, 1);
    assert_eq!(counts_b.receipts, 5); // initial binding + create + submit + two appends
}

mod legacy_receiver_compat {
    use super::*;

    fn to_legacy_e23d462_record(record: &Value) -> Value {
        json!({
            "operation_key": record["operation_key"],
            "origin": record["origin"],
            "method": record["method"],
            "path": record["path"],
            "intent": record["intent"],
            "body_sha256": record["body_sha256"],
            "grant_id": record["grant_id"],
            "grant_version": record["grant_version"],
            "binding_id": record["binding_id"],
            "binding_version": record["binding_version"],
            "usd_micros": record["usd_micros"],
            "tokens": record["tokens"],
            "steps": record["steps"],
            "policy_generation": record["policy_generation"],
            "revocation_epoch": record["revocation_epoch"],
            "confirmation_id": record["confirmation_id"],
        })
    }

    fn simulate_e23d462_schema(profile: &TestProfile) {
        let mut storage = open_profile_db(profile);
        storage
            .with_transaction(|tx| {
                tx.execute("DROP TABLE local_test_policy_revocations;", &[])?;
                tx.execute("DROP TABLE local_test_protected_schema;", &[])?;
                tx.execute(
                    "DELETE FROM atomic_authority WHERE method = 'grant.revoke';",
                    &[],
                )?;
                Ok(())
            })
            .expect("simulate e23d462 schema");
        storage.close().expect("close DB");
    }

    #[test]
    fn stage3_mixed_legacy_e23d462_and_current_receiver_log() {
        // A. Settled e23d462 submit -> upgrade -> new submit with distinct key gets ACK and
        // preserves old spend.
        let settled = TestProfile::new("s3mixa");
        let settled_hmac = hmac_key_for(&settled, "hmac-s3mixa");
        let (mut d1, _ready) =
            spawn_v3_ready(&settled, &settled_hmac, V3Opts::create_new(Some(SUBJECT)));
        let first = send_rpc_value(
            &mut d1,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_eq!(first["result"]["status"], "delivered");
        assert_eq!(first["result"]["settlement_status"], "settled");
        shutdown_authorized(d1.client(), 2);
        assert!(d1.wait_exit(EXIT_TIMEOUT).success());

        let orig = read_receiver_records(&settled);
        assert_eq!(orig.len(), 1);
        let legacy_line = to_legacy_e23d462_record(&orig[0]);
        rewrite_receiver_records(&settled, std::slice::from_ref(&legacy_line));
        simulate_e23d462_schema(&settled);

        let (mut d2, _ready) = spawn_v3_ready(
            &settled,
            &settled_hmac,
            V3Opts::open_existing(Some(SUBJECT)),
        );
        let second = send_rpc_value(
            &mut d2,
            &submit_req(json!(1), OP_PROTECTED_2, valid_params()),
        );
        assert!(
            second.get("error").is_none(),
            "second submit failed: {second}"
        );
        assert_eq!(second["result"]["status"], "delivered");
        assert_eq!(second["result"]["settlement_status"], "settled");
        assert_eq!(second["result"]["replayed"], false);
        shutdown_authorized(d2.client(), 2);
        assert!(d2.wait_exit(EXIT_TIMEOUT).success());

        let mixed = read_receiver_records(&settled);
        assert_eq!(mixed.len(), 2);
        assert_eq!(mixed[0], legacy_line);
        assert_eq!(mixed[0].as_object().expect("legacy obj").len(), 16);
        assert_eq!(mixed[1]["operation_key"], OP_PROTECTED_2);
        assert!(mixed[1].get("attempt_id").is_some());
        assert_eq!(
            inspect_binding_spend(&settled),
            (
                (2 * REQ_USD_MICROS) as i64,
                (2 * REQ_TOKENS) as i64,
                (2 * REQ_STEPS) as i64,
                0
            )
        );
        let counts = inspect_protected_counts(&settled);
        assert_eq!(counts.dispatch_events, 2);
        assert_eq!(counts.dispatch_settlements, 2);
        assert_eq!(counts.reservations, 2);

        // B. Legacy unknown outcome + current lost-ACK record:
        // - extra unknown field in legacy line blocks even the valid current ACK;
        // - strict legacy line is refused for automatic settle_ack (manual reconciliation, reserve
        //   remains held);
        // - valid current record still settles once.
        let mixed_unknown = TestProfile::new("s3mixb");
        let mixed_hmac = hmac_key_for(&mixed_unknown, "hmac-s3mixb");
        let mut lost_opts = V3Opts::create_new(Some(SUBJECT));
        lost_opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
        let (mut d3, _ready) = spawn_v3_ready(&mixed_unknown, &mixed_hmac, lost_opts);
        assert_error(
            &send_rpc_value(
                &mut d3,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            ),
            1,
            RpcErrorCode::INTERNAL_ERROR,
        );
        assert_error(
            &send_rpc_value(
                &mut d3,
                &submit_req(json!(2), OP_PROTECTED_2, valid_params()),
            ),
            2,
            RpcErrorCode::INTERNAL_ERROR,
        );
        shutdown_authorized(d3.client(), 3);
        assert!(d3.wait_exit(EXIT_TIMEOUT).success());

        let recs = read_receiver_records(&mixed_unknown);
        assert_eq!(recs.len(), 2);
        let legacy_op1 = to_legacy_e23d462_record(&recs[0]);
        let current_op2 = recs[1].clone();
        let conf_op1 = recs[0]["confirmation_id"]
            .as_str()
            .expect("conf_op1")
            .to_owned();
        let conf_op2 = recs[1]["confirmation_id"]
            .as_str()
            .expect("conf_op2")
            .to_owned();

        let mut legacy_with_extra = legacy_op1.clone();
        legacy_with_extra["unknown_extra"] = json!(1);
        rewrite_receiver_records(&mixed_unknown, &[legacy_with_extra, current_op2.clone()]);

        let (mut d4, _ready) = spawn_v3_ready(
            &mixed_unknown,
            &mixed_hmac,
            V3Opts::open_existing(Some(SUBJECT)),
        );
        let blocked_by_corrupt = send_rpc_value(
            &mut d4,
            &settle_ack_req(json!(1), OP_PROTECTED_2, &conf_op2, REQ_USD_MICROS),
        );
        assert_error(&blocked_by_corrupt, 1, RpcErrorCode::FENCING_CONFLICT);
        let corrupt_receipt = send_rpc_value(
            &mut d4,
            &receipt_req(json!(5), "vault.use_domain_binding", OP_PROTECTED_2),
        );
        assert_eq!(
            corrupt_receipt["result"]["result"]["reconciliation_path"],
            "manual_reconcile"
        );
        let blocked_existing = send_rpc_value(
            &mut d4,
            &submit_req(json!(6), OP_PROTECTED_2, valid_params()),
        );
        let blocked_fresh = send_rpc_value(
            &mut d4,
            &submit_req(json!(7), "opk-unknown-receiver-000001", valid_params()),
        );
        assert_error(&blocked_existing, 6, RpcErrorCode::FENCING_CONFLICT);
        assert_eq!(blocked_existing["error"], blocked_fresh["error"]);
        shutdown_authorized(d4.client(), 2);
        assert!(d4.wait_exit(EXIT_TIMEOUT).success());
        let first_log = d4.stderr_text();
        assert_eq!(
            inspect_protected_counts(&mixed_unknown).dispatch_settlements,
            0
        );

        rewrite_receiver_records(&mixed_unknown, &[legacy_op1, current_op2]);
        let (mut d4, _ready) = spawn_v3_ready(
            &mixed_unknown,
            &mixed_hmac,
            V3Opts::open_existing(Some(SUBJECT)),
        );
        let legacy_refused = send_rpc_value(
            &mut d4,
            &settle_ack_req(json!(2), OP_PROTECTED_1, &conf_op1, REQ_USD_MICROS),
        );
        assert_error(&legacy_refused, 2, RpcErrorCode::FENCING_CONFLICT);
        assert!(legacy_refused.get("result").is_none());
        assert!(legacy_refused["error"].get("data").is_none());
        let legacy_receipt = send_rpc_value(
            &mut d4,
            &receipt_req(json!(5), "vault.use_domain_binding", OP_PROTECTED_1),
        );
        assert_eq!(
            legacy_receipt["result"]["result"]["reconciliation_path"],
            "manual_reconcile"
        );
        let legacy_replay = send_rpc_value(
            &mut d4,
            &submit_req(json!(6), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&legacy_replay, 6, RpcErrorCode::FENCING_CONFLICT);
        let message = legacy_replay["error"]["message"]
            .as_str()
            .expect("guidance");
        assert!(message.contains("manual reconciliation"));
        assert!(!message.contains(PROTECTED_SETTLE_ACK_METHOD));
        let current_receipt = send_rpc_value(
            &mut d4,
            &receipt_req(json!(7), "vault.use_domain_binding", OP_PROTECTED_2),
        );
        assert_eq!(
            current_receipt["result"]["result"]["reconciliation_path"],
            PROTECTED_SETTLE_ACK_METHOD
        );

        let current_settled = send_rpc_value(
            &mut d4,
            &settle_ack_req(json!(3), OP_PROTECTED_2, &conf_op2, REQ_USD_MICROS),
        );
        assert_eq!(current_settled["result"]["status"], "settled");
        shutdown_authorized(d4.client(), 4);
        assert!(d4.wait_exit(EXIT_TIMEOUT).success());

        let stderr = format!("{first_log}\n{}", d4.stderr_text());
        assert!(has_settle_event_reason(
            &stderr,
            "receiver_log_corrupt",
            true
        ));
        assert!(has_settle_event_reason(
            &stderr,
            "receiver_receipt_legacy_manual_reconcile",
            true
        ));
        let key_hex = to_lower_hex(&mixed_unknown.key);
        let hmac_hex = to_lower_hex(&mixed_hmac);
        for forbidden in [
            key_hex.as_str(),
            hmac_hex.as_str(),
            OP_PROTECTED_1,
            OP_PROTECTED_2,
            conf_op1.as_str(),
            conf_op2.as_str(),
        ] {
            assert!(
                !stderr.contains(forbidden),
                "sensitive field in test daemon diagnostics"
            );
        }
        assert_eq!(
            inspect_dispatch_state(&mixed_unknown, OP_PROTECTED_1),
            (
                "manual_reconcile".to_owned(),
                "held".to_owned(),
                "unknown".to_owned(),
            )
        );
        assert_eq!(
            inspect_reservation_state(&mixed_unknown, OP_PROTECTED_1).0,
            "possible_send"
        );
        assert_eq!(
            inspect_dispatch_state(&mixed_unknown, OP_PROTECTED_2),
            (
                "acknowledged".to_owned(),
                "settled".to_owned(),
                "acknowledged".to_owned(),
            )
        );
        assert_eq!(
            inspect_protected_counts(&mixed_unknown).dispatch_settlements,
            1
        );
        assert_eq!(
            inspect_binding_spend(&mixed_unknown),
            (
                REQ_USD_MICROS as i64,
                REQ_TOKENS as i64,
                REQ_STEPS as i64,
                0
            )
        );
    }

    fn restore_db_only_keep_receiver(profile: &TestProfile, snapshot: &[u8]) {
        let db_path = profile.db_path();
        for suffix in ["-wal", "-shm"] {
            let sidecar = db_path.with_file_name(format!("profile.db{suffix}"));
            let _ = fs::remove_file(sidecar);
        }
        fs::write(&db_path, snapshot).expect("restore profile.db");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).expect("chmod profile.db");
    }

    fn assert_no_binding_account(profile: &TestProfile) {
        // The pre-submit database has no binding budget account yet. A failed
        // admission must leave it absent, not create a zero-spend row.
        let mut storage = open_profile_db(profile);
        let count = storage
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT COUNT(*) FROM _guanxi_budget_accounts
                 WHERE account_kind = 'binding' AND account_id = ?1;",
                    &[guanxid::storage::SqlValue::Text(
                        PROTECTED_BINDING_ID.to_owned(),
                    )],
                )?
                .get_i64(0)
            })
            .expect("count binding accounts");
        storage.close().expect("close DB");
        assert_eq!(count, 0);
    }

    #[test]
    fn stage3_sender_db_snapshot_restore_k1_first_blocks_unaccounted_effects() {
        for (tag, use_legacy_rx) in [("cur", false), ("leg", true)] {
            let profile = TestProfile::new(tag);
            let hmac = hmac_key_for(&profile, &format!("hmac-{tag}"));

            // 1. Create profile, shut down cleanly, and snapshot DB BEFORE the first submit(K1).
            let (mut init, _ready) =
                spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
            shutdown_authorized(init.client(), 1);
            assert!(init.wait_exit(EXIT_TIMEOUT).success());
            let snap = fs::read(profile.db_path()).expect("read closed profile snapshot");

            // 2. Run first submit(OP_PROTECTED_1) successfully and shut down cleanly.
            let (mut first_run, _ready) =
                spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
            let first = send_rpc_value(
                &mut first_run,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            );
            assert_eq!(first["result"]["status"], "delivered");
            assert_eq!(first["result"]["settlement_status"], "settled");
            let conf_1 = first["result"]["confirmation_id"]
                .as_str()
                .expect("confirmation_id")
                .to_owned();
            shutdown_authorized(first_run.client(), 2);
            assert!(first_run.wait_exit(EXIT_TIMEOUT).success());

            if use_legacy_rx {
                let recs = read_receiver_records(&profile);
                assert_eq!(recs.len(), 1);
                rewrite_receiver_records(&profile, &[to_legacy_e23d462_record(&recs[0])]);
            }
            let rx_path = profile.dir.join("receiver.jsonl");
            let rx_before = fs::read(&rx_path).expect("read receiver.jsonl before restore");
            assert_eq!(read_receiver_records(&profile).len(), 1);

            // 3. Restore ONLY sender DB from snapshot, preserving independent receiver.jsonl.
            restore_db_only_keep_receiver(&profile, &snap);

            // 4. Reopen: startup snapshot reconciliation detects the missing operation and blocks
            //    new admissions early (no evt:N collision, no held reserve, no receiver append).
            let (mut replayed, ready) =
                spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
            assert_eq!(ready["admission_blocked"], true);
            assert_eq!(
                ready["admission_block_reason"],
                "receiver_snapshot_missing_operation"
            );
            assert_eq!(ready["execution_ready"], false);

            let dup = send_rpc_value(
                &mut replayed,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            );
            assert_error(&dup, 1, RpcErrorCode::FENCING_CONFLICT);
            assert!(dup.get("result").is_none());
            assert!(dup["error"].get("data").is_none());
            assert_eq!(
                fs::read(&rx_path).expect("read receiver.jsonl after dup"),
                rx_before,
                "duplicate submit must not append to or alter receiver.jsonl ({tag})"
            );

            let fenced = send_rpc_value(
                &mut replayed,
                &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
            );
            assert_error(&fenced, 2, RpcErrorCode::FENCING_CONFLICT);
            assert_eq!(
                fs::read(&rx_path).expect("read receiver.jsonl after retry"),
                rx_before
            );

            // Legacy receipt stays on manual reconciliation; current receipt cannot settle an
            // operation missing from sender DB.
            let ack = send_rpc_value(
                &mut replayed,
                &settle_ack_req(json!(3), OP_PROTECTED_1, &conf_1, REQ_USD_MICROS),
            );
            if use_legacy_rx {
                assert_error(&ack, 3, RpcErrorCode::FENCING_CONFLICT);
            } else {
                assert_error(&ack, 3, RpcErrorCode::POLICY_DENIED);
            }
            assert!(ack.get("result").is_none());
            assert!(ack["error"].get("data").is_none());

            // Distinct key K2 is also refused early without creating a stuck reserve or losing K1.
            let second = send_rpc_value(
                &mut replayed,
                &submit_req(json!(4), OP_PROTECTED_2, valid_params()),
            );
            assert_error(&second, 4, RpcErrorCode::FENCING_CONFLICT);
            assert!(second.get("result").is_none());
            assert!(second["error"].get("data").is_none());
            shutdown_authorized(replayed.client(), 5);
            assert!(replayed.wait_exit(EXIT_TIMEOUT).success());

            let stderr = replayed.stderr_text();
            assert!(stderr.lines().any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|value| {
                    value["event"] == "protected_denied"
                        && value["method"] == PROTECTED_SUBMIT_METHOD
                        && value["reason"] == "receiver_snapshot_missing_operation"
                        && value["post_commit_held"] == false
                })
            }));
            if use_legacy_rx {
                assert!(has_settle_event_reason(
                    &stderr,
                    "receiver_receipt_legacy_manual_reconcile",
                    true
                ));
            }
            let key_hex = to_lower_hex(&profile.key);
            let hmac_hex = to_lower_hex(&hmac);
            for forbidden in [
                key_hex.as_str(),
                hmac_hex.as_str(),
                OP_PROTECTED_1,
                OP_PROTECTED_2,
                conf_1.as_str(),
            ] {
                assert!(!stderr.contains(forbidden), "sensitive field in stderr");
            }

            assert_eq!(
                fs::read(&rx_path).expect("read receiver.jsonl after restore session"),
                rx_before
            );
            let counts = inspect_protected_counts(&profile);
            assert_eq!(counts.dispatch_events, 0);
            assert_eq!(counts.dispatch_attempts, 0);
            assert_eq!(counts.dispatch_settlements, 0);
            assert_eq!(counts.reservations, 0);
            assert_no_binding_account(&profile);
        }
    }

    #[test]
    fn stage3_sender_db_snapshot_restore_k2_first_blocks_new_admissions() {
        for (tag, use_legacy_rx) in [("k2cur", false), ("k2leg", true)] {
            let profile = TestProfile::new(tag);
            let hmac = hmac_key_for(&profile, &format!("hmac-{tag}"));

            // 1. Create profile and snapshot DB BEFORE first submit(K1).
            let (mut init, _ready) =
                spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
            shutdown_authorized(init.client(), 1);
            assert!(init.wait_exit(EXIT_TIMEOUT).success());
            let snap = fs::read(profile.db_path()).expect("read closed profile snapshot");

            // 2. Deliver K1 (10_000 usd_micros) and preserve receiver.jsonl.
            let (mut first_run, _ready) =
                spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
            let first = send_rpc_value(
                &mut first_run,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            );
            assert_eq!(first["result"]["status"], "delivered");
            assert_eq!(first["result"]["settlement_status"], "settled");
            let conf_1 = first["result"]["confirmation_id"]
                .as_str()
                .expect("confirmation_id")
                .to_owned();
            shutdown_authorized(first_run.client(), 2);
            assert!(first_run.wait_exit(EXIT_TIMEOUT).success());

            if use_legacy_rx {
                let recs = read_receiver_records(&profile);
                assert_eq!(recs.len(), 1);
                rewrite_receiver_records(&profile, &[to_legacy_e23d462_record(&recs[0])]);
            }
            let rx_path = profile.dir.join("receiver.jsonl");
            let rx_before = fs::read(&rx_path).expect("read receiver.jsonl before restore");

            // 3. Roll back ONLY sender DB; receiver.jsonl still contains K1 (10_000).
            restore_db_only_keep_receiver(&profile, &snap);

            // 4. Reopen and send K2 FIRST (without K1), then 9 more distinct keys (10 new keys
            //    would otherwise reach 110_000 > binding max 100_000 on legacy logs, or hang K2
            //    without receipt on current logs).
            let (mut reopened, ready) =
                spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
            assert_eq!(ready["admission_blocked"], true);
            assert_eq!(
                ready["admission_block_reason"],
                "receiver_snapshot_missing_operation"
            );
            assert_eq!(ready["execution_ready"], false);

            let k2 = send_rpc_value(
                &mut reopened,
                &submit_req(json!(1), OP_PROTECTED_2, valid_params()),
            );
            assert_error(&k2, 1, RpcErrorCode::FENCING_CONFLICT);
            assert!(k2.get("result").is_none());
            assert!(k2["error"].get("data").is_none());

            for i in 2..=10u64 {
                let op_key = format!("opk-prot-post-{i:010}");
                let resp = send_rpc_value(
                    &mut reopened,
                    &submit_req(json!(i), &op_key, valid_params()),
                );
                assert_error(&resp, i, RpcErrorCode::FENCING_CONFLICT);
                assert!(resp.get("result").is_none());
                assert!(resp["error"].get("data").is_none());
            }

            let create_blocked = send_rpc_value(
                &mut reopened,
                &create_req(json!(11), "opk-prot-task-000001", "t-snap-blk", "blocked"),
            );
            assert_error(&create_blocked, 11, RpcErrorCode::FENCING_CONFLICT);
            assert!(create_blocked.get("result").is_none());
            assert!(create_blocked["error"].get("data").is_none());

            // Existing late-ACK reconciliation path remains reachable.
            let ack = send_rpc_value(
                &mut reopened,
                &settle_ack_req(json!(12), OP_PROTECTED_1, &conf_1, REQ_USD_MICROS),
            );
            if use_legacy_rx {
                assert_error(&ack, 12, RpcErrorCode::FENCING_CONFLICT);
            } else {
                assert_error(&ack, 12, RpcErrorCode::POLICY_DENIED);
            }
            shutdown_authorized(reopened.client(), 13);
            assert!(reopened.wait_exit(EXIT_TIMEOUT).success());

            assert_eq!(
                fs::read(&rx_path).expect("read receiver.jsonl after K2-first"),
                rx_before,
                "receiver.jsonl must remain unchanged at 10_000 ({tag})"
            );
            let counts = inspect_protected_counts(&profile);
            assert_eq!(counts.dispatch_events, 0);
            assert_eq!(counts.dispatch_attempts, 0);
            assert_eq!(counts.dispatch_settlements, 0);
            assert_eq!(counts.reservations, 0);
            assert_no_binding_account(&profile);

            let stderr = reopened.stderr_text();
            assert!(stderr.lines().any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|value| {
                    value["event"] == "protected_denied"
                        && value["method"] == PROTECTED_SUBMIT_METHOD
                        && value["reason"] == "receiver_snapshot_missing_operation"
                        && value["post_commit_held"] == false
                })
            }));
            if use_legacy_rx {
                assert!(has_settle_event_reason(
                    &stderr,
                    "receiver_receipt_legacy_manual_reconcile",
                    true
                ));
            }
            let key_hex = to_lower_hex(&profile.key);
            let hmac_hex = to_lower_hex(&hmac);
            for forbidden in [
                key_hex.as_str(),
                hmac_hex.as_str(),
                OP_PROTECTED_1,
                OP_PROTECTED_2,
                conf_1.as_str(),
            ] {
                assert!(!stderr.contains(forbidden), "sensitive field in stderr");
            }

            // Revocation still applies on the rolled-back profile and takes precedence over the
            // snapshot block (no oracle leak to revoked callers).
            let mut rev_opts = V3Opts::open_existing(Some(SUBJECT));
            rev_opts.flags |= FLAG_REVOKE_BINDING;
            let (mut revoked, rev_ready) = spawn_v3_ready(&profile, &hmac, rev_opts);
            assert_eq!(rev_ready["admission_blocked"], true);
            let rev_submit = send_rpc_value(
                &mut revoked,
                &submit_req(json!(1), OP_PROTECTED_2, valid_params()),
            );
            assert_error(&rev_submit, 1, RpcErrorCode::POLICY_DENIED);
            shutdown_authorized(revoked.client(), 2);
            assert!(revoked.wait_exit(EXIT_TIMEOUT).success());
            assert!(has_denied_reason(&revoked.stderr_text(), "revoked"));
            assert_eq!(inspect_binding_state(&profile).2, 1);
            assert_eq!(inspect_protected_counts(&profile).dispatch_events, 0);
        }
    }

    #[test]
    fn stage3_corrupt_receiver_at_open_blocks_new_submit_without_reserve() {
        let profile = TestProfile::new("s3crpt");
        let hmac = hmac_key_for(&profile, "hmac-s3crpt");
        let (mut init, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());

        let corrupt = b"{\"corrupt\":true}\n";
        rewrite_receiver_bytes(&profile, corrupt);

        let (mut reopened, ready) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        assert_eq!(ready["admission_blocked"], true);
        assert_eq!(ready["admission_block_reason"], "receiver_log_corrupt");
        assert_eq!(ready["execution_ready"], false);

        let blocked = send_rpc_value(
            &mut reopened,
            &submit_req(json!(1), OP_PROTECTED_2, valid_params()),
        );
        assert_error(&blocked, 1, RpcErrorCode::FENCING_CONFLICT);
        assert!(blocked.get("result").is_none());
        assert!(blocked["error"].get("data").is_none());

        let ack = send_rpc_value(
            &mut reopened,
            &settle_ack_req(
                json!(2),
                OP_PROTECTED_1,
                "local-rx-0123456789abcdef",
                REQ_USD_MICROS,
            ),
        );
        assert_error(&ack, 2, RpcErrorCode::FENCING_CONFLICT);
        shutdown_authorized(reopened.client(), 3);
        assert!(reopened.wait_exit(EXIT_TIMEOUT).success());

        assert_eq!(
            fs::read(profile.dir.join("receiver.jsonl")).expect("read corrupt rx"),
            corrupt
        );
        let counts = inspect_protected_counts(&profile);
        assert_eq!(counts.dispatch_events, 0);
        assert_eq!(counts.reservations, 0);
        assert!(has_settle_event_reason(
            &reopened.stderr_text(),
            "receiver_log_corrupt",
            true
        ));
    }

    fn read_profile_marker(profile: &TestProfile) -> String {
        let mut storage = open_profile_db(profile);
        let marker = storage
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT marker FROM _guanxi_local_test_profile WHERE singleton_id = 1;",
                    &[],
                )?
                .get_text(0)
                .map(str::to_owned)
            })
            .expect("read profile marker");
        storage.close().expect("close DB");
        marker
    }

    fn set_profile_marker(profile: &TestProfile, marker: &str) {
        let mut storage = open_profile_db(profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_local_test_profile SET marker = ?1 WHERE singleton_id = 1;",
                    &[guanxid::storage::SqlValue::Text(marker.to_owned())],
                )?;
                Ok(())
            })
            .expect("update profile marker");
        storage.close().expect("close DB");
    }

    fn inspect_task_count(profile: &TestProfile) -> i64 {
        let mut storage = open_profile_db(profile);
        let count = storage
            .with_transaction(|tx| {
                tx.query_row("SELECT COUNT(*) FROM atomic_tasks;", &[])?
                    .get_i64(0)
            })
            .expect("count atomic_tasks");
        storage.close().expect("close DB");
        count
    }

    fn assert_non_v3_open_rejected(profile: &TestProfile, label: &str) {
        use super::super::atomic_common::spawn_v2;
        use super::super::spawn_profile;

        let expected = "protected profile cannot be opened in non-protected mode";
        for subject in [Some(SUBJECT), None] {
            let mut v2_atomic = spawn_v2(
                profile,
                &profile.key,
                true,
                subject,
                FLAG_ATOMIC_ENABLE,
                TARGET_NONE,
                0,
            );
            assert_ready_failure(&mut v2_atomic, EXIT_TIMEOUT);
            assert!(
                v2_atomic.stderr_text().contains(expected),
                "{label} v2-atomic subject={subject:?}: {}",
                v2_atomic.stderr_text()
            );

            let mut v2_plain = spawn_v2(profile, &profile.key, true, subject, 0, TARGET_NONE, 0);
            assert_ready_failure(&mut v2_plain, EXIT_TIMEOUT);
            assert!(
                v2_plain.stderr_text().contains(expected),
                "{label} v2-no-opt-in subject={subject:?}: {}",
                v2_plain.stderr_text()
            );

            let mut v1 = spawn_profile(profile, &profile.key, true, subject);
            assert_ready_failure(&mut v1, EXIT_TIMEOUT);
            assert!(
                v1.stderr_text().contains(expected),
                "{label} v1 subject={subject:?}: {}",
                v1.stderr_text()
            );
        }
    }

    #[test]
    fn stage3_downgrade_to_v1_v2_blocked_after_snapshot_restore_and_old_marker() {
        let profile = TestProfile::new("s3dg");
        let hmac = hmac_key_for(&profile, "hmac-s3dg");

        // 1. Create v3 profile (writes v3 marker), shut down cleanly, and snapshot DB before K1.
        let (mut init, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(
            read_profile_marker(&profile),
            "guanxi-local-test-profile-v3"
        );
        let snap = fs::read(profile.db_path()).expect("read closed profile snapshot");

        // 2. Execute K1 and keep independent receiver.jsonl.
        let (mut first_run, _ready) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        let delivered = send_rpc_value(
            &mut first_run,
            &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
        );
        assert_eq!(delivered["result"]["status"], "delivered");
        shutdown_authorized(first_run.client(), 2);
        assert!(first_run.wait_exit(EXIT_TIMEOUT).success());

        let rx_path = profile.dir.join("receiver.jsonl");
        let rx_before = fs::read(&rx_path).expect("read receiver.jsonl before restore");
        assert_eq!(read_receiver_records(&profile).len(), 1);

        // 3. Restore ONLY sender DB from pre-K1 snapshot; v3 blocks task.create.
        restore_db_only_keep_receiver(&profile, &snap);
        let (mut blocked_v3, ready) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        assert_eq!(ready["admission_blocked"], true);
        assert_eq!(
            ready["admission_block_reason"],
            "receiver_snapshot_missing_operation"
        );
        assert_eq!(ready["execution_ready"], false);
        let create_blocked = send_rpc_value(
            &mut blocked_v3,
            &create_req(json!(1), K_CREATE, "t-dg-blocked", "must not create"),
        );
        assert_error(&create_blocked, 1, RpcErrorCode::FENCING_CONFLICT);
        shutdown_authorized(blocked_v3.client(), 2);
        assert!(blocked_v3.wait_exit(EXIT_TIMEOUT).success());

        // 4. Reopening the same protected profile via v2 (with/without opt-in) or v1 (with/without
        //    subject) MUST fail before ready, migrations, or any writes.
        let db_before_downgrade = file_bytes(&profile.db_path());
        assert_non_v3_open_rejected(&profile, "v3-marker-snapshot");
        assert_eq!(
            file_bytes(&profile.db_path()),
            db_before_downgrade,
            "failed v1/v2 open must not alter profile.db"
        );
        assert_eq!(
            fs::read(&rx_path).expect("read receiver.jsonl"),
            rx_before,
            "failed v1/v2 open must not alter receiver.jsonl"
        );
        assert_eq!(inspect_task_count(&profile), 0);

        // 5. Even with legacy v1 marker (simulating pre-fix/e23d462 v3), protected tables still
        //    block v1/v2 before ready while v3 stays readable and fenced.
        set_profile_marker(&profile, "guanxi-local-test-profile-v1");
        let db_old_marker = file_bytes(&profile.db_path());
        assert_non_v3_open_rejected(&profile, "legacy-marker-snapshot");
        assert_eq!(file_bytes(&profile.db_path()), db_old_marker);
        assert_eq!(fs::read(&rx_path).expect("read receiver.jsonl"), rx_before);
        assert_eq!(inspect_task_count(&profile), 0);

        let (mut reopened_v3, ready_v3) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        assert_eq!(ready_v3["admission_blocked"], true);
        assert_eq!(
            ready_v3["admission_block_reason"],
            "receiver_snapshot_missing_operation"
        );
        assert_error(
            &send_rpc_value(
                &mut reopened_v3,
                &create_req(json!(1), K_CREATE, "t-dg-blocked-2", "still blocked"),
            ),
            1,
            RpcErrorCode::FENCING_CONFLICT,
        );
        shutdown_authorized(reopened_v3.client(), 2);
        assert!(reopened_v3.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(inspect_task_count(&profile), 0);
        assert_eq!(fs::read(&rx_path).expect("read receiver.jsonl"), rx_before);

        // 6. Dropping only local_test_protected_meta while leaving other protected tables and the
        //    old v1 marker must still refuse v1/v2 downgrade before ready.
        {
            let mut storage = open_profile_db(&profile);
            storage
                .with_transaction(|tx| {
                    tx.execute("DROP TABLE local_test_protected_meta;", &[])?;
                    Ok(())
                })
                .expect("drop local_test_protected_meta");
            storage.close().expect("close DB");
        }
        let db_partial = file_bytes(&profile.db_path());
        assert_non_v3_open_rejected(&profile, "partial-protected-tables");
        assert_eq!(file_bytes(&profile.db_path()), db_partial);
        assert_eq!(inspect_task_count(&profile), 0);
    }

    #[test]
    fn stage3_downgrade_to_v1_v2_blocked_on_expired_protected_profile() {
        let profile = TestProfile::new("s3dgx");
        let hmac = hmac_key_for(&profile, "hmac-s3dgx");
        let (mut init, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());

        // Age protected metadata past the 24h policy window (as in reconcile_only/expired check).
        {
            let mut storage = open_profile_db(&profile);
            storage
                .with_transaction(|tx| {
                    let t0 = tx
                        .query_row(
                            "SELECT fixture_t0_ms FROM local_test_protected_meta WHERE singleton_id = 1;",
                            &[],
                        )?
                        .get_i64(0)?;
                    let aged_t0 = t0.saturating_sub(25 * 3_600_000).max(60_001);
                    tx.execute(
                        "UPDATE local_test_protected_meta SET fixture_t0_ms = ?1 WHERE singleton_id = 1;",
                        &[guanxid::storage::SqlValue::Integer(aged_t0)],
                    )?;
                    Ok(())
                })
                .expect("age protected meta");
            storage.close().expect("close DB");
        }

        let mut v3_expired = spawn_v3(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        assert_ready_failure(&mut v3_expired, EXIT_TIMEOUT);
        assert!(
            !v3_expired
                .stderr_text()
                .contains("\"status\":\"reconcile_only\""),
            "unexpected reconcile_only: {}",
            v3_expired.stderr_text()
        );

        let db_before = file_bytes(&profile.db_path());
        assert_non_v3_open_rejected(&profile, "expired-v3-marker");
        assert_eq!(file_bytes(&profile.db_path()), db_before);
        assert_eq!(inspect_task_count(&profile), 0);

        // Old v1 marker on an expired protected profile must also be rejected for v1/v2.
        set_profile_marker(&profile, "guanxi-local-test-profile-v1");
        let db_old = file_bytes(&profile.db_path());
        assert_non_v3_open_rejected(&profile, "expired-legacy-marker");
        assert_eq!(file_bytes(&profile.db_path()), db_old);
        assert_eq!(inspect_task_count(&profile), 0);
    }

    #[test]
    fn stage3_valid_v1_and_v2_remain_usable_and_blocked_from_v3() {
        use super::super::atomic_common::spawn_v2;
        use super::super::spawn_profile;

        // Valid v1 keeps v1 marker, reopens under v1 and v2 without opt-in, and fails under v3.
        let v1_profile = TestProfile::new("s3ok1");
        let (mut v1_init, _ready) = spawn_ready(&v1_profile, false, Some(SUBJECT));
        shutdown_authorized(v1_init.client(), 1);
        assert!(v1_init.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(
            read_profile_marker(&v1_profile),
            "guanxi-local-test-profile-v1"
        );
        let (mut v1_reopen, _ready) = spawn_ready(&v1_profile, true, Some(SUBJECT));
        assert_health(v1_reopen.client(), 1);
        shutdown_authorized(v1_reopen.client(), 2);
        assert!(v1_reopen.wait_exit(EXIT_TIMEOUT).success());
        let mut v2_no_opt = spawn_v2(
            &v1_profile,
            &v1_profile.key,
            true,
            Some(SUBJECT),
            0,
            TARGET_NONE,
            0,
        );
        let v2_no_opt_ready = v2_no_opt.expect_ready(READY_TIMEOUT);
        assert_eq!(v2_no_opt_ready["status"], "ready");
        assert!(v2_no_opt_ready.get("atomic_enabled").is_none());
        shutdown_authorized(v2_no_opt.client(), 1);
        assert!(v2_no_opt.wait_exit(EXIT_TIMEOUT).success());
        let v1_hmac = hmac_key_for(&v1_profile, "hmac-s3ok1");
        assert_ready_failure(
            &mut spawn_v3(&v1_profile, &v1_hmac, V3Opts::open_existing(Some(SUBJECT))),
            EXIT_TIMEOUT,
        );

        // Valid v2 keeps v1 marker, reopens under v2 with atomic opt-in, and fails under v3.
        let v2_profile = TestProfile::new("s3ok2");
        let (mut v2_init, _ready) = spawn_v2_ready(
            &v2_profile,
            false,
            Some(SUBJECT),
            FLAG_ATOMIC_ENABLE,
            TARGET_NONE,
            0,
        );
        let created = send_rpc_value(
            &mut v2_init,
            &create_req(json!(1), K_CREATE, "v2-compat-task", "compat"),
        );
        assert!(
            created.get("error").is_none(),
            "v2 create failed: {created}"
        );
        shutdown_authorized(v2_init.client(), 2);
        assert!(v2_init.wait_exit(EXIT_TIMEOUT).success());
        assert_eq!(
            read_profile_marker(&v2_profile),
            "guanxi-local-test-profile-v1"
        );
        let (mut v2_reopen, _ready) = spawn_v2_ready(
            &v2_profile,
            true,
            Some(SUBJECT),
            FLAG_ATOMIC_ENABLE,
            TARGET_NONE,
            0,
        );
        let handoff = send_rpc_value(&mut v2_reopen, &handoff_req(json!(1), "v2-compat-task"));
        assert!(
            handoff.get("error").is_none(),
            "v2 handoff failed: {handoff}"
        );
        shutdown_authorized(v2_reopen.client(), 2);
        assert!(v2_reopen.wait_exit(EXIT_TIMEOUT).success());
        let v2_hmac = hmac_key_for(&v2_profile, "hmac-s3ok2");
        assert_ready_failure(
            &mut spawn_v3(&v2_profile, &v2_hmac, V3Opts::open_existing(Some(SUBJECT))),
            EXIT_TIMEOUT,
        );

        // v1 without subject still works on valid v1 profile.
        let mut v1_no_subj = spawn_profile(&v1_profile, &v1_profile.key, true, None);
        let v1_no_subj_ready = v1_no_subj.expect_ready(READY_TIMEOUT);
        assert_eq!(v1_no_subj_ready["subject_confirmed"], false);
        v1_no_subj.close_client();
        assert!(v1_no_subj.wait_exit(EXIT_TIMEOUT).success());
    }
}

fn read_atomic_quota(profile: &TestProfile) -> (i64, i64, i64) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT logical_max_bytes, completion_reserve_logical_bytes, used_bytes
                 FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
                &[],
            )?;
            Ok((r.get_i64(0)?, r.get_i64(1)?, r.get_i64(2)?))
        })
        .expect("read atomic quota");
    storage.close().expect("close DB");
    row
}

fn update_atomic_quota(profile: &TestProfile, logical_max_bytes: i64, used_bytes: i64) {
    let mut storage = open_profile_db(profile);
    storage
        .with_transaction(|tx| {
            let updated = tx.execute(
                "UPDATE _guanxi_atomic_meta
                 SET logical_max_bytes = ?1, used_bytes = ?2
                 WHERE singleton_id = 1;",
                &[
                    guanxid::storage::SqlValue::Integer(logical_max_bytes),
                    guanxid::storage::SqlValue::Integer(used_bytes),
                ],
            )?;
            assert_eq!(updated, 1);
            Ok(())
        })
        .expect("update atomic quota");
    storage.close().expect("close DB");
}

#[test]
fn stage3_revocation_uses_completion_reserve_and_fails_closed_when_exhausted() {
    // 1. Both grant revoke and binding revoke succeed inside the 1 MiB completion reserve while
    //    ordinary commands are refused with CAPACITY_LIMIT_EXCEEDED.
    for (tag, flag, is_grant) in [
        ("rgr", FLAG_REVOKE_GRANT, true),
        ("rbr", FLAG_REVOKE_BINDING, false),
    ] {
        let profile = TestProfile::new(tag);
        let hmac = hmac_key_for(&profile, &format!("hmac-{tag}"));
        let (mut init, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());

        let (_, reserve, used_before) = read_atomic_quota(&profile);
        assert!(reserve > 0);
        let max_with_reserve_only = used_before + reserve;
        update_atomic_quota(&profile, max_with_reserve_only, used_before);
        let counts_before = inspect_protected_counts(&profile);

        // Ordinary command cannot consume the completion reserve.
        let (mut normal, _ready) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        let denied = send_rpc_value(
            &mut normal,
            &create_req(json!(1), K_CREATE, TASK_ID, "blocked"),
        );
        assert_error(&denied, 1, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
        shutdown_authorized(normal.client(), 2);
        assert!(normal.wait_exit(EXIT_TIMEOUT).success());

        let counts_after_normal = inspect_protected_counts(&profile);
        assert_eq!(counts_after_normal.receipts, counts_before.receipts);
        assert_eq!(counts_after_normal.outbox, counts_before.outbox);
        assert_eq!(read_atomic_quota(&profile).2, used_before);

        // Revocation succeeds using the completion reserve up to logical_max_bytes.
        let mut rev_opts = V3Opts::open_existing(Some(SUBJECT));
        rev_opts.flags |= flag;
        let (mut revoked, _ready) = spawn_v3_ready(&profile, &hmac, rev_opts);
        shutdown_authorized(revoked.client(), 1);
        assert!(revoked.wait_exit(EXIT_TIMEOUT).success());

        let (_, _, used_after) = read_atomic_quota(&profile);
        assert!(used_after > used_before);
        assert!(used_after <= max_with_reserve_only);
        if is_grant {
            assert_eq!(
                inspect_grant_revocation(&profile),
                (1, "revoked".to_owned(), "LOCAL_TEST_REVOKED".to_owned())
            );
        } else {
            assert_eq!(inspect_binding_state(&profile), (2, 2, 1, 1));
        }
        let counts_after_rev = inspect_protected_counts(&profile);
        assert_eq!(counts_after_rev.receipts, counts_before.receipts + 1);
        assert_eq!(counts_after_rev.outbox, counts_before.outbox + 1);

        // Reopen without revocation flags. Authorization must still deny before charging,
        // even though normal quota has run out.
        let (mut reopened, _) =
            spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
        assert_error(
            &send_rpc_value(
                &mut reopened,
                &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
            ),
            1,
            RpcErrorCode::POLICY_DENIED,
        );
        shutdown_authorized(reopened.client(), 2);
        assert!(reopened.wait_exit(EXIT_TIMEOUT).success());
        let after_restart = inspect_protected_counts(&profile);
        assert_eq!(after_restart.receipts, counts_after_rev.receipts);
        assert_eq!(after_restart.outbox, counts_after_rev.outbox);
        assert_eq!(read_atomic_quota(&profile).2, used_after);
    }

    // 2. Full exhaustion (used_bytes == logical_max_bytes) fails startup closed with zero
    //    false-success revocation rows, receipts, or outbox events.
    for (tag, flag, is_grant) in [
        ("rgf", FLAG_REVOKE_GRANT, true),
        ("rbf", FLAG_REVOKE_BINDING, false),
    ] {
        let profile = TestProfile::new(tag);
        let hmac = hmac_key_for(&profile, &format!("hmac-{tag}"));
        let (mut init, _ready) = spawn_v3_ready(&profile, &hmac, V3Opts::create_new(Some(SUBJECT)));
        shutdown_authorized(init.client(), 1);
        assert!(init.wait_exit(EXIT_TIMEOUT).success());

        let (_, reserve, used_before) = read_atomic_quota(&profile);
        let exhausted_max = used_before + reserve;
        update_atomic_quota(&profile, exhausted_max, exhausted_max);
        let counts_before = inspect_protected_counts(&profile);

        let mut rev_opts = V3Opts::open_existing(Some(SUBJECT));
        rev_opts.flags |= flag;
        let mut failed = spawn_v3(&profile, &hmac, rev_opts);
        assert_ready_failure(&mut failed, EXIT_TIMEOUT);
        assert!(
            failed
                .stderr_text()
                .contains("atomic-refusal:capacity_limit"),
            "unexpected stderr for {tag}: {}",
            failed.stderr_text()
        );

        let counts_after = inspect_protected_counts(&profile);
        assert_eq!(counts_after.grant_revocations, 0);
        assert_eq!(counts_after.receipts, counts_before.receipts);
        assert_eq!(counts_after.outbox, counts_before.outbox);
        assert_eq!(read_atomic_quota(&profile).2, exhausted_max);
        if !is_grant {
            assert_eq!(inspect_binding_state(&profile), (1, 1, 0, 0));
        }
    }
}

#[test]
fn stage3_held_unknown_retry_after_deadline_and_reserved_reconcile_path() {
    let profile = TestProfile::new("s3dln");
    let hmac = hmac_key_for(&profile, "hmac-s3dln");
    let mut opts = V3Opts::create_new(Some(SUBJECT));
    opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    let (mut daemon, _ready) = spawn_v3_ready(&profile, &hmac, opts);
    let lost = send_rpc_value(
        &mut daemon,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&lost, 1, RpcErrorCode::INTERNAL_ERROR);
    shutdown_authorized(daemon.client(), 2);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let rx = read_receiver_records(&profile);
    assert_eq!(rx.len(), 1);
    let conf_id = rx[0]["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();

    // Expire operational dispatch deadline while policy, grant, and binding remain valid (24h).
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                let updated = tx.execute(
                    "UPDATE dispatch_events
                     SET created_ms = CASE WHEN created_ms > 2000 THEN created_ms - 2000 ELSE 0 END,
                         deadline_ms = CASE WHEN created_ms > 2000 THEN created_ms - 1000 ELSE 1 END
                     WHERE method = 'vault.use_domain_binding' AND operation_key = ?1;",
                    &[guanxid::storage::SqlValue::Text(OP_PROTECTED_1.to_owned())],
                )?;
                assert_eq!(updated, 1);
                Ok(())
            })
            .expect("expire dispatch deadline");
        storage.close().expect("close DB");
    }

    let (mut replay, _ready) =
        spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    for id in [1u64, 2] {
        let resp = send_rpc_value(
            &mut replay,
            &submit_req(json!(id), OP_PROTECTED_1, valid_params()),
        );
        assert_error(&resp, id, RpcErrorCode::FENCING_CONFLICT);
        let msg = resp["error"]["message"].as_str().expect("retry message");
        assert!(!msg.contains("policy denied"), "retry {id}: {msg}");
        assert!(msg.contains("post_commit_held"), "retry {id}: {msg}");
        assert!(
            msg.contains("reservation_state=possible_send"),
            "retry {id}: {msg}"
        );
        assert!(msg.contains("operation.get_receipt"), "retry {id}: {msg}");
        assert!(
            msg.contains(PROTECTED_SETTLE_ACK_METHOD),
            "retry {id}: {msg}"
        );
        assert!(resp["error"].get("data").is_none(), "retry {id}: {resp}");
    }
    shutdown_authorized(replay.client(), 3);
    assert!(replay.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(
        inspect_dispatch_state(&profile, OP_PROTECTED_1),
        (
            "manual_reconcile".to_owned(),
            "held".to_owned(),
            "unknown".to_owned(),
        )
    );
    {
        let mut storage = open_profile_db(&profile);
        let last_err = storage
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT last_error_code FROM dispatch_events
                     WHERE method = 'vault.use_domain_binding' AND operation_key = ?1;",
                    &[guanxid::storage::SqlValue::Text(OP_PROTECTED_1.to_owned())],
                )?
                .get_text(0)
                .map(str::to_owned)
            })
            .expect("read last_error_code");
        storage.close().expect("close DB");
        assert_eq!(last_err, "deadline_expired");
    }

    // ReservationState::Reserved must route to manual_reconcile, never settle_ack.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_budget_reservations SET state = 'reserved'
                     WHERE method = 'vault.use_domain_binding' AND operation_key = ?1;",
                    &[guanxid::storage::SqlValue::Text(OP_PROTECTED_1.to_owned())],
                )?;
                Ok(())
            })
            .expect("set reserved state");
        storage.close().expect("close DB");
    }
    let (mut reserved, _ready) =
        spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    let res_receipt = send_rpc_value(
        &mut reserved,
        &receipt_req(json!(1), "vault.use_domain_binding", OP_PROTECTED_1),
    );
    assert_eq!(res_receipt["result"]["delivery_state"], "maybe_sent");
    assert_eq!(
        res_receipt["result"]["result"]["reservation_state"],
        "reserved"
    );
    assert_eq!(
        res_receipt["result"]["result"]["reconciliation_path"],
        "manual_reconcile"
    );
    let res_retry = send_rpc_value(
        &mut reserved,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&res_retry, 2, RpcErrorCode::FENCING_CONFLICT);
    let res_msg = res_retry["error"]["message"]
        .as_str()
        .expect("reserved msg");
    // The inconsistent sender snapshot is fenced before checking the submitted key.
    // The authorized receipt above still reports the actual stored reserve.
    assert!(res_msg.contains("admission_blocked"), "{res_msg}");
    assert!(!res_msg.contains("post_commit_held"), "{res_msg}");
    assert!(res_msg.contains("reservation_state=unknown"), "{res_msg}");
    assert!(res_msg.contains("operation.get_receipt"), "{res_msg}");
    assert!(res_msg.contains("Manual reconciliation"), "{res_msg}");
    assert!(!res_msg.contains(PROTECTED_SETTLE_ACK_METHOD), "{res_msg}");
    shutdown_authorized(reserved.client(), 3);
    assert!(reserved.wait_exit(EXIT_TIMEOUT).success());

    // Restore possible_send and confirm the real late ACK settles exactly once.
    {
        let mut storage = open_profile_db(&profile);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_budget_reservations SET state = 'possible_send'
                     WHERE method = 'vault.use_domain_binding' AND operation_key = ?1;",
                    &[guanxid::storage::SqlValue::Text(OP_PROTECTED_1.to_owned())],
                )?;
                Ok(())
            })
            .expect("restore possible_send");
        storage.close().expect("close DB");
    }
    let (mut settle, _ready) =
        spawn_v3_ready(&profile, &hmac, V3Opts::open_existing(Some(SUBJECT)));
    let settled = send_rpc_value(
        &mut settle,
        &settle_ack_req(json!(1), OP_PROTECTED_1, &conf_id, REQ_USD_MICROS),
    );
    assert_eq!(settled["result"]["status"], "settled");
    shutdown_authorized(settle.client(), 2);
    assert!(settle.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(read_receiver_records(&profile).len(), 1);
    assert_eq!(inspect_protected_counts(&profile).dispatch_settlements, 1);
    assert_eq!(
        inspect_binding_spend(&profile),
        (
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
            0
        )
    );
}
