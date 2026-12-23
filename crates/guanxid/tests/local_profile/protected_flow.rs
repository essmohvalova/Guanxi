//! Stage 3 (`#109`) real-process tests for `bootstrap v3` protected local profile (`#103`–`#106`
//! and `#108` restoration epoch checks) with a local controlled receiver and zero network I/O.
//!
//! Because `#107` dispatch is not yet fused with `finalgate` and `epochlink` in this tree,
//! admitted operations stay honestly in `ReservationState::PossibleSend` (`spent = 0`) and
//! `settlement_status = "pending_dispatch_integration_107"`; replays never trigger a second
//! receiver effect or reservation.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

use guanxi_contract::rpc::RpcErrorCode;
use guanxi_contract::CONTRACT_VERSION;
use guanxid::authorization::{sha256_bytes, to_lower_hex};
use serde_json::{json, Value};

use super::atomic_common::{open_profile_db, send_rpc_expect_eof, send_rpc_value};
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

const FAULT_NONE: u8 = 0;
const FAULT_EXIT_AFTER_DISPATCH_WRITE: u8 = 1;

const PROTECTED_SUBMIT_METHOD: &str = "local_test.protected.submit";
const PROTECTED_ORIGIN: &str = "https://local-test.example";
const PROTECTED_METHOD: &str = "POST";
const PROTECTED_PATH: &str = "/local-test/protected/submit";
const PROTECTED_INTENT: &str = "submit:SyntheticProtectedAction";
const PROTECTED_BODY_BYTES: &[u8] = b"guanxi-local-test-protected-synthetic-payload-v1";
const REQ_USD_MICROS: u64 = 10_000;
const REQ_TOKENS: u64 = 1_000;
const REQ_STEPS: u64 = 1;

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
    assert_eq!(ready["settlement_ready"], false);
    assert_eq!(
        ready["pending_integration"],
        "dispatch_finalgate_epochlink_107"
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

struct ProtectedDbCounts {
    bindings: i64,
    trust_journal: i64,
    grants: i64,
    grant_revocations: i64,
    reservations: i64,
    receipts: i64,
    outbox: i64,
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
            let receipts = tx
                .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                .get_i64(0)?;
            let outbox = tx
                .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                .get_i64(0)?;
            Ok(ProtectedDbCounts {
                bindings,
                trust_journal,
                grants,
                grant_revocations,
                reservations,
                receipts,
                outbox,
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

fn has_denied_reason(stderr: &str, expected_reason: &str) -> bool {
    stderr.lines().any(|line| {
        serde_json::from_str::<Value>(line).is_ok_and(|value| {
            value["event"] == "protected_denied"
                && value["reason"] == expected_reason
                && value["post_commit_held"] == false
        })
    })
}

#[test]
fn stage3_protected_submit_crash_restart_replay_single_effect_and_reserve() {
    // 1. Non-crash positive control verifies exact honest PossibleSend response.
    let pos_profile = TestProfile::new("s3pos");
    let pos_hmac = hmac_key_for(&pos_profile, "hmac-s3pos");
    let (mut pos_daemon, pos_ready) =
        spawn_v3_ready(&pos_profile, &pos_hmac, V3Opts::create_new(Some(SUBJECT)));
    assert_eq!(pos_ready["restore_generation_epoch"], 1);
    assert_eq!(pos_ready["restore_mode"], "safe_mode");

    assert_health(pos_daemon.client(), 1);
    assert_positive_policy(pos_daemon.client(), 2);
    let delivered = send_rpc_value(
        &mut pos_daemon,
        &submit_req(json!(3), OP_PROTECTED_1, valid_params()),
    );
    assert!(
        delivered.get("error").is_none(),
        "protected submit failed: {delivered}"
    );
    assert_eq!(delivered["result"]["status"], "delivered");
    assert_eq!(delivered["result"]["reservation_state"], "possible_send");
    assert_eq!(
        delivered["result"]["settlement_status"],
        "pending_dispatch_integration_107"
    );
    assert_eq!(delivered["result"]["actual_usd_micros"], REQ_USD_MICROS);
    assert_eq!(delivered["result"]["actual_tokens"], REQ_TOKENS);
    assert_eq!(delivered["result"]["actual_steps"], REQ_STEPS);
    shutdown_authorized(pos_daemon.client(), 4);
    assert!(pos_daemon.wait_exit(EXIT_TIMEOUT).success());

    let pos_rx = read_receiver_records(&pos_profile);
    assert_eq!(pos_rx.len(), 1);
    assert_eq!(pos_rx[0]["operation_key"], OP_PROTECTED_1);
    assert_eq!(pos_rx[0]["origin"], PROTECTED_ORIGIN);
    assert_eq!(pos_rx[0]["path"], PROTECTED_PATH);
    assert_eq!(pos_rx[0]["usd_micros"], REQ_USD_MICROS);

    let pos_counts = inspect_protected_counts(&pos_profile);
    assert_eq!(pos_counts.bindings, 1);
    assert_eq!(pos_counts.trust_journal, 1);
    assert_eq!(pos_counts.grants, 1);
    assert_eq!(pos_counts.reservations, 1);
    assert_eq!(pos_counts.receipts, 1);
    assert_eq!(pos_counts.outbox, 1); // #103 domain_trust.binding_changed only.
    assert_eq!(
        inspect_reservation_state(&pos_profile, OP_PROTECTED_1),
        (
            "possible_send".to_owned(),
            REQ_USD_MICROS as i64,
            REQ_TOKENS as i64,
            REQ_STEPS as i64,
        )
    );

    // 2. Crash strictly after SQLCipher COMMIT + receiver fsync, before RPC reply.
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

    assert_eq!(read_receiver_records(&crash_profile).len(), 1);
    let after_crash = inspect_protected_counts(&crash_profile);
    assert_eq!(after_crash.reservations, 1);
    assert_eq!(after_crash.outbox, 1);

    // 3. Restart and replay same op_key: 0 second effects, 0 second reserves.
    let (mut restarted, _ready) = spawn_v3_ready(
        &crash_profile,
        &crash_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let replay = send_rpc_value(
        &mut restarted,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&replay, 2, RpcErrorCode::FENCING_CONFLICT);
    assert!(replay["error"].get("data").is_none());

    // Replay with mutated amount is rejected with zero extra effects.
    let mut mutated = valid_params();
    mutated["amount_usd_micros"] = json!(REQ_USD_MICROS + 1);
    let conflict = send_rpc_value(
        &mut restarted,
        &submit_req(json!(3), OP_PROTECTED_1, mutated),
    );
    assert_error(&conflict, 3, RpcErrorCode::POLICY_DENIED);
    assert!(conflict["error"].get("data").is_none());

    shutdown_authorized(restarted.client(), 4);
    assert!(restarted.wait_exit(EXIT_TIMEOUT).success());

    let stderr = restarted.stderr_text();
    assert!(stderr.contains("already_marked_reconciliation_required"));
    assert!(stderr.contains("budget_mismatch"));
    let key_hex = to_lower_hex(&crash_profile.key);
    let hmac_hex = to_lower_hex(&crash_hmac);
    for forbidden in [&key_hex, &hmac_hex, &OP_PROTECTED_1.to_owned()] {
        assert!(!stderr.contains(forbidden), "stderr leaked marker");
    }
    let raw_db = file_bytes(&crash_profile.db_path());
    assert!(!contains_subslice(&raw_db, &crash_profile.key));
    assert!(!contains_subslice(&raw_db, &crash_hmac));
    assert!(!contains_subslice(&raw_db, key_hex.as_bytes()));
    assert!(!contains_subslice(&raw_db, hmac_hex.as_bytes()));

    assert_eq!(read_receiver_records(&crash_profile).len(), 1);
    assert_eq!(inspect_protected_counts(&crash_profile).reservations, 1);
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

    // Override fields in top-level (-32600) and params (-32602).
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

    // op_key == request_id rejected.
    let same_id = send_rpc_value(
        &mut daemon,
        &submit_req(json!(OP_PROTECTED_2), OP_PROTECTED_2, valid_params()),
    );
    assert_eq!(same_id["id"], json!(OP_PROTECTED_2));
    assert_eq!(
        same_id["error"]["code"],
        json!(RpcErrorCode::INVALID_PARAMS.code())
    );

    // Notification (missing id) ignored with zero effects.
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

    assert!(read_receiver_records(&profile).is_empty());
    assert_eq!(inspect_protected_counts(&profile).reservations, 0);
}

#[test]
fn stage3_revocation_cedar_fault_absent_subject_and_isolation() {
    let profile = TestProfile::new("s3rev");
    let hmac_key = hmac_key_for(&profile, "hmac-s3rev");
    let (mut init_daemon, _ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(init_daemon.client(), 1);
    assert!(init_daemon.wait_exit(EXIT_TIMEOUT).success());

    // 1. Absent subject denies protected submit, policy.evaluate, and shutdown (with/without id)
    // while still reporting the verified `#108` restore mode/epoch.
    let (mut absent, absent_ready) =
        spawn_v3_ready(&profile, &hmac_key, V3Opts::open_existing(None));
    assert_eq!(absent_ready["restore_generation_epoch"], 1);
    assert_eq!(absent_ready["restore_mode"], "safe_mode");
    assert_health(absent.client(), 1);
    let denied = send_rpc_value(
        &mut absent,
        &submit_req(json!(2), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&denied, 2, RpcErrorCode::POLICY_DENIED);
    let shut_denied = rpc_call(absent.client(), 3, "system.shutdown", None);
    assert_error(&shut_denied, 3, RpcErrorCode::POLICY_DENIED);
    send_raw_line(
        absent.client(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"system.shutdown\"}\n",
    );
    assert_health(absent.client(), 4);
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
    let stale_resp = send_rpc_value(
        &mut stale,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&stale_resp, 1, RpcErrorCode::POLICY_DENIED);
    shutdown_authorized(stale.client(), 2);
    assert!(stale.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &stale.stderr_text(),
        "hmac_or_binding_invalid"
    ));

    // 4. Cedar/PolicyStore action revocation denied with zero effects.
    let mut cedar_opts = V3Opts::open_existing(Some(SUBJECT));
    cedar_opts.flags |= FLAG_CEDAR_FAULT;
    let (mut cedar, _ready) = spawn_v3_ready(&profile, &hmac_key, cedar_opts);
    let cedar_resp = send_rpc_value(
        &mut cedar,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&cedar_resp, 1, RpcErrorCode::POLICY_DENIED);
    // Unsupported methods never fall back to mock.
    let unsup = rpc_call(cedar.client(), 2, "vault.resolve_ref", None);
    assert_error(&unsup, 2, RpcErrorCode::METHOD_NOT_FOUND);
    shutdown_authorized(cedar.client(), 3);
    assert!(cedar.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&cedar.stderr_text(), "revoked"));

    // 5. Revoked grant persists across restart and blocks admission (with binding still active).
    let mut rev_grant_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_grant_opts.flags |= FLAG_REVOKE_GRANT;
    let (mut rev_grant, _ready) = spawn_v3_ready(&profile, &hmac_key, rev_grant_opts);
    let rev_grant_resp = send_rpc_value(
        &mut rev_grant,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&rev_grant_resp, 1, RpcErrorCode::POLICY_DENIED);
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
    let rev_grant_after_resp = send_rpc_value(
        &mut rev_grant_after,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&rev_grant_after_resp, 1, RpcErrorCode::POLICY_DENIED);
    shutdown_authorized(rev_grant_after.client(), 2);
    assert!(rev_grant_after.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&rev_grant_after.stderr_text(), "revoked"));

    let counts = inspect_protected_counts(&profile);
    assert_eq!(counts.grant_revocations, 1);
    assert_eq!(counts.trust_journal, 1);
    assert_eq!(counts.reservations, 0);
    assert!(read_receiver_records(&profile).is_empty());

    // 6. Revoked binding runs on an isolated profile (active grant): in-process barrier returns
    // `revoked` (`ControlRevocationBarrier` in `finalgate.rs`), and after restart the stale
    // unrevoked anchor fails `trust::verify_domain_binding_record` with `hmac_or_binding_invalid`.
    let bind_profile = TestProfile::new("s3rvb");
    let bind_hmac = hmac_key_for(&bind_profile, "hmac-s3rvb");
    let (mut bind_init, _ready) =
        spawn_v3_ready(&bind_profile, &bind_hmac, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(bind_init.client(), 1);
    assert!(bind_init.wait_exit(EXIT_TIMEOUT).success());

    let mut rev_bind_opts = V3Opts::open_existing(Some(SUBJECT));
    rev_bind_opts.flags |= FLAG_REVOKE_BINDING;
    let (mut rev_bind, _ready) = spawn_v3_ready(&bind_profile, &bind_hmac, rev_bind_opts);
    let rev_bind_resp = send_rpc_value(
        &mut rev_bind,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&rev_bind_resp, 1, RpcErrorCode::POLICY_DENIED);
    shutdown_authorized(rev_bind.client(), 2);
    assert!(rev_bind.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(&rev_bind.stderr_text(), "revoked"));
    assert_eq!(inspect_binding_state(&bind_profile), (2, 2, 1, 1));

    let (mut rev_bind_after, _ready) = spawn_v3_ready(
        &bind_profile,
        &bind_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    let rev_bind_after_resp = send_rpc_value(
        &mut rev_bind_after,
        &submit_req(json!(1), OP_PROTECTED_1, valid_params()),
    );
    assert_error(&rev_bind_after_resp, 1, RpcErrorCode::POLICY_DENIED);
    shutdown_authorized(rev_bind_after.client(), 2);
    assert!(rev_bind_after.wait_exit(EXIT_TIMEOUT).success());
    assert!(has_denied_reason(
        &rev_bind_after.stderr_text(),
        "hmac_or_binding_invalid"
    ));
    assert_eq!(inspect_binding_state(&bind_profile), (2, 2, 1, 1));

    let bind_counts = inspect_protected_counts(&bind_profile);
    assert_eq!(bind_counts.grant_revocations, 0);
    assert_eq!(bind_counts.trust_journal, 2);
    assert_eq!(bind_counts.outbox, 2);
    assert_eq!(bind_counts.reservations, 0);
    assert!(read_receiver_records(&bind_profile).is_empty());
}

#[test]
fn stage3_startup_failures_before_ready_epoch_hmac_owner_and_v1() {
    // 1. Bootstrap v3 validation failures never create profile directory.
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
    assert_eq!(trunc_payload.len(), 50);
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
    assert!(
        !bad_profile.dir.exists(),
        "truncated bootstrap created profile dir"
    );

    // 2. Live profile blocks second owner, wrong HMAC, stale restore epoch, and revoked build.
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
    assert!(profile.db_path().exists());

    for bad_epoch in [0u8, 2u8] {
        let mut opts = V3Opts::open_existing(Some(SUBJECT));
        opts.expected_restore_epoch = bad_epoch;
        let mut stale = spawn_v3(&profile, &hmac_key, opts);
        assert_ready_failure(&mut stale, EXIT_TIMEOUT);
        if bad_epoch == 2 {
            assert!(stale.stderr_text().contains("restore:fencing_conflict"));
        }
    }

    let mut no_anchor_opts = V3Opts::open_existing(Some(SUBJECT));
    no_anchor_opts.anchor_binding_version = 0;
    no_anchor_opts.anchor_row_seq = 0;
    let mut no_anchor = spawn_v3(&profile, &hmac_key, no_anchor_opts);
    assert_ready_failure(&mut no_anchor, EXIT_TIMEOUT);

    // Revoked build durably transitions `#108` to `protected` (epoch 2, admission closed).
    let mut revoked_build_opts = V3Opts::open_existing(Some(SUBJECT));
    revoked_build_opts.flags |= FLAG_REVOKE_BUILD;
    let mut rev_build = spawn_v3(&profile, &hmac_key, revoked_build_opts);
    assert_ready_failure(&mut rev_build, EXIT_TIMEOUT);
    assert!(rev_build
        .stderr_text()
        .contains("restore build revoked or entered protected mode"));
    assert_eq!(
        inspect_restore_state(&profile),
        ("protected".to_owned(), 0, 2, "revoked_build".to_owned())
    );
    let mut reopen_protected = spawn_v3(&profile, &hmac_key, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut reopen_protected, EXIT_TIMEOUT);
    assert!(reopen_protected
        .stderr_text()
        .contains("restore build revoked or entered protected mode"));
    assert_eq!(
        inspect_restore_state(&profile),
        ("protected".to_owned(), 0, 2, "revoked_build".to_owned())
    );

    // Corrupted DB fails before ready without deleting the profile.
    fs::write(profile.db_path(), b"corrupted-stage3-bytes").expect("corrupt db");
    fs::set_permissions(profile.db_path(), fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let mut corrupt = spawn_v3(&profile, &hmac_key, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut corrupt, EXIT_TIMEOUT);
    assert!(profile.db_path().exists());

    // 2b. Absent-subject OpenExisting never bypasses v3 HMAC, epoch, revocation, or build checks.
    let no_subj = TestProfile::new("s3ns");
    let no_subj_hmac = hmac_key_for(&no_subj, "hmac-s3ns");
    let (mut ns_init, _ready) =
        spawn_v3_ready(&no_subj, &no_subj_hmac, V3Opts::create_new(Some(SUBJECT)));
    shutdown_authorized(ns_init.client(), 1);
    assert!(ns_init.wait_exit(EXIT_TIMEOUT).success());

    let no_subj_wrong_hmac = wrong_hmac_key(&no_subj_hmac, &no_subj.key);
    let mut ns_bad_hmac = spawn_v3(&no_subj, &no_subj_wrong_hmac, V3Opts::open_existing(None));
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
    let ns_counts = inspect_protected_counts(&no_subj);
    assert_eq!(ns_counts.grant_revocations, 0);
    assert_eq!(ns_counts.trust_journal, 1);
    assert_eq!(inspect_binding_state(&no_subj), (1, 1, 0, 0));
    assert_eq!(
        inspect_restore_state(&no_subj),
        ("safe_mode".to_owned(), 1, 1, "".to_owned())
    );
    let (mut ns_ok, ns_ok_ready) = spawn_v3_ready(
        &no_subj,
        &no_subj_hmac,
        V3Opts::open_existing(Some(SUBJECT)),
    );
    assert_eq!(ns_ok_ready["restore_generation_epoch"], 1);
    assert_eq!(ns_ok_ready["restore_mode"], "safe_mode");
    assert_health(ns_ok.client(), 1);
    assert_positive_policy(ns_ok.client(), 2);
    shutdown_authorized(ns_ok.client(), 3);
    assert!(ns_ok.wait_exit(EXIT_TIMEOUT).success());

    let no_subj_rev = TestProfile::new("s3ns2");
    let no_subj_rev_hmac = hmac_key_for(&no_subj_rev, "hmac-s3ns2");
    let (mut ns2_init, _ready) = spawn_v3_ready(
        &no_subj_rev,
        &no_subj_rev_hmac,
        V3Opts::create_new(Some(SUBJECT)),
    );
    shutdown_authorized(ns2_init.client(), 1);
    assert!(ns2_init.wait_exit(EXIT_TIMEOUT).success());

    let no_subj_rev_wrong_hmac = wrong_hmac_key(&no_subj_rev_hmac, &no_subj_rev.key);
    let mut ns2_opts = V3Opts::open_existing(None);
    ns2_opts.expected_restore_epoch = 2;
    ns2_opts.flags |= FLAG_REVOKE_BUILD | FLAG_REVOKE_BINDING | FLAG_REVOKE_GRANT;
    let mut ns2_bad = spawn_v3(&no_subj_rev, &no_subj_rev_wrong_hmac, ns2_opts);
    assert_ready_failure(&mut ns2_bad, EXIT_TIMEOUT);
    assert!(ns2_bad
        .stderr_text()
        .contains("restore build revoked or entered protected mode"));
    assert_eq!(
        inspect_restore_state(&no_subj_rev),
        ("protected".to_owned(), 0, 2, "revoked_build".to_owned())
    );
    let ns2_counts = inspect_protected_counts(&no_subj_rev);
    assert_eq!(ns2_counts.grant_revocations, 0);
    assert_eq!(ns2_counts.trust_journal, 1);
    assert_eq!(inspect_binding_state(&no_subj_rev), (1, 1, 0, 0));

    // 3. Opening a v1 profile with v3 fails before ready.
    let v1_profile = TestProfile::new("s3v1");
    let (mut v1_daemon, _ready) = spawn_ready(&v1_profile, false, Some(SUBJECT));
    shutdown_authorized(v1_daemon.client(), 1);
    assert!(v1_daemon.wait_exit(EXIT_TIMEOUT).success());
    let v1_hmac = hmac_key_for(&v1_profile, "hmac-s3v1");
    let mut v3_on_v1 = spawn_v3(&v1_profile, &v1_hmac, V3Opts::open_existing(Some(SUBJECT)));
    assert_ready_failure(&mut v3_on_v1, EXIT_TIMEOUT);
}
