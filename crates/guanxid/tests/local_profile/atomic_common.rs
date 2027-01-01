//! Shared helpers for Stage 2 (`#109`) real-process and SQLCipher integration tests.

use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;

use guanxid::storage::atomic::ATOMIC_SCHEMA_VERSION;
use guanxid::storage::{
    OpenMode, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile, SqlValue, StorageConfig,
    StorageError, StorageKey,
};
use serde_json::{json, Value};

use super::{
    base_command, encode_bootstrap, read_json_line, send_raw_line, spawn_with_pair, to_lower_hex,
    Daemon, TestProfile, CONTRACT_VERSION, LOCAL_TEST_MODE, LOCAL_TEST_POLICY_VERSION,
    READY_TIMEOUT,
};

pub const FLAG_ATOMIC_ENABLE: u8 = 0x01;
pub const FLAG_REVOKE_CREATE: u8 = 0x02;
pub const FLAG_REVOKE_APPEND: u8 = 0x04;
pub const FLAG_REVOKE_GET_HANDOFF: u8 = 0x08;

pub const TARGET_NONE: u8 = 0;
pub const TARGET_CREATE: u8 = 1;
pub const TARGET_APPEND: u8 = 2;
pub const TARGET_ANY: u8 = 4;

pub const FAULT_NONE: u8 = 0;
pub const FAULT_EXIT_AFTER_RESERVE: u8 = 1;
pub const FAULT_EXIT_AFTER_TASK_STATE: u8 = 2;
pub const FAULT_EXIT_AFTER_JOURNAL: u8 = 3;
pub const FAULT_EXIT_AFTER_RECEIPT: u8 = 4;
pub const FAULT_EXIT_AFTER_META: u8 = 5;
pub const FAULT_DISK_FULL_BEFORE_COMMIT: u8 = 6;
pub const FAULT_EXIT_AFTER_COMMIT_BEFORE_REPLY: u8 = 7;
pub const FAULT_REVOKE_AUTHORITY_BEFORE_TX: u8 = 8;
pub const FAULT_BUMP_TASK_VERSION_BEFORE_TX: u8 = 9;
pub const FAULT_CEDAR_FAULT: u8 = 10;

pub const K_CREATE: &str = "opk-stage2-create-000000000001";
pub const K_APPEND_1: &str = "opk-stage2-append-000000000001";
pub const K_APPEND_2: &str = "opk-stage2-append-000000000002";

pub fn encode_bootstrap_v2(
    key: &[u8; 32],
    nonce: &str,
    open_existing: bool,
    subject: Option<&str>,
    authority_flags: u8,
    fault_target: u8,
    fault_code: u8,
) -> Vec<u8> {
    let mut base = encode_bootstrap(key, nonce, open_existing, subject);
    let mut payload = base.split_off(2);
    payload[4] = 2;
    payload.push(authority_flags);
    payload.push(fault_target);
    payload.push(fault_code);
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

pub fn spawn_v2(
    profile: &TestProfile,
    key: &[u8; 32],
    open_existing: bool,
    subject: Option<&str>,
    authority_flags: u8,
    fault_target: u8,
    fault_code: u8,
) -> Daemon {
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    let mut daemon = spawn_with_pair(cmd);
    let frame = encode_bootstrap_v2(
        key,
        &profile.nonce,
        open_existing,
        subject,
        authority_flags,
        fault_target,
        fault_code,
    );
    daemon.write_stdin(&frame);
    daemon.close_stdin();
    daemon
}

pub fn spawn_v2_ready(
    profile: &TestProfile,
    open_existing: bool,
    subject: Option<&str>,
    authority_flags: u8,
    fault_target: u8,
    fault_code: u8,
) -> (Daemon, Value) {
    let mut daemon = spawn_v2(
        profile,
        &profile.key,
        open_existing,
        subject,
        authority_flags,
        fault_target,
        fault_code,
    );
    let ready = daemon.expect_ready(READY_TIMEOUT);
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["mode"], LOCAL_TEST_MODE);
    assert_eq!(ready["mock_mode"], false);
    assert_eq!(ready["contract_version"], CONTRACT_VERSION);
    assert_eq!(ready["policy_version"], LOCAL_TEST_POLICY_VERSION);
    assert_eq!(ready["subject_confirmed"], subject.is_some());
    assert_eq!(ready["atomic_enabled"], true);
    assert_eq!(ready["atomic_schema_version"], json!(ATOMIC_SCHEMA_VERSION));
    let key_hex = to_lower_hex(&profile.key);
    assert!(!ready.to_string().contains(&key_hex));
    assert!(!ready.to_string().contains(&profile.nonce));
    (daemon, ready)
}

pub fn send_rpc_value(daemon: &mut Daemon, request: &Value) -> Value {
    let mut wire = serde_json::to_vec(request).expect("serialize request");
    wire.push(b'\n');
    let stream = daemon.client();
    send_raw_line(stream, &wire);
    read_json_line(stream)
}

pub fn send_rpc_expect_eof(daemon: &mut Daemon, request: &Value) {
    let mut wire = serde_json::to_vec(request).expect("serialize request");
    wire.push(b'\n');
    let stream = daemon.client();
    send_raw_line(stream, &wire);
    let mut buf = [0u8; 16];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!(
            "expected EOF after crash fault, received {n} bytes: {:?}",
            &buf[..n]
        ),
        Err(err) => assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ),
            "unexpected socket read error after crash fault: {err}"
        ),
    }
}

pub fn task_spec_params(task_id: &str, goal: &str) -> Value {
    json!({
        "task_id": task_id,
        "goal": goal,
        "budget": {
            "max_usd_micros": 100_000,
            "max_tokens": 20_000,
            "max_wall_time_ms": 60_000,
            "max_steps": 10,
        },
        "locality": "migratable",
        "lease_scope": "LocalSingleNode",
    })
}

pub fn create_req(id: Value, op_key: &str, task_id: &str, goal: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "task.create",
        "params": task_spec_params(task_id, goal),
        "operation_key": op_key,
        "params_schema_version": 1,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn append_req(
    id: Value,
    op_key: &str,
    task_id: &str,
    entry_id: &str,
    step_index: u64,
    fencing_epoch: u64,
    expected_task_version: u64,
    summary: &str,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "task.append_journal",
        "params": {
            "entry_id": entry_id,
            "task_id": task_id,
            "step_index": step_index,
            "fencing_epoch": fencing_epoch,
            "actor_role": "executor",
            "summary": summary,
            "timestamp_ms": 1_734_437_215_000_u64 + step_index,
            "expected_task_version": expected_task_version,
        },
        "operation_key": op_key,
        "params_schema_version": 1,
    })
}

pub fn handoff_req(id: Value, task_id: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "task.get_handoff",
        "params": { "task_id": task_id },
    })
}

pub fn receipt_req(id: Value, method: &str, op_key: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "operation.get_receipt",
        "params": {
            "method": method,
            "operation_key": op_key,
        },
    })
}

struct TestResolver {
    path: PathBuf,
    key: [u8; 32],
}

impl ProfileResolver for TestResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes(self.key)?,
        })
    }
}

pub fn profile_id_for(profile: &TestProfile) -> ProfileId {
    ProfileId::new(format!("local-test-{}", profile.nonce)).expect("profile id")
}

pub fn open_profile_db(profile: &TestProfile) -> ProfileStorage {
    let storage = ProfileStorage::open(
        &TestResolver {
            path: profile.db_path(),
            key: profile.key,
        },
        profile_id_for(profile),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("open SQLCipher profile DB");
    storage.verify_integrity().expect("SQLCipher integrity");
    storage
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbCounts {
    pub tasks: i64,
    pub journal: i64,
    pub receipts: i64,
    pub outbox: i64,
    pub used_bytes: i64,
    pub next_event_seq: i64,
}

pub fn inspect_db_counts(profile: &TestProfile) -> DbCounts {
    let mut storage = open_profile_db(profile);
    let counts = storage
        .with_transaction(|tx| {
            let tasks = tx
                .query_row("SELECT COUNT(*) FROM atomic_tasks;", &[])?
                .get_i64(0)?;
            let journal = tx
                .query_row("SELECT COUNT(*) FROM atomic_journal;", &[])?
                .get_i64(0)?;
            let receipts = tx
                .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                .get_i64(0)?;
            let outbox = tx
                .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                .get_i64(0)?;
            let meta = tx.query_row(
                "SELECT used_bytes, next_event_seq FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
                &[],
            )?;
            Ok(DbCounts {
                tasks,
                journal,
                receipts,
                outbox,
                used_bytes: meta.get_i64(0)?,
                next_event_seq: meta.get_i64(1)?,
            })
        })
        .expect("query atomic counts");
    storage.close().expect("close inspected DB");
    counts
}

pub fn inspect_task_state(profile: &TestProfile, task_id: &str) -> (String, i64, i64, i64) {
    let mut storage = open_profile_db(profile);
    let row = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT state, object_version, journal_count, deliver_events
                 FROM atomic_tasks WHERE task_id = ?1;",
                &[SqlValue::Text(task_id.to_owned())],
            )?;
            Ok((
                r.get_text(0)?.to_owned(),
                r.get_i64(1)?,
                r.get_i64(2)?,
                r.get_i64(3)?,
            ))
        })
        .expect("query task state");
    storage.close().expect("close DB");
    row
}

pub fn inspect_authority_revoked(profile: &TestProfile, owner: &str, method: &str) -> i64 {
    let pid = profile_id_for(profile);
    let mut storage = open_profile_db(profile);
    let revoked = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT revoked FROM atomic_authority
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
                &[
                    SqlValue::Text(owner.to_owned()),
                    SqlValue::Text(pid.as_str().to_owned()),
                    SqlValue::Text(method.to_owned()),
                ],
            )?;
            r.get_i64(0)
        })
        .expect("query authority revoked");
    storage.close().expect("close DB");
    revoked
}

pub fn inspect_budget_remaining(profile: &TestProfile) -> i64 {
    let mut storage = open_profile_db(profile);
    let remaining = storage
        .with_transaction(|tx| {
            let r = tx.query_row(
                "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                &[],
            )?;
            r.get_i64(0)
        })
        .expect("query budget remaining");
    storage.close().expect("close DB");
    remaining
}
