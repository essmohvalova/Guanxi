//! Stage 2 (`#109`) fault, replay, restart, race, and TOCTOU Unix tests on real SQLCipher.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use guanxi_contract::rpc::{
    AppendJournalAck, OperationReceipt, OperationReceiptState, RpcErrorCode, RpcId, RpcResponse,
    TaskRecord, VersionCapabilitiesResponse, VersionResponse, JSONRPC_VERSION, MAX_FRAME_BYTES,
    OPERATION_GET_RECEIPT_METHOD, RPC_REPLAY_V1_CAPABILITY,
};
use guanxi_contract::task_handoff::HandoffEnvelope;
use guanxid::storage::atomic::{
    migrate, prepare_append_journal_frame, prepare_create_task_frame, set_authority_tx,
    AtomicLimits, AtomicOutcome, AtomicProfile, TrustedContext, ATOMIC_METHOD_APPEND_JOURNAL,
    ATOMIC_METHOD_CREATE, ATOMIC_METHOD_GET_HANDOFF,
};
use guanxid::storage::{
    AdmissionGate, CoalescePolicy, OpenMode, OperationKey, ProfileId, ProfileResolver,
    ProfileStorage, ResolvedProfile, SourceId, StorageConfig, StorageError, StorageKey, WorkClass,
    WorkSpec, WriterConfig,
};
use serde_json::{json, Value};

use super::atomic_common::{
    append_req, create_req, handoff_req, inspect_authority_revoked, inspect_budget_remaining,
    inspect_db_counts, inspect_task_state, open_profile_db, profile_id_for, receipt_req,
    send_rpc_expect_eof, send_rpc_value, spawn_v2, spawn_v2_ready, task_spec_params,
    FAULT_BUMP_TASK_VERSION_BEFORE_TX, FAULT_DISK_FULL_BEFORE_COMMIT,
    FAULT_EXIT_AFTER_COMMIT_BEFORE_REPLY, FAULT_EXIT_AFTER_JOURNAL, FAULT_EXIT_AFTER_META,
    FAULT_EXIT_AFTER_RECEIPT, FAULT_EXIT_AFTER_RESERVE, FAULT_EXIT_AFTER_TASK_STATE, FAULT_NONE,
    FAULT_REVOKE_AUTHORITY_BEFORE_TX, FLAG_ATOMIC_ENABLE, K_APPEND_1, K_APPEND_2, K_CREATE,
    TARGET_APPEND, TARGET_CREATE, TARGET_NONE,
};
use super::{
    assert_error, assert_health, rpc_call, shutdown_authorized, spawn_ready, Daemon, TestProfile,
    CONTRACT_VERSION, EXIT_TIMEOUT, READY_TIMEOUT, RPC_TIMEOUT, SUBJECT,
};

const TASK_ID: &str = "stage2-task-1";

fn test_ok_result_byte_budget(id: Option<&RpcId>) -> Option<usize> {
    let mut buf = Vec::new();
    buf.extend_from_slice(br#"{"jsonrpc":""#);
    buf.extend_from_slice(JSONRPC_VERSION.as_bytes());
    buf.extend_from_slice(br#"","id":"#);
    serde_json::to_writer(&mut buf, &id).ok()?;
    buf.extend_from_slice(br#","result":"#);
    buf.extend_from_slice(b"}\n");
    MAX_FRAME_BYTES.checked_sub(buf.len())
}

#[test]
fn stage2_restart_create_append_handoff_receipt_and_distinct_keys() {
    let profile = TestProfile::new("s2rst");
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
    assert!(created.get("error").is_none(), "create failed: {created}");
    let created_rec: TaskRecord =
        serde_json::from_value(created["result"].clone()).expect("TaskRecord DTO");
    assert_eq!(created_rec.spec.task_id.as_str(), TASK_ID);
    assert_eq!(created_rec.fencing_epoch.get(), 1);

    // Distinct keys and op_key != request_id enforced.
    let same_id_err = send_rpc_value(
        &mut daemon,
        &create_req(json!(K_CREATE), K_CREATE, "stage2-task-bad-id", "bad"),
    );
    assert_eq!(same_id_err["id"], json!(K_CREATE));
    assert!(same_id_err.get("result").is_none());
    assert_eq!(
        same_id_err["error"]["code"],
        json!(RpcErrorCode::INVALID_PARAMS.code())
    );
    assert!(same_id_err["error"]["message"].is_string());

    let app1 = send_rpc_value(
        &mut daemon,
        &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "step one"),
    );
    assert!(app1.get("error").is_none(), "append 1 failed: {app1}");
    let ack1: AppendJournalAck =
        serde_json::from_value(app1["result"].clone()).expect("AppendJournalAck 1");
    assert_eq!(ack1.step_index, 1);

    let app2 = send_rpc_value(
        &mut daemon,
        &append_req(json!(3), K_APPEND_2, TASK_ID, "j-2", 2, 1, 2, "step two"),
    );
    assert!(app2.get("error").is_none(), "append 2 failed: {app2}");

    shutdown_authorized(daemon.client(), 4);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let counts_before = inspect_db_counts(&profile);
    assert_eq!(counts_before.tasks, 1);
    assert_eq!(counts_before.journal, 2);
    assert_eq!(counts_before.receipts, 3);
    assert_eq!(counts_before.outbox, 0);
    assert_eq!(counts_before.next_event_seq, 1);
    assert_eq!(
        inspect_task_state(&profile, TASK_ID),
        ("running".to_owned(), 3, 2, 0)
    );

    // Restart with OpenExisting: verify handoff order, receipts, and replay without new writes.
    let (mut restarted, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    let handoff_resp = send_rpc_value(&mut restarted, &handoff_req(json!(5), TASK_ID));
    assert!(
        handoff_resp.get("error").is_none(),
        "handoff failed: {handoff_resp}"
    );
    let handoff: HandoffEnvelope =
        serde_json::from_value(handoff_resp["result"].clone()).expect("HandoffEnvelope DTO");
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

    let r_create = send_rpc_value(
        &mut restarted,
        &receipt_req(json!(6), ATOMIC_METHOD_CREATE, K_CREATE),
    );
    let rec_create: OperationReceipt =
        serde_json::from_value(r_create["result"].clone()).expect("OperationReceipt create");
    assert_eq!(rec_create.receipt_state, OperationReceiptState::Committed);
    assert_eq!(rec_create.delivery_state, None);
    assert!(rec_create.replayed);
    assert_eq!(rec_create.result, Some(created["result"].clone()));

    let r_app1 = send_rpc_value(
        &mut restarted,
        &receipt_req(json!(7), ATOMIC_METHOD_APPEND_JOURNAL, K_APPEND_1),
    );
    let rec_app1: OperationReceipt =
        serde_json::from_value(r_app1["result"].clone()).expect("OperationReceipt append");
    assert_eq!(rec_app1.receipt_state, OperationReceiptState::Committed);
    assert_eq!(rec_app1.delivery_state, None);
    assert!(rec_app1.replayed);
    assert_eq!(rec_app1.result, Some(app1["result"].clone()));

    // Replays with brand-new request_id return exact original receipts.
    let replay_create = send_rpc_value(
        &mut restarted,
        &create_req(json!("replay-create-id"), K_CREATE, TASK_ID, "goal"),
    );
    assert_eq!(replay_create["result"], created["result"]);
    let replay_app1 = send_rpc_value(
        &mut restarted,
        &append_req(
            json!("replay-append-id"),
            K_APPEND_1,
            TASK_ID,
            "j-1",
            1,
            1,
            1,
            "step one",
        ),
    );
    assert_eq!(replay_app1["result"], app1["result"]);

    shutdown_authorized(restarted.client(), 8);
    assert!(restarted.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_db_counts(&profile), counts_before);
}

#[test]
fn stage2_crash_after_commit_before_reply_replays_without_duplicates() {
    let profile = TestProfile::new("s2cmit");
    let (mut crash_create, _ready) = spawn_v2_ready(
        &profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_CREATE,
        FAULT_EXIT_AFTER_COMMIT_BEFORE_REPLY,
    );
    send_rpc_expect_eof(
        &mut crash_create,
        &create_req(json!(1), K_CREATE, TASK_ID, "goal"),
    );
    assert_eq!(crash_create.wait_exit(EXIT_TIMEOUT).code(), Some(86));

    let after_create = inspect_db_counts(&profile);
    assert_eq!(after_create.tasks, 1);
    assert_eq!(after_create.journal, 0);
    assert_eq!(after_create.receipts, 1);
    assert_eq!(after_create.outbox, 0);

    let (mut crash_append, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_APPEND,
        FAULT_EXIT_AFTER_COMMIT_BEFORE_REPLY,
    );
    let replay_create = send_rpc_value(
        &mut crash_append,
        &create_req(json!("after-crash-create"), K_CREATE, TASK_ID, "goal"),
    );
    assert!(replay_create.get("error").is_none());
    assert_eq!(replay_create["result"]["spec"]["task_id"], TASK_ID);
    send_rpc_expect_eof(
        &mut crash_append,
        &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "lost reply"),
    );
    assert_eq!(crash_append.wait_exit(EXIT_TIMEOUT).code(), Some(86));

    let after_append = inspect_db_counts(&profile);
    assert_eq!(after_append.tasks, 1);
    assert_eq!(after_append.journal, 1);
    assert_eq!(after_append.receipts, 2);
    assert_eq!(after_append.outbox, 0);

    let (mut recovered, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    let receipt = send_rpc_value(
        &mut recovered,
        &receipt_req(json!(3), ATOMIC_METHOD_APPEND_JOURNAL, K_APPEND_1),
    );
    assert_eq!(receipt["result"]["receipt_state"], "committed");
    assert_eq!(receipt["result"]["replayed"], true);
    let replay_append = send_rpc_value(
        &mut recovered,
        &append_req(
            json!("after-crash-append"),
            K_APPEND_1,
            TASK_ID,
            "j-1",
            1,
            1,
            1,
            "lost reply",
        ),
    );
    assert_eq!(replay_append["result"], receipt["result"]["result"]);
    shutdown_authorized(recovered.client(), 4);
    assert!(recovered.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_db_counts(&profile), after_append);
}

#[test]
fn stage2_pre_commit_crashes_and_disk_full_leave_zero_partial_rows() {
    for (label, fault) in [
        ("c-task", FAULT_EXIT_AFTER_TASK_STATE),
        ("c-rcpt", FAULT_EXIT_AFTER_RECEIPT),
        ("c-meta", FAULT_EXIT_AFTER_META),
        ("c-full", FAULT_DISK_FULL_BEFORE_COMMIT),
    ] {
        let profile = TestProfile::new(label);
        let (mut daemon, _ready) = spawn_v2_ready(
            &profile,
            false,
            Some(SUBJECT),
            FLAG_ATOMIC_ENABLE,
            TARGET_CREATE,
            fault,
        );
        if fault == FAULT_DISK_FULL_BEFORE_COMMIT {
            let err = send_rpc_value(
                &mut daemon,
                &create_req(json!(1), K_CREATE, TASK_ID, "goal"),
            );
            assert_error(&err, 1, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            shutdown_authorized(daemon.client(), 2);
            assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
        } else {
            send_rpc_expect_eof(
                &mut daemon,
                &create_req(json!(1), K_CREATE, TASK_ID, "goal"),
            );
            assert_eq!(daemon.wait_exit(EXIT_TIMEOUT).code(), Some(86));
        }
        let counts = inspect_db_counts(&profile);
        assert_eq!(counts.tasks, 0, "{label}");
        assert_eq!(counts.journal, 0, "{label}");
        assert_eq!(counts.receipts, 0, "{label}");
        assert_eq!(counts.outbox, 0, "{label}");
        assert_eq!(counts.used_bytes, 0, "{label}");

        // Retry with original key succeeds exactly once after recovery.
        let (mut retry, _ready) = spawn_v2_ready(
            &profile,
            true,
            Some(SUBJECT),
            FLAG_ATOMIC_ENABLE,
            TARGET_NONE,
            FAULT_NONE,
        );
        let ok = send_rpc_value(
            &mut retry,
            &create_req(json!("retry-ok"), K_CREATE, TASK_ID, "goal"),
        );
        assert!(ok.get("error").is_none(), "{label}: {ok}");
        shutdown_authorized(retry.client(), 3);
        assert!(retry.wait_exit(EXIT_TIMEOUT).success());
        let final_counts = inspect_db_counts(&profile);
        assert_eq!(final_counts.tasks, 1, "{label}");
        assert_eq!(final_counts.receipts, 1, "{label}");
        assert_eq!(final_counts.outbox, 0, "{label}");
    }

    for (label, fault) in [
        ("a-res", FAULT_EXIT_AFTER_RESERVE),
        ("a-task", FAULT_EXIT_AFTER_TASK_STATE),
        ("a-jrnl", FAULT_EXIT_AFTER_JOURNAL),
        ("a-rcpt", FAULT_EXIT_AFTER_RECEIPT),
        ("a-meta", FAULT_EXIT_AFTER_META),
        ("a-full", FAULT_DISK_FULL_BEFORE_COMMIT),
    ] {
        let profile = TestProfile::new(label);
        let (mut daemon, _ready) = spawn_v2_ready(
            &profile,
            false,
            Some(SUBJECT),
            FLAG_ATOMIC_ENABLE,
            TARGET_APPEND,
            fault,
        );
        let ok = send_rpc_value(
            &mut daemon,
            &create_req(json!(1), K_CREATE, TASK_ID, "goal"),
        );
        assert!(ok.get("error").is_none(), "{label}: {ok}");
        if fault == FAULT_DISK_FULL_BEFORE_COMMIT {
            let err = send_rpc_value(
                &mut daemon,
                &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "disk full"),
            );
            assert_error(&err, 2, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
            shutdown_authorized(daemon.client(), 3);
            assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
        } else {
            send_rpc_expect_eof(
                &mut daemon,
                &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "crash"),
            );
            assert_eq!(daemon.wait_exit(EXIT_TIMEOUT).code(), Some(86));
        }
        let counts = inspect_db_counts(&profile);
        assert_eq!(counts.tasks, 1, "{label}");
        assert_eq!(counts.journal, 0, "{label}");
        assert_eq!(counts.receipts, 1, "{label}");
        assert_eq!(counts.outbox, 0, "{label}");
        assert_eq!(
            inspect_task_state(&profile, TASK_ID),
            ("pending".to_owned(), 1, 0, 0),
            "{label}"
        );

        let (mut retry, _ready) = spawn_v2_ready(
            &profile,
            true,
            Some(SUBJECT),
            FLAG_ATOMIC_ENABLE,
            TARGET_NONE,
            FAULT_NONE,
        );
        let ok_app = send_rpc_value(
            &mut retry,
            &append_req(
                json!("retry-append"),
                K_APPEND_1,
                TASK_ID,
                "j-1",
                1,
                1,
                1,
                if fault == FAULT_DISK_FULL_BEFORE_COMMIT {
                    "disk full"
                } else {
                    "crash"
                },
            ),
        );
        assert!(ok_app.get("error").is_none(), "{label}: {ok_app}");
        shutdown_authorized(retry.client(), 4);
        assert!(retry.wait_exit(EXIT_TIMEOUT).success());
        let final_counts = inspect_db_counts(&profile);
        assert_eq!(final_counts.tasks, 1, "{label}");
        assert_eq!(final_counts.journal, 1, "{label}");
        assert_eq!(final_counts.receipts, 2, "{label}");
        assert_eq!(final_counts.outbox, 0, "{label}");
    }
}

#[test]
fn stage2_conflict_changed_raw_field_and_method_swap_rejected() {
    let profile = TestProfile::new("s2conf");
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

    // Changed raw field on create.
    let changed_goal = send_rpc_value(
        &mut daemon,
        &create_req(json!(2), K_CREATE, TASK_ID, "changed goal"),
    );
    assert_error(&changed_goal, 2, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    // Extra raw field on create changes canonical payload.
    let mut extra_create = create_req(json!(3), K_CREATE, TASK_ID, "goal");
    extra_create["params"]["client_note"] = json!("extra");
    let changed_extra = send_rpc_value(&mut daemon, &extra_create);
    assert_error(&changed_extra, 3, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    // Same key reused on append_journal (method swap create -> append_journal).
    let swap_to_append = send_rpc_value(
        &mut daemon,
        &append_req(json!(4), K_CREATE, TASK_ID, "j-swap", 1, 1, 1, "swap"),
    );
    assert_error(&swap_to_append, 4, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    // Fresh append with distinct key succeeds.
    let app = send_rpc_value(
        &mut daemon,
        &append_req(json!(5), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "step"),
    );
    assert!(app.get("error").is_none());

    // Changed summary and changed expected_task_version conflict.
    let changed_sum = send_rpc_value(
        &mut daemon,
        &append_req(json!(6), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "other"),
    );
    assert_error(&changed_sum, 6, RpcErrorCode::IDEMPOTENCY_CONFLICT);
    let changed_ver = send_rpc_value(
        &mut daemon,
        &append_req(json!(7), K_APPEND_1, TASK_ID, "j-1", 1, 1, 2, "step"),
    );
    assert_error(&changed_ver, 7, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    // Method swap append_journal -> create rejected.
    let swap_to_create = send_rpc_value(
        &mut daemon,
        &create_req(json!(8), K_APPEND_1, "stage2-task-2", "goal 2"),
    );
    assert_error(&swap_to_create, 8, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    shutdown_authorized(daemon.client(), 9);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());

    let counts = inspect_db_counts(&profile);
    assert_eq!(counts.tasks, 1);
    assert_eq!(counts.journal, 1);
    assert_eq!(counts.receipts, 2);
    assert_eq!(counts.outbox, 0);
}

#[test]
fn stage2_toctou_stale_version_and_revoked_authority_write_zero_rows() {
    // 1. Version bumped strictly after pre-check and before the append transaction.
    let profile_ver = TestProfile::new("s2tver");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile_ver,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_APPEND,
        FAULT_BUMP_TASK_VERSION_BEFORE_TX,
    );
    assert!(send_rpc_value(
        &mut daemon,
        &create_req(json!(1), K_CREATE, TASK_ID, "goal")
    )
    .get("error")
    .is_none());
    let conflict = send_rpc_value(
        &mut daemon,
        &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "stale"),
    );
    assert_error(&conflict, 2, RpcErrorCode::FENCING_CONFLICT);

    // Wrong fencing_epoch is also rejected inside the transaction.
    let wrong_epoch = send_rpc_value(
        &mut daemon,
        &append_req(json!(3), K_APPEND_2, TASK_ID, "j-2", 1, 2, 2, "bad epoch"),
    );
    assert_error(&wrong_epoch, 3, RpcErrorCode::FENCING_CONFLICT);

    shutdown_authorized(daemon.client(), 4);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
    let counts = inspect_db_counts(&profile_ver);
    assert_eq!(counts.tasks, 1);
    assert_eq!(counts.journal, 0);
    assert_eq!(counts.receipts, 1);
    assert_eq!(counts.outbox, 0);
    assert_eq!(
        inspect_task_state(&profile_ver, TASK_ID),
        ("pending".to_owned(), 2, 0, 0)
    );

    // 2. Authority revoked strictly after Cedar pre-check and before the append transaction.
    let profile_rev = TestProfile::new("s2trev");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile_rev,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_APPEND,
        FAULT_REVOKE_AUTHORITY_BEFORE_TX,
    );
    assert!(send_rpc_value(
        &mut daemon,
        &create_req(json!(1), K_CREATE, TASK_ID, "goal")
    )
    .get("error")
    .is_none());
    let denied = send_rpc_value(
        &mut daemon,
        &append_req(json!(2), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "revoked"),
    );
    assert_error(&denied, 2, RpcErrorCode::POLICY_DENIED);
    assert!(denied["error"].get("data").is_none());
    shutdown_authorized(daemon.client(), 3);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
    let counts = inspect_db_counts(&profile_rev);
    assert_eq!(counts.tasks, 1);
    assert_eq!(counts.journal, 0);
    assert_eq!(counts.receipts, 1);
    assert_eq!(counts.outbox, 0);
    assert_eq!(
        inspect_authority_revoked(&profile_rev, SUBJECT, ATOMIC_METHOD_APPEND_JOURNAL),
        1
    );

    // 3. Authority revoked strictly after Cedar pre-check and before the create transaction.
    let profile_crev = TestProfile::new("s2crev");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile_crev,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_CREATE,
        FAULT_REVOKE_AUTHORITY_BEFORE_TX,
    );
    let denied_create = send_rpc_value(
        &mut daemon,
        &create_req(json!(1), K_CREATE, TASK_ID, "goal"),
    );
    assert_error(&denied_create, 1, RpcErrorCode::POLICY_DENIED);
    assert!(denied_create["error"].get("data").is_none());
    shutdown_authorized(daemon.client(), 2);
    assert!(daemon.wait_exit(EXIT_TIMEOUT).success());
    let counts = inspect_db_counts(&profile_crev);
    assert_eq!(counts.tasks, 0);
    assert_eq!(counts.journal, 0);
    assert_eq!(counts.receipts, 0);
    assert_eq!(counts.outbox, 0);
}

#[test]
fn stage2_concurrent_same_key_commits_once_real_threads() {
    struct LocalResolver {
        path: std::path::PathBuf,
        key: [u8; 32],
    }
    impl ProfileResolver for LocalResolver {
        fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key: StorageKey::from_raw_bytes(self.key)?,
            })
        }
    }

    let profile = TestProfile::new("s2race");
    std::fs::create_dir_all(&profile.dir).expect("create test profile dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profile.dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let pid = profile_id_for(&profile);
    let mut storage = ProfileStorage::open(
        &LocalResolver {
            path: profile.db_path(),
            key: profile.key,
        },
        pid.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create SQLCipher profile");
    migrate(&mut storage, AtomicLimits::default()).expect("migrate");
    storage
        .with_transaction(|tx| {
            for method in [
                ATOMIC_METHOD_CREATE,
                ATOMIC_METHOD_APPEND_JOURNAL,
                ATOMIC_METHOD_GET_HANDOFF,
            ] {
                set_authority_tx(tx, SUBJECT, &pid, method, 1, false)?;
            }
            Ok(())
        })
        .expect("seed authority");

    let atomic = AtomicProfile::start(storage, AdmissionGate::new(), WriterConfig::default())
        .expect("start atomic writer");
    let ctx = TrustedContext::new(SUBJECT, pid.clone(), 1).expect("trusted ctx");
    let make_spec = |key: &OperationKey| WorkSpec {
        profile_id: pid.clone(),
        source_id: SourceId::peer(SUBJECT).expect("peer source"),
        work_class: WorkClass::NewCommand,
        operation_key: key.clone(),
        ordering_key: None,
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    };

    let barrier = Barrier::new(2);
    let create_outcomes = thread::scope(|scope| {
        let handles: Vec<_> = (1..=2_u64)
            .map(|id| {
                let atomic = &atomic;
                let ctx = ctx.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    let frame = create_req(json!(id), K_CREATE, TASK_ID, "race goal").to_string();
                    let prepared =
                        prepare_create_task_frame(frame.as_bytes(), ctx, 1_734_437_215_000)
                            .expect("prepare create");
                    let spec = make_spec(prepared.operation_key());
                    barrier.wait();
                    atomic.submit_create_task(
                        spec,
                        prepared,
                        test_ok_result_byte_budget(Some(&RpcId::Number(id))),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut create_fresh = 0;
    let mut create_replayed = 0;
    let mut first_record: Option<TaskRecord> = None;
    for outcome in create_outcomes {
        match outcome {
            AtomicOutcome::Committed {
                value, replayed, ..
            } => {
                if replayed {
                    create_replayed += 1;
                } else {
                    create_fresh += 1;
                }
                if let Some(prev) = &first_record {
                    assert_eq!(prev, &value);
                } else {
                    first_record = Some(value);
                }
            }
            other => panic!("unexpected create race outcome: {other:?}"),
        }
    }
    assert_eq!((create_fresh, create_replayed), (1, 1));

    let barrier2 = Barrier::new(2);
    let append_outcomes = thread::scope(|scope| {
        let handles: Vec<_> = (10..=11_u64)
            .map(|id| {
                let atomic = &atomic;
                let ctx = ctx.clone();
                let barrier = &barrier2;
                scope.spawn(move || {
                    let frame = append_req(
                        json!(id),
                        K_APPEND_1,
                        TASK_ID,
                        "j-race-1",
                        1,
                        1,
                        1,
                        "race append",
                    )
                    .to_string();
                    let prepared = prepare_append_journal_frame(frame.as_bytes(), ctx)
                        .expect("prepare append");
                    let spec = make_spec(prepared.operation_key());
                    barrier.wait();
                    atomic.submit_append_journal(
                        spec,
                        prepared,
                        test_ok_result_byte_budget(Some(&RpcId::Number(id))),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut app_fresh = 0;
    let mut app_replayed = 0;
    let mut first_ack: Option<Value> = None;
    for outcome in append_outcomes {
        match outcome {
            AtomicOutcome::Committed {
                value, replayed, ..
            } => {
                if replayed {
                    app_replayed += 1;
                } else {
                    app_fresh += 1;
                }
                let val = serde_json::to_value(value).unwrap();
                if let Some(prev) = &first_ack {
                    assert_eq!(prev, &val);
                } else {
                    first_ack = Some(val);
                }
            }
            other => panic!("unexpected append race outcome: {other:?}"),
        }
    }
    assert_eq!((app_fresh, app_replayed), (1, 1));
    atomic.shutdown_drain().expect("shutdown atomic");

    let counts = inspect_db_counts(&profile);
    assert_eq!(counts.tasks, 1);
    assert_eq!(counts.journal, 1);
    assert_eq!(counts.receipts, 2);
    assert_eq!(counts.outbox, 0);
    assert_eq!(
        inspect_task_state(&profile, TASK_ID),
        ("running".to_owned(), 2, 1, 0)
    );
}

fn negotiate_replay_send_from_response(
    resp: Value,
    id: u64,
    method: &str,
    client_opt_in: bool,
) -> Result<VersionCapabilitiesResponse, &'static str> {
    if resp.get("error").is_some() {
        return Err("system_version_error");
    }
    let parsed: RpcResponse = serde_json::from_value(resp).map_err(|_| "invalid_rpc_envelope")?;
    let RpcResponse::Ok(ok) = parsed else {
        return Err("system_version_error");
    };
    if ok.id != Some(RpcId::Number(id)) {
        return Err("unexpected_response_id");
    }
    let caps: VersionCapabilitiesResponse =
        serde_json::from_value(ok.result).map_err(|_| "invalid_version_dto")?;
    if !caps.allows_idempotent_replay_send(method, client_opt_in) {
        return Err("replay_send_denied");
    }
    Ok(caps)
}

fn negotiate_replay_send(
    daemon: &mut Daemon,
    id: u64,
    method: &str,
    client_opt_in: bool,
) -> Result<VersionCapabilitiesResponse, &'static str> {
    let resp = rpc_call(daemon.client(), id, "system.version", None);
    negotiate_replay_send_from_response(resp, id, method, client_opt_in)
}

struct MockStdioChild {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout_rx: mpsc::Receiver<String>,
    stderr_rx: mpsc::Receiver<String>,
    stdout_thread: Option<thread::JoinHandle<()>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
}

impl MockStdioChild {
    fn spawn() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_guanxid"))
            .args(["--mock", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn guanxid --mock --stdio");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("mock stdout piped");
        let stderr = child.stderr.take().expect("mock stderr piped");
        let (out_tx, stdout_rx) = mpsc::channel();
        let stdout_thread = thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if out_tx.send(line).is_err() {
                    break;
                }
            }
        });
        let (err_tx, stderr_rx) = mpsc::channel();
        let stderr_thread = thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if err_tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child: Some(child),
            stdin,
            stdout_rx,
            stderr_rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
        }
    }

    fn wait_ready(&self) {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for mock --stdio readiness");
            let line = self
                .stderr_rx
                .recv_timeout(remaining)
                .expect("mock --stdio stderr closed before ready");
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                if value.get("status").and_then(Value::as_str) == Some("ready")
                    && value.get("mock_mode").and_then(Value::as_bool) == Some(true)
                {
                    return;
                }
            }
        }
    }

    fn call(&mut self, id: u64, method: &str, params: Option<Value>) -> Value {
        let mut req = json!({ "jsonrpc": "2.0", "id": id, "method": method });
        if let Some(params) = params {
            req["params"] = params;
        }
        let mut wire = serde_json::to_vec(&req).expect("serialize mock request");
        wire.push(b'\n');
        let stdin = self.stdin.as_mut().expect("mock stdin present");
        stdin.write_all(&wire).expect("write mock request");
        stdin.flush().expect("flush mock request");
        let line = self
            .stdout_rx
            .recv_timeout(RPC_TIMEOUT)
            .expect("timed out waiting for mock response");
        serde_json::from_str(&line).expect("mock response JSON")
    }

    fn wait_clean_exit(&mut self) {
        self.stdin.take();
        let deadline = Instant::now() + EXIT_TIMEOUT;
        let status = loop {
            let child = self.child.as_mut().expect("mock child active");
            if let Some(status) = child.try_wait().expect("try_wait mock") {
                self.child.take();
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "mock --stdio did not exit within timeout"
            );
            thread::sleep(Duration::from_millis(5));
        };
        assert!(status.success(), "mock --stdio exit status: {status}");
    }
}

impl Drop for MockStdioChild {
    fn drop(&mut self) {
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

fn assert_no_atomic_tables(profile: &TestProfile) {
    let mut db = open_profile_db(profile);
    let atomic_tables = db
        .with_transaction(|tx| {
            tx.query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name LIKE 'atomic_%';",
                &[],
            )?
            .get_i64(0)
        })
        .expect("count atomic tables");
    db.close().expect("close DB");
    assert_eq!(atomic_tables, 0);
}

#[test]
fn stage2_negotiated_replay_client_receiver_restart_and_n_minus_1() {
    // 1. Negotiate on opt-in bootstrap v2, create task, lose append reply after COMMIT.
    let profile = TestProfile::new("s2neg");
    let (mut daemon, _ready) = spawn_v2_ready(
        &profile,
        false,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_APPEND,
        FAULT_EXIT_AFTER_COMMIT_BEFORE_REPLY,
    );

    // Missing explicit client opt-in and non-allowlisted methods fail closed with zero mutations.
    assert_eq!(
        negotiate_replay_send(&mut daemon, 1, ATOMIC_METHOD_CREATE, false),
        Err("replay_send_denied")
    );
    assert_eq!(
        negotiate_replay_send(&mut daemon, 2, OPERATION_GET_RECEIPT_METHOD, true),
        Err("replay_send_denied")
    );
    assert_eq!(
        negotiate_replay_send(&mut daemon, 3, "task.acquire_lease", true),
        Err("replay_send_denied")
    );

    let caps = negotiate_replay_send(&mut daemon, 4, ATOMIC_METHOD_CREATE, true)
        .expect("v2 advertises rpc_replay_v1 for opt-in client");
    assert_eq!(caps.contract_version, CONTRACT_VERSION);
    assert!(caps.ports.is_empty());
    assert_eq!(caps.capabilities, vec![RPC_REPLAY_V1_CAPABILITY.to_owned()]);
    assert!(caps.supports_rpc_replay_v1());

    // Reverse N-1: legacy VersionResponse client ignores `capabilities`.
    let legacy_caps: VersionResponse =
        serde_json::from_value(serde_json::to_value(&caps).expect("caps JSON"))
            .expect("legacy VersionResponse ignores capabilities");
    assert_eq!(legacy_caps.contract_version, CONTRACT_VERSION);
    assert!(!VersionCapabilitiesResponse::from(legacy_caps).supports_rpc_replay_v1());

    // Absent opt-in still denies send; opt-in passes for task.create.
    let created = send_rpc_value(
        &mut daemon,
        &create_req(json!(5), K_CREATE, TASK_ID, "negotiated task"),
    );
    assert!(created.get("error").is_none(), "create failed: {created}");
    let created_rec: TaskRecord =
        serde_json::from_value(created["result"].clone()).expect("TaskRecord DTO");
    assert_eq!(created_rec.fencing_epoch.get(), 1);

    // Internal expected_task_version remains mandatory (generic DTO without it fails closed).
    let mut missing_ver = append_req(json!(6), K_APPEND_1, TASK_ID, "j-bad", 1, 1, 1, "no ver");
    missing_ver["params"]
        .as_object_mut()
        .expect("params object")
        .remove("expected_task_version");
    assert_error(
        &send_rpc_value(&mut daemon, &missing_ver),
        6,
        RpcErrorCode::INVALID_PARAMS,
    );

    negotiate_replay_send(&mut daemon, 7, ATOMIC_METHOD_APPEND_JOURNAL, true)
        .expect("v2 allows opt-in task.append_journal");
    send_rpc_expect_eof(
        &mut daemon,
        &append_req(json!(8), K_APPEND_1, TASK_ID, "j-1", 1, 1, 1, "lost reply"),
    );
    assert_eq!(daemon.wait_exit(EXIT_TIMEOUT).code(), Some(86));

    let committed = inspect_db_counts(&profile);
    assert_eq!(committed.tasks, 1);
    assert_eq!(committed.journal, 1);
    assert_eq!(committed.receipts, 2);
    assert_eq!(committed.outbox, 0);
    assert_eq!(committed.next_event_seq, 1);
    assert_eq!(
        inspect_task_state(&profile, TASK_ID),
        ("running".to_owned(), 2, 1, 0)
    );
    assert_eq!(inspect_budget_remaining(&profile), 999_999);

    // 2. Restart -> re-negotiate system.version -> read receipt BEFORE any retry.
    let (mut restarted, _ready) = spawn_v2_ready(
        &profile,
        true,
        Some(SUBJECT),
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    let restarted_caps =
        negotiate_replay_send(&mut restarted, 9, ATOMIC_METHOD_APPEND_JOURNAL, true)
            .expect("re-negotiation succeeds after restart");
    assert_eq!(
        restarted_caps.capabilities,
        vec![RPC_REPLAY_V1_CAPABILITY.to_owned()]
    );

    let receipt_resp = send_rpc_value(
        &mut restarted,
        &receipt_req(json!(10), ATOMIC_METHOD_APPEND_JOURNAL, K_APPEND_1),
    );
    assert!(
        receipt_resp.get("error").is_none(),
        "receipt read failed: {receipt_resp}"
    );
    let receipt: OperationReceipt =
        serde_json::from_value(receipt_resp["result"].clone()).expect("OperationReceipt DTO");
    assert_eq!(receipt.receipt_state, OperationReceiptState::Committed);
    assert_eq!(receipt.delivery_state, None);
    assert!(receipt.replayed);
    let receipt_ack_val = receipt.result.expect("committed receipt result");
    let receipt_ack: AppendJournalAck =
        serde_json::from_value(receipt_ack_val.clone()).expect("AppendJournalAck DTO");
    assert_eq!(receipt_ack.task_id.as_str(), TASK_ID);
    assert_eq!(receipt_ack.step_index, 1);
    assert_eq!(receipt_ack.fencing_epoch.get(), 1);

    // CE-1 replay after COMMIT returns stored receipt; version mismatch conflicts; stale new key refuses.
    let replayed = send_rpc_value(
        &mut restarted,
        &append_req(
            json!("replay-after-receipt"),
            K_APPEND_1,
            TASK_ID,
            "j-1",
            1,
            1,
            1,
            "lost reply",
        ),
    );
    assert_eq!(replayed["result"], receipt_ack_val);

    let conflict_ver = send_rpc_value(
        &mut restarted,
        &append_req(json!(11), K_APPEND_1, TASK_ID, "j-1", 1, 1, 2, "lost reply"),
    );
    assert_error(&conflict_ver, 11, RpcErrorCode::IDEMPOTENCY_CONFLICT);

    let stale_new_key = send_rpc_value(
        &mut restarted,
        &append_req(json!(12), K_APPEND_2, TASK_ID, "j-2", 2, 1, 1, "stale ver"),
    );
    assert_error(&stale_new_key, 12, RpcErrorCode::FENCING_CONFLICT);

    // Receiver view sees exactly one journal entry.
    let handoff_resp = send_rpc_value(&mut restarted, &handoff_req(json!(13), TASK_ID));
    assert!(handoff_resp.get("error").is_none());
    let handoff: HandoffEnvelope =
        serde_json::from_value(handoff_resp["result"].clone()).expect("HandoffEnvelope DTO");
    assert_eq!(handoff.to_cycle, 1);
    assert_eq!(
        handoff.confirmed_progress,
        vec!["seq=1:step=1:entry=j-1".to_owned()]
    );

    shutdown_authorized(restarted.client(), 14);
    assert!(restarted.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_db_counts(&profile), committed);
    assert_eq!(inspect_budget_remaining(&profile), 999_999);

    // 3. N-1: opt-in v2 client against v1 server fails closed with zero downgrade or effects.
    let v1_profile = TestProfile::new("s2n1v1");
    let (mut v1_daemon, v1_ready) = spawn_ready(&v1_profile, false, Some(SUBJECT));
    assert!(v1_ready.get("atomic_enabled").is_none());
    let v1_ver = rpc_call(v1_daemon.client(), 1, "system.version", None);
    assert_error(&v1_ver, 1, RpcErrorCode::METHOD_NOT_FOUND);
    assert_eq!(
        negotiate_replay_send_from_response(v1_ver, 1, ATOMIC_METHOD_CREATE, true),
        Err("system_version_error")
    );
    let v1_rcpt = send_rpc_value(
        &mut v1_daemon,
        &receipt_req(json!(2), ATOMIC_METHOD_CREATE, K_CREATE),
    );
    assert_error(&v1_rcpt, 2, RpcErrorCode::METHOD_NOT_FOUND);
    let v1_create = send_rpc_value(
        &mut v1_daemon,
        &create_req(json!(3), K_CREATE, TASK_ID, "must not run"),
    );
    assert_error(&v1_create, 3, RpcErrorCode::INVALID_REQUEST);
    let v1_unkeyed_create = rpc_call(
        v1_daemon.client(),
        4,
        ATOMIC_METHOD_CREATE,
        Some(task_spec_params(TASK_ID, "must not run")),
    );
    assert_error(&v1_unkeyed_create, 4, RpcErrorCode::METHOD_NOT_FOUND);
    assert_health(v1_daemon.client(), 5);
    shutdown_authorized(v1_daemon.client(), 6);
    assert!(v1_daemon.wait_exit(EXIT_TIMEOUT).success());
    assert_no_atomic_tables(&v1_profile);

    // 4. Bootstrap v2 with flags = 0 (replay inactive) never advertises rpc_replay_v1.
    let no_opt_profile = TestProfile::new("s2noopt");
    let mut no_opt = spawn_v2(
        &no_opt_profile,
        &no_opt_profile.key,
        false,
        Some(SUBJECT),
        0,
        TARGET_NONE,
        FAULT_NONE,
    );
    let no_opt_ready = no_opt.expect_ready(READY_TIMEOUT);
    assert!(no_opt_ready.get("atomic_enabled").is_none());
    let no_opt_ver = rpc_call(no_opt.client(), 1, "system.version", None);
    assert_error(&no_opt_ver, 1, RpcErrorCode::METHOD_NOT_FOUND);
    assert_eq!(
        negotiate_replay_send_from_response(no_opt_ver, 1, ATOMIC_METHOD_CREATE, true),
        Err("system_version_error")
    );
    assert_error(
        &send_rpc_value(
            &mut no_opt,
            &receipt_req(json!(2), ATOMIC_METHOD_CREATE, K_CREATE),
        ),
        2,
        RpcErrorCode::METHOD_NOT_FOUND,
    );
    assert_error(
        &send_rpc_value(
            &mut no_opt,
            &create_req(json!(3), K_CREATE, TASK_ID, "inactive"),
        ),
        3,
        RpcErrorCode::INVALID_REQUEST,
    );
    assert_error(
        &rpc_call(
            no_opt.client(),
            4,
            ATOMIC_METHOD_CREATE,
            Some(task_spec_params(TASK_ID, "inactive")),
        ),
        4,
        RpcErrorCode::METHOD_NOT_FOUND,
    );
    assert_health(no_opt.client(), 5);
    shutdown_authorized(no_opt.client(), 6);
    assert!(no_opt.wait_exit(EXIT_TIMEOUT).success());
    assert_no_atomic_tables(&no_opt_profile);

    // 5. N-1: real --mock server omits capabilities (no rpc_replay_v1 advertised, no receipt method).
    let mut mock = MockStdioChild::spawn();
    mock.wait_ready();
    let mock_ver = mock.call(1, "system.version", None);
    assert!(mock_ver.get("error").is_none());
    assert!(mock_ver["result"].get("capabilities").is_none());
    assert_eq!(
        negotiate_replay_send_from_response(mock_ver, 1, ATOMIC_METHOD_CREATE, true),
        Err("replay_send_denied")
    );
    let mock_rcpt = mock.call(
        2,
        OPERATION_GET_RECEIPT_METHOD,
        Some(json!({ "method": ATOMIC_METHOD_CREATE, "operation_key": K_CREATE })),
    );
    assert_error(&mock_rcpt, 2, RpcErrorCode::METHOD_NOT_FOUND);
    let mock_health = mock.call(3, "system.health", None);
    assert_eq!(mock_health["result"]["mock_mode"], true);
    let mock_shut = mock.call(4, "system.shutdown", None);
    assert_eq!(mock_shut["result"]["shutting_down"], true);
    mock.wait_clean_exit();

    // 6. Opt-in v2 with absent subject: system.version stays read-only introspection, mutations deny.
    let mut absent_v2 = spawn_v2(
        &profile,
        &profile.key,
        true,
        None,
        FLAG_ATOMIC_ENABLE,
        TARGET_NONE,
        FAULT_NONE,
    );
    let absent_ready = absent_v2.expect_ready(READY_TIMEOUT);
    assert_eq!(absent_ready["subject_confirmed"], false);
    assert_eq!(absent_ready["atomic_enabled"], true);
    negotiate_replay_send(&mut absent_v2, 1, ATOMIC_METHOD_CREATE, true)
        .expect("read-only system.version succeeds on active v2");
    let denied = send_rpc_value(
        &mut absent_v2,
        &create_req(json!(2), K_CREATE, TASK_ID, "denied"),
    );
    assert_error(&denied, 2, RpcErrorCode::POLICY_DENIED);
    assert!(denied["error"].get("data").is_none());
    let denied_rcpt = send_rpc_value(
        &mut absent_v2,
        &receipt_req(json!(3), ATOMIC_METHOD_APPEND_JOURNAL, K_APPEND_1),
    );
    assert_error(&denied_rcpt, 3, RpcErrorCode::POLICY_DENIED);
    assert!(denied_rcpt["error"].get("data").is_none());
    absent_v2.close_client();
    assert!(absent_v2.wait_exit(EXIT_TIMEOUT).success());
    assert_eq!(inspect_db_counts(&profile), committed);
}
