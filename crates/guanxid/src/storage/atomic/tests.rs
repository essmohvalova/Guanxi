//! Unit tests for `storage::atomic` (`#102` / `ADR-0007`…`ADR-0009`).
//!
//! Uses real temporary SQLCipher profiles (`ProfileStorage`) with synthetic data only, real
//! `ProfileWriter` + `ProfileTxHandler` transactions, and child invocations of this test binary
//! for deterministic crash points after each write and after `COMMIT`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::mesh_ops::FencingEpoch;
use guanxi_contract::ports::PortError;
use guanxi_contract::rpc::{
    canonicalize_replay_request_payload, validate_receipt_error_object, AppendJournalAck,
    DeliveryState, GetOperationReceiptRequest, IdempotentRpcRequest,
    OperationKey as ContractOperationKey, OperationReceipt, OperationReceiptState, RpcErrorCode,
    RpcErrorObject, RpcId, RpcRequestId, ShutdownRequest, MAX_FRAME_BYTES,
    OPERATION_GET_RECEIPT_METHOD,
};
use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
use serde_json::{json, Value};
#[cfg(not(unix))]
use tokio::io::duplex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::rpc::{
    dispatch_frame_encoded, ok_result_byte_budget, Command as RpcCommand, EncodedReply, Reply,
    RpcExecutor,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OpenMode, OperationKey, ProfileId, ProfileResolver,
    ProfileStorage, QueueError, ResolvedProfile, SourceId, SqlValue, StorageConfig, StorageError,
    StorageKey, UncertaintyReason, WorkClass, WorkSpec, WriterConfig,
    DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES, ENTRY_OVERHEAD_BYTES,
};

use super::{
    migrate, prepare_append_journal_frame, prepare_create_task_frame, prepare_get_receipt_frame,
    seed_task_state, set_authority, set_budget_remaining, snapshot_profile, AtomicError,
    AtomicFaultHook, AtomicLimits, AtomicOutcome, AtomicProfile, AtomicSnapshot, FaultPoint,
    PreparedAppendJournal, TaskSeed, TrustedContext, ATOMIC_METHOD_APPEND_JOURNAL,
    ATOMIC_METHOD_CREATE, ATOMIC_SCHEMA_VERSION,
};

const KEY_BYTE: u8 = 0x52;
const OWNER: &str = "owner-atomic-1";
const OTHER_OWNER: &str = "owner-atomic-2";
const PROFILE: &str = "prof-atomic-1";
const TASK_ID: &str = "task-atomic-1";
const OP_KEY: &str = "opk-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";
const SUMMARY: &str = "synthetic step summary";
const CHILD_DB: &str = "GUANXI_ATOMIC_CHILD_DB";
const CHILD_PROFILE: &str = "GUANXI_ATOMIC_CHILD_PROFILE";
const CHILD_KEY: &str = "GUANXI_ATOMIC_CHILD_KEY";
const CHILD_FAULT: &str = "GUANXI_ATOMIC_CHILD_FAULT";
const CHILD_OPKEY: &str = "GUANXI_ATOMIC_CHILD_OPKEY";
const CHILD_ENTRY: &str = "GUANXI_ATOMIC_CHILD_ENTRY";
const CHILD_OWNER: &str = "GUANXI_ATOMIC_CHILD_OWNER";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-atomic-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temp dir {}: {err}", dir.display()),
            }
        }
        panic!("exhausted temp dir attempts for {tag}");
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StaticResolver {
    path: PathBuf,
    key_byte: u8,
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes([self.key_byte; 32])?,
        })
    }
}

fn sidecar(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn profile_id() -> ProfileId {
    ProfileId::new(PROFILE).expect("valid profile id")
}

fn ctx_for(owner: &str, profile: &ProfileId) -> TrustedContext {
    TrustedContext::new(owner, profile.clone(), 1).expect("trusted context")
}

fn trusted_ctx(profile: &ProfileId) -> TrustedContext {
    ctx_for(OWNER, profile)
}

fn open_storage(path: &Path, profile: &ProfileId, mode: OpenMode) -> ProfileStorage {
    ProfileStorage::open(
        &StaticResolver {
            path: path.to_path_buf(),
            key_byte: KEY_BYTE,
        },
        profile.clone(),
        mode,
        StorageConfig::default(),
    )
    .expect("open profile storage")
}

fn create_seeded_db(
    tag: &str,
    limits: AtomicLimits,
    deliver_events: bool,
) -> (TempDirGuard, PathBuf, ProfileId) {
    let tmp = TempDirGuard::new(tag);
    let db = tmp.join("atomic.db");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = ProfileId::new(format!("prof-atomic-{seq}")).expect("profile id");
    let mut storage = open_storage(&db, &pid, OpenMode::CreateNew);
    migrate(&mut storage, limits).expect("migrate atomic schema");
    seed_task_state(
        &mut storage,
        OWNER,
        &TaskSeed::new(TaskId::new(TASK_ID).expect("task id"), 1, deliver_events),
    )
    .expect("seed task");
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        false,
    )
    .expect("seed authority");
    set_budget_remaining(&mut storage, 10).expect("seed budget");
    storage.close().expect("close seeded storage");
    (tmp, db, pid)
}

fn start_profile(db: &Path, pid: &ProfileId) -> AtomicProfile {
    let storage = open_storage(db, pid, OpenMode::OpenExisting);
    AtomicProfile::start(storage, AdmissionGate::new(), WriterConfig::default())
        .expect("start atomic profile")
}

fn entry_file(task_id: &str, entry_id: &str, step_index: u64) -> TaskJournalEntry {
    TaskJournalEntry {
        entry_id: entry_id.to_owned(),
        task_id: TaskId::new(task_id).expect("task id"),
        step_index,
        fencing_epoch: FencingEpoch::new(1),
        actor_role: ActorRole::Executor,
        summary: SUMMARY.to_owned(),
        artifacts: Vec::new(),
        verdict: None,
        timestamp_ms: 1_734_437_215_000,
    }
}

fn append_frame(
    id: Value,
    operation_key: &str,
    entry: &TaskJournalEntry,
    expected_task_version: Option<u64>,
) -> String {
    let mut params = serde_json::to_value(entry).expect("serialize journal entry");
    if let Some(version) = expected_task_version {
        params["expected_task_version"] = json!(version);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": params,
        "operation_key": operation_key,
        "params_schema_version": 1,
    })
    .to_string()
}

fn receipt_frame(id: Value, method: &str, operation_key: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": OPERATION_GET_RECEIPT_METHOD,
        "params": {
            "method": method,
            "operation_key": operation_key,
            "profile_id": "spoofed-profile",
            "user_id": "spoofed-owner",
        },
    })
    .to_string()
}

fn work_spec(profile: &ProfileId, operation_key: &OperationKey) -> WorkSpec {
    WorkSpec {
        profile_id: profile.clone(),
        source_id: SourceId::trusted_core("core").expect("trusted source"),
        work_class: WorkClass::NewCommand,
        operation_key: operation_key.clone(),
        ordering_key: None,
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    }
}

fn budget(id: u64) -> Option<usize> {
    ok_result_byte_budget(Some(&RpcId::Number(id)))
}

fn prepare(frame: &str, ctx: &TrustedContext) -> PreparedAppendJournal {
    prepare_append_journal_frame(frame.as_bytes(), ctx.clone()).expect("prepare frame")
}

fn submit_frame(
    profile: &AtomicProfile,
    pid: &ProfileId,
    frame: &str,
) -> AtomicOutcome<AppendJournalAck> {
    submit_with_ctx(profile, pid, frame, &trusted_ctx(pid))
}

fn submit_with_ctx(
    profile: &AtomicProfile,
    pid: &ProfileId,
    frame: &str,
    ctx: &TrustedContext,
) -> AtomicOutcome<AppendJournalAck> {
    let prepared = prepare(frame, ctx);
    let spec = work_spec(pid, prepared.operation_key());
    profile.submit_append_journal(spec, prepared, budget(1))
}

fn receipt_request(method: &str, operation_key: &str) -> GetOperationReceiptRequest {
    GetOperationReceiptRequest {
        method: method.to_owned(),
        operation_key: ContractOperationKey::parse(operation_key).expect("operation key"),
    }
}

fn get_receipt_outcome(
    profile: &AtomicProfile,
    ctx: TrustedContext,
    id: u64,
    method: &str,
    operation_key: &str,
    caller_budget: Option<usize>,
) -> AtomicOutcome<OperationReceipt> {
    let frame = receipt_frame(json!(id), method, operation_key);
    let prepared = prepare_get_receipt_frame(frame.as_bytes(), ctx).expect("prepare receipt frame");
    profile.get_operation_receipt(prepared, caller_budget)
}

fn committed_ack(outcome: AtomicOutcome<AppendJournalAck>) -> (AppendJournalAck, bool) {
    match outcome {
        AtomicOutcome::Committed {
            value, replayed, ..
        } => (value, replayed),
        other => panic!("expected committed outcome, got {other:?}"),
    }
}

fn refused_error(outcome: AtomicOutcome<AppendJournalAck>) -> AtomicError {
    match outcome {
        AtomicOutcome::Refused { error, .. } => error,
        other => panic!("expected refused outcome, got {other:?}"),
    }
}

fn fault_name(point: FaultPoint) -> &'static str {
    match point {
        FaultPoint::AfterReserve => "after_reserve",
        FaultPoint::AfterTaskState => "after_task_state",
        FaultPoint::AfterJournal => "after_journal",
        FaultPoint::AfterReceipt => "after_receipt",
        FaultPoint::AfterOutbox => "after_outbox",
        FaultPoint::AfterMeta => "after_meta",
        FaultPoint::AfterCommit => "after_commit",
    }
}

fn parse_fault_name(name: &str) -> FaultPoint {
    match name {
        "after_reserve" => FaultPoint::AfterReserve,
        "after_task_state" => FaultPoint::AfterTaskState,
        "after_journal" => FaultPoint::AfterJournal,
        "after_receipt" => FaultPoint::AfterReceipt,
        "after_outbox" => FaultPoint::AfterOutbox,
        "after_meta" => FaultPoint::AfterMeta,
        "after_commit" => FaultPoint::AfterCommit,
        other => panic!("unknown fault point {other}"),
    }
}

fn assert_absent_group(snapshot: &AtomicSnapshot) {
    assert_eq!(snapshot.tasks.len(), 1);
    assert_eq!(snapshot.tasks[0].state, "pending");
    assert_eq!(snapshot.tasks[0].object_version, 1);
    assert_eq!(snapshot.tasks[0].last_step_index, None);
    assert_eq!(snapshot.tasks[0].journal_count, 0);
    assert_eq!(snapshot.journal.len(), 0);
    assert_eq!(snapshot.receipts.len(), 0);
    assert_eq!(snapshot.outbox.len(), 0);
    assert_eq!(snapshot.remaining_units, 10);
    assert_eq!(snapshot.used_bytes, 0);
    assert_eq!(snapshot.next_event_seq, 1);
}

fn assert_committed_group(snapshot: &AtomicSnapshot) {
    assert_eq!(snapshot.tasks.len(), 1);
    assert_eq!(snapshot.tasks[0].state, "running");
    assert_eq!(snapshot.tasks[0].object_version, 2);
    assert_eq!(snapshot.tasks[0].last_step_index, Some(1));
    assert_eq!(snapshot.tasks[0].journal_count, 1);
    assert_eq!(snapshot.journal.len(), 1);
    assert_eq!(snapshot.journal[0].chain_seq, 1);
    assert_eq!(snapshot.journal[0].entry_id, "j-crash");
    assert_eq!(snapshot.receipts.len(), 1);
    assert_eq!(snapshot.receipts[0].receipt_state, "committed");
    assert_eq!(
        snapshot.receipts[0].delivery_state,
        Some(DeliveryState::NotSent)
    );
    assert_eq!(snapshot.outbox.len(), 1);
    assert_eq!(snapshot.outbox[0].event_seq, 1);
    assert_eq!(snapshot.outbox[0].event_id, "evt:1");
    assert_eq!(snapshot.outbox[0].delivery_state, DeliveryState::NotSent);
    assert_eq!(snapshot.remaining_units, 9);
    assert!(snapshot.used_bytes > 0);
    assert_eq!(snapshot.next_event_seq, 2);
}

type AtomicMetaState = (i64, i64, i64, i64, i64, i64);

fn atomic_meta_state(storage: &mut ProfileStorage) -> Result<AtomicMetaState, StorageError> {
    storage.with_transaction(|tx| {
        let row = tx.query_row(
            "SELECT logical_max_bytes, completion_reserve_logical_bytes,
                    max_journal_entries_per_task, append_reserve_units, used_bytes,
                    next_event_seq
             FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
            &[],
        )?;
        Ok((
            row.get_i64(0)?,
            row.get_i64(1)?,
            row.get_i64(2)?,
            row.get_i64(3)?,
            row.get_i64(4)?,
            row.get_i64(5)?,
        ))
    })
}

fn atomic_budget_remaining(storage: &mut ProfileStorage) -> Result<i64, StorageError> {
    storage.with_transaction(|tx| {
        let row = tx.query_row(
            "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
            &[],
        )?;
        row.get_i64(0)
    })
}

#[test]
fn vertical_slice_atomic_append_journal_with_event_replay_and_reopen() {
    let (_tmp, db, pid) = create_seeded_db("vertical", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let ctx = trusted_ctx(&pid);
    let frame1 = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let prepared = prepare(&frame1, &ctx);
    assert_eq!(prepared.params_schema_version, 1);
    let canonical_len = prepared.canonical_payload.len();
    assert!(canonical_len > 0);
    let debug_prepared = format!("{prepared:?}");
    assert!(!debug_prepared.contains(OP_KEY));
    assert!(!debug_prepared.contains(SUMMARY));
    let spec = work_spec(&pid, prepared.operation_key());
    let (ack, replayed) = committed_ack(profile.submit_append_journal(spec, prepared, budget(1)));
    assert!(!replayed);
    assert_eq!(ack.task_id.as_str(), TASK_ID);
    assert_eq!(ack.step_index, 1);
    assert_eq!(ack.fencing_epoch, FencingEpoch::new(1));

    let snap1 = profile.snapshot().expect("snapshot");
    assert_eq!(snap1.schema_version, ATOMIC_SCHEMA_VERSION);
    assert_eq!(snap1.tasks.len(), 1);
    assert_eq!(snap1.tasks[0].state, "running");
    assert_eq!(snap1.tasks[0].object_version, 2);
    assert_eq!(snap1.tasks[0].last_step_index, Some(1));
    assert_eq!(snap1.tasks[0].journal_count, 1);
    assert!(snap1.tasks[0].deliver_events);
    assert_eq!(snap1.journal.len(), 1);
    assert_eq!(snap1.journal[0].entry_id, "j-1");
    assert_eq!(snap1.journal[0].chain_seq, 1);
    assert_eq!(snap1.journal[0].step_index, 1);
    assert_eq!(snap1.receipts.len(), 1);
    assert_eq!(snap1.receipts[0].owner_id, OWNER);
    assert_eq!(snap1.receipts[0].profile_id, pid.as_str());
    assert_eq!(snap1.receipts[0].method, ATOMIC_METHOD_APPEND_JOURNAL);
    assert_eq!(snap1.receipts[0].operation_key.as_str(), OP_KEY);
    assert_eq!(
        usize::try_from(snap1.receipts[0].canonical_payload_len).expect("len fits usize"),
        canonical_len
    );
    assert_eq!(
        snap1.receipts[0].delivery_state,
        Some(DeliveryState::NotSent)
    );
    assert_eq!(snap1.receipts[0].outbox_event_id.as_deref(), Some("evt:1"));
    assert_eq!(snap1.outbox.len(), 1);
    assert_eq!(snap1.outbox[0].event_seq, 1);
    assert_eq!(snap1.outbox[0].event_id, "evt:1");
    assert_eq!(snap1.outbox[0].topic, "task.journal.appended");
    assert_eq!(snap1.outbox[0].delivery_state, DeliveryState::NotSent);
    assert!(!snap1.outbox[0].payload_json.contains(SUMMARY));
    assert_eq!(snap1.remaining_units, 9);
    assert!(snap1.used_bytes > 0);
    assert_eq!(snap1.next_event_seq, 2);
    assert!(!format!("{snap1:?}").contains(SUMMARY));

    // Replay with a new RPC id and identical canonical params changes nothing.
    let frame2 = append_frame(
        json!("restart-req-2"),
        OP_KEY,
        &entry_file(TASK_ID, "j-1", 1),
        Some(1),
    );
    let (ack2, replayed2) = committed_ack(submit_frame(&profile, &pid, &frame2));
    assert!(replayed2);
    assert_eq!(ack2, ack);
    assert_eq!(profile.snapshot().expect("snapshot after replay"), snap1);

    // Same key with changed params or schema version is an idempotency conflict.
    let mut changed_entry = entry_file(TASK_ID, "j-1", 1);
    changed_entry.summary = "different summary".to_owned();
    let conflict_param_frame = append_frame(json!(3), OP_KEY, &changed_entry, Some(1));
    assert_eq!(
        refused_error(submit_frame(&profile, &pid, &conflict_param_frame)),
        AtomicError::IdempotencyConflict
    );
    let mut conflict_version_params = serde_json::to_value(entry_file(TASK_ID, "j-1", 1)).unwrap();
    conflict_version_params["expected_task_version"] = json!(1);
    let conflict_version_frame = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": conflict_version_params,
        "operation_key": OP_KEY,
        "params_schema_version": 2,
    })
    .to_string();
    assert_eq!(
        refused_error(submit_frame(&profile, &pid, &conflict_version_frame)),
        AtomicError::IdempotencyConflict
    );
    // A previously unseen schema version other than 1 is refused without mutation.
    let mut unseen_version_params = serde_json::to_value(entry_file(TASK_ID, "j-1", 1)).unwrap();
    unseen_version_params["expected_task_version"] = json!(1);
    let unseen_version_frame = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": unseen_version_params,
        "operation_key": "opk-unseen-schema-version-01",
        "params_schema_version": 2,
    })
    .to_string();
    assert!(matches!(
        refused_error(submit_frame(&profile, &pid, &unseen_version_frame)),
        AtomicError::InvalidParams(_)
    ));
    assert_eq!(profile.snapshot().expect("snapshot after conflicts"), snap1);

    // Receipt lookup parses the same frame metadata and ignores spoofed identity fields.
    let get_frame = receipt_frame(json!(7), ATOMIC_METHOD_APPEND_JOURNAL, OP_KEY);
    let prepared_get = prepare_get_receipt_frame(get_frame.as_bytes(), ctx.clone())
        .expect("prepare receipt frame");
    assert_eq!(prepared_get.request.method, ATOMIC_METHOD_APPEND_JOURNAL);
    assert_eq!(prepared_get.request.operation_key.as_str(), OP_KEY);
    assert_eq!(
        prepared_get.request,
        receipt_request(ATOMIC_METHOD_APPEND_JOURNAL, OP_KEY)
    );
    let receipt = match profile.get_operation_receipt(prepared_get, budget(7)) {
        AtomicOutcome::Committed {
            value, replayed, ..
        } => {
            assert!(replayed);
            value
        }
        other => panic!("expected committed receipt, got {other:?}"),
    };
    assert_eq!(receipt.receipt_state, OperationReceiptState::Committed);
    assert_eq!(receipt.delivery_state, Some(DeliveryState::NotSent));
    assert!(receipt.replayed);
    assert_eq!(receipt.result, Some(serde_json::to_value(&ack).unwrap()));
    assert!(receipt.validate().is_ok());
    assert_eq!(
        profile.snapshot().expect("snapshot after receipt read"),
        snap1
    );
    let small_budget = match get_receipt_outcome(
        &profile,
        ctx.clone(),
        8,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        Some(8),
    ) {
        AtomicOutcome::Refused { error, .. } => error,
        other => panic!("expected receipt budget refusal, got {other:?}"),
    };
    assert_eq!(
        small_budget,
        AtomicError::CapacityLimitExceeded("capacity limit exceeded")
    );
    assert_eq!(
        profile.snapshot().expect("snapshot after receipt denial"),
        snap1
    );

    profile.shutdown_drain().expect("shutdown");
    assert!(!sidecar(&db, "-shm").exists());
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        storage.verify_integrity().expect("integrity");
        assert_eq!(
            snapshot_profile(&mut storage).expect("persisted snapshot"),
            snap1
        );
        storage.close().expect("close reopened");
    }

    // Reopen a fresh writer; retry by original key returns the stored ack and adds nothing.
    let reopened = start_profile(&db, &pid);
    let frame3 = append_frame(
        json!("after-reopen"),
        OP_KEY,
        &entry_file(TASK_ID, "j-1", 1),
        Some(1),
    );
    let (ack3, replayed3) = committed_ack(submit_frame(&reopened, &pid, &frame3));
    assert!(replayed3);
    assert_eq!(ack3, ack);
    let receipt2 = match get_receipt_outcome(
        &reopened,
        trusted_ctx(&pid),
        8,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(8),
    ) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("expected committed receipt after reopen, got {other:?}"),
    };
    assert_eq!(receipt2.result, Some(serde_json::to_value(&ack).unwrap()));
    assert_eq!(
        reopened.snapshot().expect("snapshot after reopen replay"),
        snap1
    );
    reopened.shutdown_drain().expect("shutdown reopened");

    // Revocation hides an existing receipt and blocks replay with a new id.
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        true,
    )
    .expect("revoke after commit");
    storage.close().expect("close revoked");
    let revoked = start_profile(&db, &pid);
    let denied = match get_receipt_outcome(
        &revoked,
        trusted_ctx(&pid),
        9,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(9),
    ) {
        AtomicOutcome::Refused { error, .. } => error,
        other => panic!("expected revoked receipt refusal, got {other:?}"),
    };
    assert_eq!(denied, AtomicError::PolicyDenied);
    let denied_obj: RpcErrorObject = denied.port_error().into();
    assert_eq!(denied_obj.code, RpcErrorCode::POLICY_DENIED);
    assert!(denied_obj.data.is_none());
    assert!(validate_receipt_error_object(&denied_obj).is_ok());
    let replay_after_revoke = append_frame(
        json!("after-revoke"),
        OP_KEY,
        &entry_file(TASK_ID, "j-1", 1),
        Some(1),
    );
    assert_eq!(
        refused_error(submit_frame(&revoked, &pid, &replay_after_revoke)),
        AtomicError::PolicyDenied
    );
    assert_eq!(revoked.snapshot().expect("snapshot after revoke"), snap1);
    revoked.shutdown_drain().expect("shutdown revoked");
}

#[test]
fn no_delivery_task_does_not_create_outbox_or_delivery_state() {
    let (_tmp, db, pid) = create_seeded_db("no-delivery", AtomicLimits::default(), false);
    let profile = start_profile(&db, &pid);
    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let (ack, replayed) = committed_ack(submit_frame(&profile, &pid, &frame));
    assert!(!replayed);
    let snap = profile.snapshot().expect("snapshot");
    assert_eq!(snap.outbox.len(), 0);
    assert_eq!(snap.receipts.len(), 1);
    assert_eq!(snap.receipts[0].delivery_state, None);
    assert_eq!(snap.receipts[0].outbox_event_id, None);
    assert_eq!(snap.next_event_seq, 1);
    let receipt = match get_receipt_outcome(
        &profile,
        trusted_ctx(&pid),
        2,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(2),
    ) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("expected committed receipt, got {other:?}"),
    };
    assert_eq!(receipt.delivery_state, None);
    assert_eq!(receipt.result, Some(serde_json::to_value(&ack).unwrap()));
    assert!(receipt.validate().is_ok());
    profile.shutdown_drain().expect("shutdown");
}

#[test]
fn authority_profile_revocation_version_epoch_and_prepared_reuse() {
    let (_tmp, db, pid) = create_seeded_db("authority", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let ctx_rev1 = trusted_ctx(&pid);
    let frame1 = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    // Prepared before revocation; must not apply its pre-queue state after revoke.
    let prepared_before_revoke = prepare(&frame1, &ctx_rev1);
    let spec_before_revoke = work_spec(&pid, prepared_before_revoke.operation_key());
    profile.shutdown_drain().expect("shutdown before revoke");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        true,
    )
    .expect("revoke authority");
    set_authority(
        &mut storage,
        OWNER,
        &ProfileId::new(format!("{}-foreign", pid.as_str())).unwrap(),
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        false,
    )
    .expect_err("foreign profile authority update must fail");
    storage.close().expect("close revoked storage");

    let profile = start_profile(&db, &pid);
    assert_eq!(
        refused_error(profile.submit_append_journal(
            spec_before_revoke,
            prepared_before_revoke,
            budget(1),
        )),
        AtomicError::PolicyDenied
    );
    let denied = match get_receipt_outcome(
        &profile,
        ctx_rev1.clone(),
        2,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(2),
    ) {
        AtomicOutcome::Refused { error, .. } => error,
        other => panic!("revoked read must be refused, got {other:?}"),
    };
    assert_eq!(denied, AtomicError::PolicyDenied);
    let denied_obj: RpcErrorObject = denied.port_error().into();
    assert_eq!(denied_obj.code, RpcErrorCode::POLICY_DENIED);
    assert!(denied_obj.data.is_none());
    assert!(validate_receipt_error_object(&denied_obj).is_ok());
    assert_absent_group(&profile.snapshot().expect("snapshot after revoked refusal"));
    profile.shutdown_drain().expect("shutdown revoked");

    // Restore with a new revision: stale ctx revision is denied, fresh revision succeeds once.
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    assert!(
        set_authority(
            &mut storage,
            OWNER,
            &pid,
            ATOMIC_METHOD_APPEND_JOURNAL,
            1,
            false,
        )
        .is_err(),
        "re-opened revoked authority at same revision must fail"
    );
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        2,
        false,
    )
    .expect("bump authority revision");
    storage.close().expect("close bumped storage");
    let profile = start_profile(&db, &pid);
    let stale_frame = append_frame(json!(2), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let stale_ctx_prepared = prepare(&stale_frame, &ctx_rev1);
    let stale_spec = work_spec(&pid, stale_ctx_prepared.operation_key());
    assert_eq!(
        refused_error(profile.submit_append_journal(stale_spec, stale_ctx_prepared, budget(2))),
        AtomicError::PolicyDenied
    );
    let ctx_rev2 = TrustedContext::new(OWNER, pid.clone(), 2).expect("rev2 context");
    let fresh_prepared = prepare(&stale_frame, &ctx_rev2);
    let fresh_spec = work_spec(&pid, fresh_prepared.operation_key());
    let (ack, replayed) =
        committed_ack(profile.submit_append_journal(fresh_spec, fresh_prepared, budget(3)));
    assert!(!replayed);
    assert_eq!(ack.step_index, 1);
    let committed = profile.snapshot().expect("snapshot after commit");
    assert_eq!(committed.tasks[0].object_version, 2);

    // Stale object version is detected in the transaction before any reserve.
    let stale_version_frame = append_frame(
        json!(4),
        "opk-version-conflict-00000001",
        &entry_file(TASK_ID, "j-2", 2),
        Some(1),
    );
    let stale_version_prepared = prepare(&stale_version_frame, &ctx_rev2);
    let stale_version_spec = work_spec(&pid, stale_version_prepared.operation_key());
    assert_eq!(
        refused_error(profile.submit_append_journal(
            stale_version_spec,
            stale_version_prepared,
            budget(4),
        )),
        AtomicError::FencingConflict
    );
    assert_eq!(
        profile.snapshot().expect("snapshot after stale version"),
        committed
    );

    // Wrong fencing epoch is rejected in the same transaction.
    let mut wrong_epoch = entry_file(TASK_ID, "j-3", 2);
    wrong_epoch.fencing_epoch = FencingEpoch::new(2);
    let epoch_frame = append_frame(
        json!(5),
        "opk-epoch-conflict-000000001",
        &wrong_epoch,
        Some(2),
    );
    assert_eq!(
        refused_error(submit_with_ctx(&profile, &pid, &epoch_frame, &ctx_rev2)),
        AtomicError::FencingConflict
    );
    assert_eq!(
        profile.snapshot().expect("snapshot after epoch conflict"),
        committed
    );

    // Missing task is refused without touching budget/state.
    let missing_frame = append_frame(
        json!(6),
        "opk-missing-task-0000000001",
        &entry_file("task-missing", "j-4", 1),
        Some(1),
    );
    assert_eq!(
        refused_error(submit_with_ctx(&profile, &pid, &missing_frame, &ctx_rev2)),
        AtomicError::NotFound
    );
    assert_eq!(
        profile.snapshot().expect("snapshot after missing task"),
        committed
    );

    // Absent receipt yields NOT_FOUND with strictly {receipt_state: absent}.
    let absent_err = match get_receipt_outcome(
        &profile,
        ctx_rev2.clone(),
        7,
        ATOMIC_METHOD_APPEND_JOURNAL,
        "opk-absent-receipt-000001",
        budget(7),
    ) {
        AtomicOutcome::Refused { error, .. } => error,
        other => panic!("expected absent receipt refusal, got {other:?}"),
    };
    assert_eq!(absent_err, AtomicError::ReceiptNotFound);
    let absent_obj: RpcErrorObject = absent_err.port_error().into();
    assert_eq!(absent_obj.code, RpcErrorCode::NOT_FOUND);
    assert_eq!(absent_obj.data, Some(json!({"receipt_state": "absent"})));
    assert!(validate_receipt_error_object(&absent_obj).is_ok());
    assert_eq!(
        profile.snapshot().expect("snapshot after absent lookup"),
        committed
    );

    // Foreign trusted profile context is denied before any lookup/mutation.
    let other_pid = ProfileId::new(format!("{}-foreign", pid.as_str())).unwrap();
    let foreign_ctx = ctx_for(OTHER_OWNER, &other_pid);
    let foreign_prepared = prepare(&frame1, &foreign_ctx);
    let foreign_spec = work_spec(&pid, foreign_prepared.operation_key());
    assert_eq!(
        refused_error(profile.submit_append_journal(foreign_spec, foreign_prepared, budget(8))),
        AtomicError::ProfileMismatch
    );
    assert_eq!(
        profile.snapshot().expect("snapshot after foreign context"),
        committed
    );
    profile.shutdown_drain().expect("shutdown");
}

#[test]
fn authority_revision_is_monotonic_and_revocation_cannot_reopen_same_revision() {
    let (_tmp, db, pid) = create_seeded_db("authority-monotonic", AtomicLimits::default(), false);
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        false,
    )
    .expect("same non-revoked revision is idempotent");
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        true,
    )
    .expect("revocation at current revision is allowed");
    assert!(
        set_authority(
            &mut storage,
            OWNER,
            &pid,
            ATOMIC_METHOD_APPEND_JOURNAL,
            1,
            false,
        )
        .is_err(),
        "revoked authority cannot be reopened at the same revision"
    );
    assert!(set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        0,
        false,
    )
    .is_err());
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        2,
        false,
    )
    .expect("higher revision can reopen");
    assert!(
        set_authority(
            &mut storage,
            OWNER,
            &pid,
            ATOMIC_METHOD_APPEND_JOURNAL,
            1,
            false,
        )
        .is_err(),
        "authority revision cannot decrease"
    );
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        2,
        true,
    )
    .expect("revocation at same revision after reopen is allowed");
    assert!(set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        2,
        false,
    )
    .is_err());
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        3,
        false,
    )
    .expect("new revision reopens");
    storage.close().expect("close");
}

#[test]
fn concurrent_same_key_commits_once() {
    let (_tmp, db, pid) = create_seeded_db("concurrent", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let barrier = Barrier::new(2);
    let outcomes = thread::scope(|scope| {
        let handles: Vec<_> = (1..=2)
            .map(|id| {
                let profile = &profile;
                let pid = &pid;
                let barrier = &barrier;
                scope.spawn(move || {
                    let frame =
                        append_frame(json!(id), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
                    let prepared = prepare(&frame, &trusted_ctx(pid));
                    let spec = work_spec(pid, prepared.operation_key());
                    barrier.wait();
                    profile.submit_append_journal(spec, prepared, budget(1))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("thread join"))
            .collect::<Vec<_>>()
    });
    let mut fresh = 0;
    let mut replayed = 0;
    let mut ack_value = None;
    for outcome in outcomes {
        let (ack, was_replayed) = committed_ack(outcome);
        if was_replayed {
            replayed += 1;
        } else {
            fresh += 1;
        }
        if let Some(ref previous) = ack_value {
            assert_eq!(previous, &ack);
        } else {
            ack_value = Some(ack);
        }
    }
    assert_eq!((fresh, replayed), (1, 1));
    let snap = profile.snapshot().expect("snapshot");
    assert_eq!(snap.journal.len(), 1);
    assert_eq!(snap.receipts.len(), 1);
    assert_eq!(snap.outbox.len(), 1);
    assert_eq!(snap.outbox[0].event_id, "evt:1");
    assert_eq!(snap.remaining_units, 9);
    assert_eq!(snap.tasks[0].object_version, 2);
    profile.shutdown_drain().expect("shutdown");
}

#[test]
fn work_spec_mismatch_and_queue_limit_reject_before_execution() {
    let (_tmp, db, pid) = create_seeded_db("work-spec", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let prepared = prepare(&frame, &trusted_ctx(&pid));
    let wrong_key = OperationKey::new("opk-different-spec-000001").unwrap();
    let wrong_spec = work_spec(&pid, &wrong_key);
    match profile.submit_append_journal(wrong_spec, prepared, budget(1)) {
        AtomicOutcome::Refused {
            error: AtomicError::InvalidParams(_),
            ..
        } => {}
        other => panic!("expected work-spec mismatch refusal, got {other:?}"),
    }
    assert_absent_group(&profile.snapshot().expect("snapshot after mismatch"));
    for class in [WorkClass::Control, WorkClass::Settlement] {
        let prepared = prepare(&frame, &trusted_ctx(&pid));
        let mut spec = work_spec(&pid, prepared.operation_key());
        spec.work_class = class;
        match profile.submit_append_journal(spec, prepared, budget(1)) {
            AtomicOutcome::Refused {
                error: AtomicError::Queue(QueueError::InvalidWorkSpec(_)),
                ..
            } => {}
            other => panic!("expected class substitution refusal for {class:?}, got {other:?}"),
        }
        assert_absent_group(&profile.snapshot().expect("snapshot after class refusal"));
    }
    profile.shutdown_drain().expect("shutdown mismatch");

    let limited_config = WriterConfig {
        max_single_command_bytes: 16,
        ..WriterConfig::default()
    };
    let storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let limited = AtomicProfile::start(storage, AdmissionGate::new(), limited_config)
        .expect("start limited writer");
    let prepared = prepare(&frame, &trusted_ctx(&pid));
    let spec = work_spec(&pid, prepared.operation_key());
    match limited.submit_append_journal(spec, prepared, budget(1)) {
        AtomicOutcome::Refused {
            error: AtomicError::Queue(QueueError::CommandTooLarge),
            ..
        } => {}
        other => panic!("expected pre-admission queue refusal, got {other:?}"),
    }
    assert_absent_group(&limited.snapshot().expect("snapshot after queue limit"));
    limited.shutdown_drain().expect("shutdown limited");
}

#[test]
fn receipt_read_ack_and_cleanup_do_not_use_control_reserve() {
    let (_tmp, db, pid) = create_seeded_db("class-reserve", AtomicLimits::default(), true);
    let tight_control = WriterConfig {
        control_reserve_bytes: ENTRY_OVERHEAD_BYTES,
        per_source_control_max_bytes: ENTRY_OVERHEAD_BYTES,
        ..WriterConfig::default()
    };
    let storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let profile = AtomicProfile::start(storage, AdmissionGate::new(), tight_control)
        .expect("start tight control writer");
    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile, &pid, &frame));
    let snap = profile.snapshot().expect("snapshot");
    let event_id = snap.outbox[0].event_id.clone();
    let receipt = match get_receipt_outcome(
        &profile,
        trusted_ctx(&pid),
        2,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(2),
    ) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("expected receipt read outside control reserve, got {other:?}"),
    };
    assert_eq!(receipt.delivery_state, Some(DeliveryState::NotSent));
    match profile.acknowledge_outbox(trusted_ctx(&pid), event_id) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("expected ack outside control reserve, got {other:?}"),
    }
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 1),
        other => panic!("expected cleanup outside control reserve, got {other:?}"),
    }
    profile.shutdown_drain().expect("shutdown");
}

#[test]
fn budget_space_response_budget_and_insert_failure_rollback() {
    // A) Insufficient synthetic budget: reserve update fails before any state write.
    let (_tmp_a, db_a, pid_a) = create_seeded_db("budget-fail", AtomicLimits::default(), false);
    {
        let mut storage = open_storage(&db_a, &pid_a, OpenMode::OpenExisting);
        set_budget_remaining(&mut storage, 0).expect("zero budget");
        storage.close().expect("close");
    }
    let profile_a = start_profile(&db_a, &pid_a);
    let frame_a = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    assert_eq!(
        refused_error(submit_frame(&profile_a, &pid_a, &frame_a)),
        AtomicError::CapacityLimitExceeded("capacity limit exceeded")
    );
    let snap_a = profile_a.snapshot().expect("snapshot A");
    assert_eq!(snap_a.tasks[0].state, "pending");
    assert_eq!(snap_a.journal.len(), 0);
    assert_eq!(snap_a.receipts.len(), 0);
    assert_eq!(snap_a.outbox.len(), 0);
    assert_eq!(snap_a.remaining_units, 0);
    assert_eq!(snap_a.used_bytes, 0);
    profile_a.shutdown_drain().expect("shutdown A");

    // B) Duplicate journal insert fails after reserve + task state update; all roll back.
    let (_tmp_b, db_b, pid_b) = create_seeded_db("insert-fail", AtomicLimits::default(), true);
    let profile_b = start_profile(&db_b, &pid_b);
    let first = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile_b, &pid_b, &first));
    let before = profile_b.snapshot().expect("snapshot B before");
    let duplicate = append_frame(
        json!(2),
        "opk-duplicate-entry-00000001",
        &entry_file(TASK_ID, "j-1", 2),
        Some(2),
    );
    assert_eq!(
        refused_error(submit_frame(&profile_b, &pid_b, &duplicate)),
        AtomicError::InvalidParams("request rejected")
    );
    assert_eq!(profile_b.snapshot().expect("snapshot B after"), before);
    assert_eq!(before.remaining_units, 9);
    profile_b.shutdown_drain().expect("shutdown B");

    // C) Missing response budget (real frame id plus caller upper bound) fails before COMMIT.
    let (_tmp_c, db_c, pid_c) = create_seeded_db("budget-result", AtomicLimits::default(), false);
    let profile_c = start_profile(&db_c, &pid_c);
    let huge_id = "x".repeat(MAX_FRAME_BYTES);
    assert_eq!(ok_result_byte_budget(Some(&RpcId::String(huge_id))), None);
    let frame_c = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let prepared_c = prepare(&frame_c, &trusted_ctx(&pid_c));
    let spec_c = work_spec(&pid_c, prepared_c.operation_key());
    assert_eq!(
        refused_error(profile_c.submit_append_journal(spec_c, prepared_c, None)),
        AtomicError::CapacityLimitExceeded("capacity limit exceeded")
    );
    let snap_c = profile_c.snapshot().expect("snapshot C");
    assert_eq!(snap_c.tasks[0].object_version, 1);
    assert_eq!(snap_c.journal.len(), 0);
    assert_eq!(snap_c.receipts.len(), 0);
    assert_eq!(snap_c.outbox.len(), 0);
    assert_eq!(snap_c.remaining_units, 10);
    assert_eq!(snap_c.used_bytes, 0);
    profile_c.shutdown_drain().expect("shutdown C");

    // D) Logical profile volume limit leaves completion reserve untouched; cleanup completes.
    let limits = AtomicLimits {
        max_logical_bytes: 5 * 1024,
        completion_reserve_logical_bytes: 1024,
        max_journal_entries_per_task: 10,
        append_reserve_units: 1,
        initial_budget_units: 10,
    };
    let allowed = limits.max_logical_bytes - limits.completion_reserve_logical_bytes;
    let (_tmp_d, db_d, pid_d) = create_seeded_db("space", limits, true);
    let profile_d = start_profile(&db_d, &pid_d);
    let small = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile_d, &pid_d, &small));
    let snap_d1 = profile_d.snapshot().expect("snapshot D1");
    assert!(snap_d1.used_bytes <= allowed);
    let mut large_entry = entry_file(TASK_ID, "j-2", 2);
    // Without the removed atomic_journal body copy, 4096 summary bytes still exceed the
    // 4096-byte logical allowance once the canonical payload, response and event are charged.
    large_entry.summary = "x".repeat(4096);
    let large = append_frame(
        json!(2),
        "opk-space-limit-000000000001",
        &large_entry,
        Some(2),
    );
    assert_eq!(
        refused_error(submit_frame(&profile_d, &pid_d, &large)),
        AtomicError::CapacityLimitExceeded("capacity limit exceeded")
    );
    assert_eq!(profile_d.snapshot().expect("snapshot D2"), snap_d1);
    let event_id = snap_d1.outbox[0].event_id.clone();
    match profile_d.acknowledge_outbox(trusted_ctx(&pid_d), event_id) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("acknowledge failed: {other:?}"),
    }
    match profile_d.cleanup_confirmed_outbox(trusted_ctx(&pid_d), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 1),
        other => panic!("cleanup failed: {other:?}"),
    }
    let snap_d3 = profile_d.snapshot().expect("snapshot D3");
    assert!(snap_d3.used_bytes < snap_d1.used_bytes);
    assert!(snap_d3.used_bytes <= allowed);
    assert_eq!(snap_d3.receipts.len(), 1);
    assert_eq!(
        snap_d3.receipts[0].delivery_state,
        Some(DeliveryState::Acked)
    );
    profile_d.shutdown_drain().expect("shutdown D");
}

#[test]
fn ack_cleanup_stable_event_order_and_dedup_survival() {
    let (_tmp, db, pid) = create_seeded_db("cleanup", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let first = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let second = append_frame(
        json!(2),
        "opk-second-event-000000000001",
        &entry_file(TASK_ID, "j-2", 2),
        Some(2),
    );
    committed_ack(submit_frame(&profile, &pid, &first));
    committed_ack(submit_frame(&profile, &pid, &second));
    let snap2 = profile.snapshot().expect("snapshot 2");
    assert_eq!(snap2.outbox.len(), 2);
    assert_eq!(snap2.outbox[0].event_seq, 1);
    assert_eq!(snap2.outbox[0].event_id, "evt:1");
    assert_eq!(snap2.outbox[1].event_seq, 2);
    assert_eq!(snap2.outbox[1].event_id, "evt:2");
    assert_eq!(snap2.next_event_seq, 3);
    assert_eq!(snap2.remaining_units, 8);

    let event1 = snap2.outbox[0].event_id.clone();
    match profile.acknowledge_outbox(trusted_ctx(&pid), event1) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("ack failed: {other:?}"),
    }
    let snap_acked = profile.snapshot().expect("snapshot acked");
    assert_eq!(snap_acked.outbox[0].delivery_state, DeliveryState::Acked);
    assert_eq!(snap_acked.outbox[1].delivery_state, DeliveryState::NotSent);
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 1),
        other => panic!("cleanup failed: {other:?}"),
    }
    let snap_clean = profile.snapshot().expect("snapshot clean");
    assert_eq!(snap_clean.outbox.len(), 1);
    assert_eq!(snap_clean.outbox[0].event_seq, 2);
    assert_eq!(snap_clean.outbox[0].delivery_state, DeliveryState::NotSent);
    assert_eq!(snap_clean.receipts.len(), 2);
    assert_eq!(
        snap_clean.receipts[0].delivery_state,
        Some(DeliveryState::Acked)
    );
    assert_eq!(
        snap_clean.receipts[0].outbox_event_id.as_deref(),
        Some("evt:1")
    );
    assert!(snap_clean.used_bytes < snap_acked.used_bytes);
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 0),
        other => panic!("second cleanup failed: {other:?}"),
    }
    // Replay after cleanup returns the stored ack and creates no new event/journal row.
    let replay = append_frame(json!(3), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let (ack1, replayed) = committed_ack(submit_frame(&profile, &pid, &replay));
    assert!(replayed);
    assert_eq!(ack1.step_index, 1);
    assert_eq!(
        profile.snapshot().expect("snapshot after replay"),
        snap_clean
    );
    // Duplicate acknowledgement after cleanup remains idempotent via receipt linkage.
    match profile.acknowledge_outbox(trusted_ctx(&pid), "evt:1".to_owned()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("duplicate ack after cleanup failed: {other:?}"),
    }
    let receipt = match get_receipt_outcome(
        &profile,
        trusted_ctx(&pid),
        4,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(4),
    ) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("receipt failed: {other:?}"),
    };
    assert_eq!(receipt.delivery_state, Some(DeliveryState::Acked));
    assert_eq!(receipt.result, Some(serde_json::to_value(&ack1).unwrap()));

    // New event sequence continues monotonically after cleanup/restart (never reuses seq 1).
    let third = append_frame(
        json!(5),
        "opk-third-event-0000000000001",
        &entry_file(TASK_ID, "j-3", 3),
        Some(3),
    );
    let (ack3, replayed3) = committed_ack(submit_frame(&profile, &pid, &third));
    assert!(!replayed3);
    assert_eq!(ack3.step_index, 3);
    let snap3 = profile.snapshot().expect("snapshot 3");
    assert_eq!(snap3.outbox.len(), 2);
    assert_eq!(snap3.outbox[0].event_seq, 2);
    assert_eq!(snap3.outbox[1].event_seq, 3);
    assert_eq!(snap3.outbox[1].event_id, "evt:3");
    assert_eq!(snap3.next_event_seq, 4);
    assert_eq!(snap3.journal.len(), 3);
    assert_eq!(
        snap3
            .journal
            .iter()
            .map(|row| row.chain_seq)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    profile.shutdown_drain().expect("shutdown");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    storage.verify_integrity().expect("integrity");
    assert_eq!(
        snapshot_profile(&mut storage).expect("persisted snapshot"),
        snap3
    );
    let (index_count, outbox_ddl) = storage
        .with_transaction(|tx| {
            let index_row = tx.query_row(
                "SELECT COUNT(*) FROM sqlite_schema
                 WHERE type = 'index' AND tbl_name = 'atomic_outbox';",
                &[],
            )?;
            let table_row = tx.query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'table' AND name = 'atomic_outbox';",
                &[],
            )?;
            Ok((index_row.get_i64(0)?, table_row.get_text(0)?.to_owned()))
        })
        .expect("index query");
    assert_eq!(index_count, 2);
    assert!(outbox_ddl.contains("delivery_state") && outbox_ddl.contains("event_seq"));
    assert!(outbox_ddl.to_ascii_uppercase().contains("UNIQUE"));
    let journal_ddl = storage
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'table' AND name = 'atomic_journal';",
                &[],
            )?;
            Ok(row.get_text(0)?.to_owned())
        })
        .expect("journal schema query");
    assert!(!journal_ddl.contains("entry_json"));
    assert!(!journal_ddl.contains("summary"));
    storage.close().expect("close");
}

#[test]
fn ack_and_cleanup_require_owner_scope_and_current_authority() {
    let (_tmp, db, pid) = create_seeded_db("owner-scope", AtomicLimits::default(), true);
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        set_authority(
            &mut storage,
            OTHER_OWNER,
            &pid,
            ATOMIC_METHOD_APPEND_JOURNAL,
            1,
            false,
        )
        .expect("seed other owner authority");
        storage.close().expect("close seeded authority");
    }
    let profile = start_profile(&db, &pid);
    let first = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let second = append_frame(
        json!(2),
        "opk-other-owner-event-00001",
        &entry_file(TASK_ID, "j-2", 2),
        Some(2),
    );
    committed_ack(submit_frame(&profile, &pid, &first));
    committed_ack(submit_frame(&profile, &pid, &second));
    let snap_initial = profile.snapshot().expect("snapshot initial");
    assert_eq!(snap_initial.outbox.len(), 2);
    let other_ctx = ctx_for(OTHER_OWNER, &pid);
    let foreign_append = append_frame(
        json!(3),
        "opk-other-owner-task-00001",
        &entry_file(TASK_ID, "j-foreign", 3),
        Some(3),
    );
    assert_eq!(
        refused_error(submit_with_ctx(&profile, &pid, &foreign_append, &other_ctx)),
        AtomicError::NotFound
    );
    assert_eq!(
        profile
            .snapshot()
            .expect("snapshot after foreign owner append"),
        snap_initial
    );

    match profile.acknowledge_outbox(other_ctx.clone(), "evt:1".to_owned()) {
        AtomicOutcome::Refused {
            error: AtomicError::NotFound,
            ..
        } => {}
        other => panic!("foreign owner ack must be refused as not found, got {other:?}"),
    }
    match profile.cleanup_confirmed_outbox(other_ctx.clone(), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 0),
        other => panic!("foreign owner cleanup must not report our events: {other:?}"),
    }
    assert_eq!(
        profile.snapshot().expect("snapshot after foreign attempts"),
        snap_initial
    );

    match profile.acknowledge_outbox(trusted_ctx(&pid), "evt:1".to_owned()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("owner ack failed: {other:?}"),
    }
    let snap_acked = profile.snapshot().expect("snapshot acked");
    assert_eq!(snap_acked.outbox[0].delivery_state, DeliveryState::Acked);
    assert_eq!(snap_acked.outbox[1].delivery_state, DeliveryState::NotSent);
    match profile.acknowledge_outbox(other_ctx.clone(), "evt:1".to_owned()) {
        AtomicOutcome::Refused {
            error: AtomicError::NotFound,
            ..
        } => {}
        other => panic!("foreign owner duplicate ack must not be idempotent success: {other:?}"),
    }
    match profile.cleanup_confirmed_outbox(other_ctx, 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 0),
        other => panic!("foreign owner cleanup must not delete our acked event: {other:?}"),
    }
    assert_eq!(
        profile.snapshot().expect("snapshot after foreign cleanup"),
        snap_acked
    );
    profile.shutdown_drain().expect("shutdown");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        true,
    )
    .expect("revoke owner authority");
    storage.close().expect("close revoked");
    let revoked = start_profile(&db, &pid);
    match revoked.acknowledge_outbox(trusted_ctx(&pid), "evt:2".to_owned()) {
        AtomicOutcome::Refused {
            error: AtomicError::PolicyDenied,
            ..
        } => {}
        other => panic!("revoked owner ack must be policy denied, got {other:?}"),
    }
    match revoked.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Refused {
            error: AtomicError::PolicyDenied,
            ..
        } => {}
        other => panic!("revoked owner cleanup must be policy denied, got {other:?}"),
    }
    assert_eq!(
        revoked
            .snapshot()
            .expect("snapshot after revoked outbox ops"),
        snap_acked
    );
    revoked.shutdown_drain().expect("shutdown revoked");
}

#[test]
fn event_ids_are_short_stable_and_continue_after_restart() {
    let (_tmp, db, pid) = create_seeded_db("event-id", AtomicLimits::default(), true);
    let long_task = "t".repeat(256);
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        seed_task_state(
            &mut storage,
            OWNER,
            &TaskSeed::new(TaskId::new(&long_task).expect("long task id"), 1, true),
        )
        .expect("seed long task");
        storage.close().expect("close seeded long task");
    }
    let profile = start_profile(&db, &pid);
    let first = append_frame(
        json!(1),
        "opk-long-task-id-00000000001",
        &entry_file(&long_task, "j-long-1", 1),
        Some(1),
    );
    let (ack1, replayed1) = committed_ack(submit_frame(&profile, &pid, &first));
    assert!(!replayed1);
    assert_eq!(ack1.task_id.as_str().len(), 256);
    let snap1 = profile.snapshot().expect("snapshot 1");
    assert_eq!(snap1.outbox.len(), 1);
    assert_eq!(snap1.outbox[0].event_seq, 1);
    assert_eq!(snap1.outbox[0].event_id, "evt:1");
    assert!(snap1.outbox[0].event_id.len() <= 256);
    match profile.acknowledge_outbox(trusted_ctx(&pid), "evt:1".to_owned()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("ack of short event id failed: {other:?}"),
    }
    profile.shutdown_drain().expect("shutdown first");

    let reopened = start_profile(&db, &pid);
    let second = append_frame(
        json!(2),
        "opk-long-task-id-00000000002",
        &entry_file(&long_task, "j-long-2", 2),
        Some(2),
    );
    let (ack2, replayed2) = committed_ack(submit_frame(&reopened, &pid, &second));
    assert!(!replayed2);
    assert_eq!(ack2.step_index, 2);
    let snap2 = reopened.snapshot().expect("snapshot after restart");
    assert_eq!(snap2.outbox.len(), 2);
    assert_eq!(snap2.outbox[0].event_seq, 1);
    assert_eq!(snap2.outbox[0].event_id, "evt:1");
    assert_eq!(snap2.outbox[0].delivery_state, DeliveryState::Acked);
    assert_eq!(snap2.outbox[1].event_seq, 2);
    assert_eq!(snap2.outbox[1].event_id, "evt:2");
    assert_eq!(snap2.outbox[1].delivery_state, DeliveryState::NotSent);
    assert_eq!(snap2.next_event_seq, 3);
    match reopened.acknowledge_outbox(trusted_ctx(&pid), "evt:2".to_owned()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("ack of next post-restart event failed: {other:?}"),
    }
    reopened.shutdown_drain().expect("shutdown reopened");
}

#[test]
fn migration_preserves_intact_state_and_refuses_incomplete_schema() {
    let tmp = TempDirGuard::new("migrate-preserve");
    let db = tmp.join("atomic.db");
    let pid = ProfileId::new("prof-atomic-migrate").expect("profile id");
    let limits = AtomicLimits {
        max_logical_bytes: 128 * 1024,
        completion_reserve_logical_bytes: 16 * 1024,
        max_journal_entries_per_task: 100,
        append_reserve_units: 2,
        initial_budget_units: 10,
    };
    let mut storage = open_storage(&db, &pid, OpenMode::CreateNew);
    migrate(&mut storage, limits).expect("migrate completely absent module");
    let fresh = snapshot_profile(&mut storage).expect("fresh snapshot");
    assert_eq!(fresh.tasks.len(), 0);
    assert_eq!(fresh.remaining_units, 10);
    assert_eq!(fresh.used_bytes, 0);
    assert_eq!(fresh.next_event_seq, 1);
    seed_task_state(
        &mut storage,
        OWNER,
        &TaskSeed::new(TaskId::new(TASK_ID).expect("task id"), 1, true),
    )
    .expect("seed task");
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        false,
    )
    .expect("seed authority");
    storage.close().expect("close fresh");

    let profile = start_profile(&db, &pid);
    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile, &pid, &frame));
    profile.shutdown_drain().expect("shutdown");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let before_snapshot = snapshot_profile(&mut storage).expect("snapshot before migrate");
    let before_meta = atomic_meta_state(&mut storage).expect("meta before repeat migrate");
    assert_eq!(
        before_meta,
        (128 * 1024, 16 * 1024, 100, 2, before_meta.4, 2)
    );
    assert!(before_meta.4 > 0);
    assert_eq!(
        atomic_budget_remaining(&mut storage).expect("budget before"),
        8
    );
    let changed = AtomicLimits {
        max_logical_bytes: 64 * 1024,
        completion_reserve_logical_bytes: 0,
        max_journal_entries_per_task: 2,
        append_reserve_units: 9,
        initial_budget_units: 777,
    };
    migrate(&mut storage, changed).expect("repeat migrate intact database");
    assert_eq!(
        atomic_meta_state(&mut storage).expect("meta after"),
        before_meta
    );
    assert_eq!(
        atomic_budget_remaining(&mut storage).expect("budget after"),
        8
    );
    assert_eq!(
        snapshot_profile(&mut storage).expect("snapshot after"),
        before_snapshot
    );
    storage.close().expect("close intact");

    // Missing table: refuse and leave every existing value untouched.
    let (_tmp_drop, db, pid) =
        create_seeded_db("migrate-drop-table", AtomicLimits::default(), true);
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        set_budget_remaining(&mut storage, 3).expect("budget sentinel");
        storage
            .with_transaction(|tx| {
                tx.execute("DROP TABLE atomic_outbox;", &[])?;
                Ok(())
            })
            .expect("drop atomic_outbox");
        storage.close().expect("close dropped");
    }
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let before_meta = atomic_meta_state(&mut storage).expect("meta before dropped-table migrate");
    let before_budget =
        atomic_budget_remaining(&mut storage).expect("budget before dropped-table migrate");
    assert!(migrate(
        &mut storage,
        AtomicLimits {
            initial_budget_units: 999,
            ..AtomicLimits::default()
        }
    )
    .is_err());
    assert_eq!(
        atomic_meta_state(&mut storage).expect("meta after"),
        before_meta
    );
    assert_eq!(
        atomic_budget_remaining(&mut storage).expect("budget after"),
        before_budget
    );
    let outbox_tables = storage
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT COUNT(*) FROM sqlite_schema
                 WHERE type = 'table' AND name = 'atomic_outbox';",
                &[],
            )?;
            row.get_i64(0)
        })
        .expect("count dropped table");
    assert_eq!(outbox_tables, 0, "refused migrate must not recreate tables");
    storage.close().expect("close after dropped-table migrate");

    // Missing metadata row: refuse without restoring defaults or resetting budget.
    let (_tmp_meta, db, pid) =
        create_seeded_db("migrate-missing-meta", AtomicLimits::default(), true);
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        set_budget_remaining(&mut storage, 3).expect("budget sentinel");
        storage
            .with_transaction(|tx| {
                tx.execute("DELETE FROM _guanxi_atomic_meta;", &[])?;
                Ok(())
            })
            .expect("delete meta row");
        storage.close().expect("close missing-meta");
    }
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    assert!(migrate(
        &mut storage,
        AtomicLimits {
            initial_budget_units: 999,
            ..AtomicLimits::default()
        }
    )
    .is_err());
    let (meta_rows, remaining) = storage
        .with_transaction(|tx| {
            let meta = tx.query_row("SELECT COUNT(*) FROM _guanxi_atomic_meta;", &[])?;
            let budget = tx.query_row(
                "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                &[],
            )?;
            Ok((meta.get_i64(0)?, budget.get_i64(0)?))
        })
        .expect("inspect missing-meta state");
    assert_eq!(meta_rows, 0, "refused migrate must not restore metadata");
    assert_eq!(remaining, 3, "refused migrate must not reset budget");
    storage.close().expect("close missing-meta check");
    let start_storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    assert!(
        AtomicProfile::start(start_storage, AdmissionGate::new(), WriterConfig::default()).is_err(),
        "start must refuse a database with missing atomic metadata"
    );

    // Missing budget row: refuse without resetting used volume/sequence or recreating budget.
    let (_tmp_budget, db, pid) =
        create_seeded_db("migrate-missing-budget", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile, &pid, &frame));
    profile.shutdown_drain().expect("shutdown budget case");
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let before_meta = atomic_meta_state(&mut storage).expect("meta before missing budget");
    assert!(before_meta.4 > 0);
    assert_eq!(before_meta.5, 2);
    storage
        .with_transaction(|tx| {
            tx.execute("DELETE FROM atomic_budget;", &[])?;
            Ok(())
        })
        .expect("delete budget row");
    assert!(migrate(
        &mut storage,
        AtomicLimits {
            initial_budget_units: 777,
            ..AtomicLimits::default()
        }
    )
    .is_err());
    assert_eq!(
        atomic_meta_state(&mut storage).expect("meta after missing budget"),
        before_meta
    );
    let budget_rows = storage
        .with_transaction(|tx| {
            let row = tx.query_row("SELECT COUNT(*) FROM atomic_budget;", &[])?;
            row.get_i64(0)
        })
        .expect("count budget rows");
    assert_eq!(budget_rows, 0, "refused migrate must not recreate budget");
    storage.close().expect("close missing-budget check");
    let start_storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    assert!(
        AtomicProfile::start(start_storage, AdmissionGate::new(), WriterConfig::default()).is_err(),
        "start must refuse a database with missing atomic budget"
    );
}

#[test]
fn foreign_method_receipt_and_foreign_topic_outbox_are_isolated() {
    let (_tmp, db, pid) = create_seeded_db("foreign-isolation", AtomicLimits::default(), true);
    let foreign_method = "task.foreign";
    let foreign_op = "opk-foreign-module-000001";
    let foreign_acked_op = "opk-foreign-cleaned-00001";
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        set_authority(&mut storage, OWNER, &pid, foreign_method, 1, false)
            .expect("seed foreign method authority");
        storage
            .with_transaction(|tx| {
                let owner = SqlValue::Text(OWNER.to_owned());
                let profile = SqlValue::Text(pid.as_str().to_owned());
                for (seq, event_id, state) in [
                    (100_i64, "evt:foreign-1", "not_sent"),
                    (101_i64, "evt:foreign-2", "acked"),
                ] {
                    tx.execute(
                        "INSERT INTO atomic_outbox (
                            event_seq, event_id, owner_id, profile_id, topic,
                            payload_json, payload_bytes, delivery_state
                         ) VALUES (?1, ?2, ?3, ?4, 'task.foreign.events', '{}', 2, ?5);",
                        &[
                            SqlValue::Integer(seq),
                            SqlValue::Text(event_id.to_owned()),
                            owner.clone(),
                            profile.clone(),
                            SqlValue::Text(state.to_owned()),
                        ],
                    )?;
                }
                for (operation_key, delivery_state, event_id) in [
                    (foreign_op, "not_sent", "evt:foreign-1"),
                    (foreign_acked_op, "acked", "evt:foreign-2"),
                    ("opk-foreign-cleaned-00002", "acked", "evt:foreign-acked"),
                ] {
                    tx.execute(
                        "INSERT INTO atomic_receipts (
                            owner_id, profile_id, method, operation_key,
                            params_schema_version, canonical_payload, canonical_payload_len,
                            result_json, receipt_state, delivery_state, outbox_event_id
                         ) VALUES (?1, ?2, 'task.foreign', ?3, 1, ?4, 1, '{}', 'committed',
                                   ?5, ?6);",
                        &[
                            owner.clone(),
                            profile.clone(),
                            SqlValue::Text(operation_key.to_owned()),
                            SqlValue::Blob(vec![1]),
                            SqlValue::Text(delivery_state.to_owned()),
                            SqlValue::Text(event_id.to_owned()),
                        ],
                    )?;
                }
                Ok(())
            })
            .expect("seed foreign module rows");
        storage.close().expect("close foreign seed");
    }

    let profile = start_profile(&db, &pid);
    let baseline = profile.snapshot().expect("baseline snapshot");
    let denied_receipt = match get_receipt_outcome(
        &profile,
        trusted_ctx(&pid),
        2,
        foreign_method,
        foreign_op,
        budget(2),
    ) {
        AtomicOutcome::Refused { error, .. } => error,
        other => panic!("foreign method receipt must be refused, got {other:?}"),
    };
    assert!(matches!(denied_receipt, AtomicError::InvalidParams(_)));
    assert_eq!(
        profile.snapshot().expect("snapshot after foreign receipt"),
        baseline
    );

    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile, &pid, &frame));
    let after_append = profile.snapshot().expect("snapshot after append");
    for event_id in ["evt:foreign-1", "evt:foreign-acked"] {
        match profile.acknowledge_outbox(trusted_ctx(&pid), event_id.to_owned()) {
            AtomicOutcome::Refused {
                error: AtomicError::NotFound,
                ..
            } => {}
            other => panic!("foreign event {event_id} ack must be refused, got {other:?}"),
        }
        assert_eq!(
            profile.snapshot().expect("snapshot after foreign ack"),
            after_append
        );
    }
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 0),
        other => panic!("cleanup must ignore foreign acked event: {other:?}"),
    }
    assert_eq!(
        profile.snapshot().expect("snapshot after foreign cleanup"),
        after_append
    );
    match profile.acknowledge_outbox(trusted_ctx(&pid), "evt:1".to_owned()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("own ack failed: {other:?}"),
    }
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 1),
        other => panic!("own cleanup failed: {other:?}"),
    }
    let cleaned = profile.snapshot().expect("snapshot after own cleanup");
    assert!(!cleaned.outbox.iter().any(|event| event.event_id == "evt:1"));
    assert!(cleaned
        .outbox
        .iter()
        .any(|event| event.event_id == "evt:foreign-1"
            && event.delivery_state == DeliveryState::NotSent));
    assert!(cleaned
        .outbox
        .iter()
        .any(|event| event.event_id == "evt:foreign-2"
            && event.delivery_state == DeliveryState::Acked));
    let foreign_receipts: Vec<_> = cleaned
        .receipts
        .iter()
        .filter(|receipt| receipt.method == foreign_method)
        .collect();
    assert_eq!(foreign_receipts.len(), 3);
    assert!(foreign_receipts.iter().any(|receipt| {
        receipt.operation_key.as_str() == foreign_op
            && receipt.delivery_state == Some(DeliveryState::NotSent)
    }));
    assert!(foreign_receipts.iter().any(|receipt| {
        receipt.operation_key.as_str() == foreign_acked_op
            && receipt.delivery_state == Some(DeliveryState::Acked)
    }));
    profile.shutdown_drain().expect("shutdown");
}

#[test]
fn dispatcher_stage_metadata_from_same_frame_with_test_executor() {
    let (_tmp, db, pid) = create_seeded_db("dispatcher", AtomicLimits::default(), true);
    let profile = Arc::new(start_profile(&db, &pid));
    let executor = AtomicTestExecutor {
        profile: Arc::clone(&profile),
        staged: Mutex::new(None),
    };
    let marker_summary = "SYNTH_ATOMIC_SUMMARY_CANARY";
    let mut journal_entry = entry_file(TASK_ID, "j-1", 1);
    journal_entry.summary = marker_summary.to_owned();
    let frame = append_frame(json!(42), OP_KEY, &journal_entry, Some(1));
    let (response, response_bytes) = stage_and_dispatch(&executor, &pid, &frame);
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 42);
    assert_eq!(response["result"]["task_id"], TASK_ID);
    assert_eq!(response["result"]["step_index"], 1);
    assert_eq!(response["result"]["fencing_epoch"], 1);
    assert!(!String::from_utf8_lossy(&response_bytes).contains(marker_summary));
    assert!(!String::from_utf8_lossy(&response_bytes).contains(OP_KEY));

    let snap = profile.snapshot().expect("snapshot");
    assert_eq!(snap.journal.len(), 1);
    assert_eq!(snap.receipts.len(), 1);
    assert_eq!(snap.outbox.len(), 1);
    assert!(!snap.outbox[0].payload_json.contains(marker_summary));
    assert!(!format!("{snap:?}").contains(marker_summary));
    assert!(snap.receipts[0].canonical_payload_len > 0);

    // New id on the same raw params replays through the same dispatcher/test executor.
    let replay_frame = append_frame(json!(43), OP_KEY, &journal_entry, Some(1));
    let (replay_response, _) = stage_and_dispatch(&executor, &pid, &replay_frame);
    assert_eq!(replay_response["id"], 43);
    assert_eq!(replay_response["result"], response["result"]);
    assert_eq!(profile.snapshot().expect("snapshot replay"), snap);

    // Missing staged same-frame metadata is rejected before execution.
    let un_staged = append_frame(json!(44), OP_KEY, &journal_entry, Some(1));
    let out = dispatch_frame_encoded(&executor, un_staged.as_bytes());
    let value: Value = serde_json::from_slice(&out.frame.expect("error frame")).unwrap();
    assert_eq!(value["error"]["code"], RpcErrorCode::INVALID_REQUEST.code());

    drop(executor);
    let profile = match Arc::try_unwrap(profile) {
        Ok(profile) => profile,
        Err(_) => panic!("test profile still referenced"),
    };
    profile.shutdown_drain().expect("shutdown dispatcher");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    storage
        .with_transaction(|tx| {
            let table = tx.query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'table' AND name = 'atomic_journal';",
                &[],
            )?;
            let ddl = table.get_text(0)?;
            assert!(!ddl.contains("entry_json"));
            assert!(!ddl.contains("summary"));
            assert!(!ddl.contains(marker_summary));
            let count = tx.query_row(
                "SELECT COUNT(*) FROM atomic_journal WHERE entry_id = 'j-1';",
                &[],
            )?;
            assert_eq!(count.get_i64(0)?, 1);
            let row = tx.query_row(
                "SELECT * FROM atomic_journal WHERE entry_id = 'j-1' LIMIT 1;",
                &[],
            )?;
            assert_eq!(row.len(), 4);
            Ok(())
        })
        .expect("journal data check");
    storage.close().expect("close journal check");
}

#[test]
fn fixture_wire_replay_expected_task_version() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../fixtures/golden/v0_9_rpc.json"))
            .expect("rpc golden fixture");
    let cases = fixture["cases"].as_array().expect("rpc cases");
    let payload = cases
        .iter()
        .find(|case| case["name"] == "idempotent_rpc_request_task_append_journal")
        .map(|case| case["payload"].clone())
        .expect("append journal fixture case");
    let original: IdempotentRpcRequest =
        serde_json::from_value(payload.clone()).expect("original fixture request");
    assert!(original.validate().is_ok());

    let (_tmp, db, pid) = create_seeded_db("fixture-wire", AtomicLimits::default(), true);
    let ctx = trusted_ctx(&pid);
    let profile = Arc::new(start_profile(&db, &pid));
    let baseline = profile.snapshot().expect("baseline snapshot");
    let fixture_frame = serde_json::to_string(&original).expect("fixture frame");
    assert!(prepare_append_journal_frame(fixture_frame.as_bytes(), ctx.clone()).is_err());
    assert_eq!(
        profile.snapshot().expect("snapshot after fixture refusal"),
        baseline
    );

    let mut raw_payload = payload;
    raw_payload["params"]["task_id"] = json!(TASK_ID);
    raw_payload["params"]["expected_task_version"] = json!(1);
    let synthetic_bytes = serde_json::to_string(&raw_payload)
        .expect("synthetic frame")
        .into_bytes();
    let request: IdempotentRpcRequest = serde_json::from_value(raw_payload).expect("request");
    assert!(request.validate().is_ok());
    let prepared =
        prepare_append_journal_frame(&synthetic_bytes, ctx).expect("prepare synthetic frame");
    let operation_key = request
        .operation_key
        .as_ref()
        .expect("operation key")
        .as_str()
        .to_owned();
    let canonical = canonicalize_replay_request_payload(
        &request.method,
        request
            .params_schema_version
            .expect("fixture schema version"),
        request.params.as_ref().expect("fixture params"),
    )
    .expect("canonical payload");
    assert!(prepared.canonical_payload.as_slice() == canonical.as_bytes());

    let executor = AtomicTestExecutor {
        profile: Arc::clone(&profile),
        staged: Mutex::new(None),
    };
    let (response, _) = stage_and_dispatch_bytes(&executor, &pid, &synthetic_bytes);
    assert_eq!(response["id"], 31);
    assert_eq!(response["result"]["task_id"], TASK_ID);
    assert_eq!(response["result"]["step_index"], 1);
    drop(executor);
    let profile = Arc::try_unwrap(profile).unwrap_or_else(|_| panic!("profile still referenced"));
    profile.shutdown_drain().expect("shutdown fixture wire");

    let (committed, stored_canonical) = {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        storage
            .verify_integrity()
            .expect("integrity after fixture wire");
        let snapshot = snapshot_profile(&mut storage).expect("persisted snapshot");
        assert_eq!(snapshot.journal.len(), 1);
        assert!(snapshot.receipts.len() == 1 && snapshot.outbox.len() == 1);
        let stored = storage
            .with_transaction(|tx| {
                let row = tx.query_row(
                    "SELECT canonical_payload FROM atomic_receipts
                     WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
                    &[
                        SqlValue::Text(OWNER.to_owned()),
                        SqlValue::Text(pid.as_str().to_owned()),
                        SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                        SqlValue::Text(operation_key.clone()),
                    ],
                )?;
                match row.get(0) {
                    Some(SqlValue::Blob(bytes)) => Ok(bytes.clone()),
                    _ => Err(StorageError::TransactionFailed(
                        "missing stored canonical payload".to_owned(),
                    )),
                }
            })
            .expect("stored canonical payload");
        storage.close().expect("close fixture wire");
        (snapshot, stored)
    };
    assert!(stored_canonical.as_slice() == canonical.as_bytes());

    let reopened = Arc::new(start_profile(&db, &pid));
    let receipt = match get_receipt_outcome(
        &reopened,
        trusted_ctx(&pid),
        32,
        ATOMIC_METHOD_APPEND_JOURNAL,
        &operation_key,
        budget(32),
    ) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("expected receipt after reopen, got {other:?}"),
    };
    assert_eq!(receipt.receipt_state, OperationReceiptState::Committed);
    assert!(receipt.replayed);
    assert_eq!(receipt.result, Some(response["result"].clone()));

    // Restore the saved envelope from raw bytes and change only the RPC id.
    let mut replay_request: IdempotentRpcRequest =
        serde_json::from_slice(&synthetic_bytes).expect("restore saved request envelope");
    replay_request.id = RpcRequestId::Value(RpcId::Number(33));
    let replay_frame = serde_json::to_string(&replay_request).expect("replay frame");
    let replay_prepared = prepare_append_journal_frame(replay_frame.as_bytes(), trusted_ctx(&pid))
        .expect("prepare replay frame");
    assert!(replay_prepared.canonical_payload.as_slice() == canonical.as_bytes());
    let executor2 = AtomicTestExecutor {
        profile: Arc::clone(&reopened),
        staged: Mutex::new(None),
    };
    let (replay_response, _) = stage_and_dispatch(&executor2, &pid, &replay_frame);
    assert_eq!(replay_response["id"], 33);
    assert_eq!(replay_response["result"], response["result"]);
    assert_eq!(
        reopened.snapshot().expect("snapshot after replay"),
        committed
    );

    let mut conflict_request: IdempotentRpcRequest =
        serde_json::from_slice(&synthetic_bytes).expect("restore conflict request envelope");
    conflict_request.id = RpcRequestId::Value(RpcId::Number(34));
    conflict_request.params.as_mut().expect("fixture params")["expected_task_version"] = json!(2);
    let conflict_frame = serde_json::to_string(&conflict_request).expect("conflict frame");
    let (conflict_response, _) = stage_and_dispatch(&executor2, &pid, &conflict_frame);
    assert_eq!(conflict_response["id"], 34);
    assert_eq!(
        conflict_response["error"]["code"],
        RpcErrorCode::IDEMPOTENCY_CONFLICT.code()
    );
    assert_eq!(
        reopened.snapshot().expect("snapshot after conflict"),
        committed
    );

    drop(executor2);
    let reopened =
        Arc::try_unwrap(reopened).unwrap_or_else(|_| panic!("reopened profile still referenced"));
    reopened.shutdown_drain().expect("shutdown reopened");
}

#[tokio::test]
async fn broken_local_channel_after_commit_replays_saved_receipt() {
    let (_tmp, db, pid) = create_seeded_db("local-pair", AtomicLimits::default(), true);
    let profile = Arc::new(start_profile(&db, &pid));
    let executor = AtomicTestExecutor {
        profile: Arc::clone(&profile),
        staged: Mutex::new(None),
    };
    let request_bytes =
        append_frame(json!(10), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1)).into_bytes();
    // Local pair: client (`local_reader`) sends the request and server (`local_writer`) replies.
    #[cfg(unix)]
    let (mut local_writer, mut local_reader) =
        tokio::net::UnixStream::pair().expect("unix stream pair");
    #[cfg(not(unix))]
    let (mut local_writer, mut local_reader) = duplex(request_bytes.len() + 64);
    local_reader
        .write_all(&request_bytes)
        .await
        .expect("send request frame");
    let mut received = vec![0u8; request_bytes.len()];
    local_writer
        .read_exact(&mut received)
        .await
        .expect("read request frame");
    assert_eq!(received, request_bytes);
    let (response, response_bytes) = stage_and_dispatch_bytes(&executor, &pid, &received);
    assert_eq!(response["result"]["task_id"], TASK_ID);
    assert!(!response_bytes.is_empty());
    // Model a completely torn-down local channel after COMMIT and before sending the reply:
    // confirm no reply bytes were queued, close the client side, and shut down the server
    // write half so the non-empty reply write fails deterministically (this test checks
    // post-COMMIT reply loss, not OS peer-shutdown propagation).
    #[cfg(unix)]
    {
        let mut pending = [0u8; 1];
        let pending_read = local_reader.try_read(&mut pending);
        assert!(
            matches!(pending_read, Err(err) if err.kind() == std::io::ErrorKind::WouldBlock),
            "expected no pending server bytes before channel teardown"
        );
        let std_reader: std::os::unix::net::UnixStream = local_reader
            .into_std()
            .expect("convert client unix stream to std");
        std_reader
            .shutdown(std::net::Shutdown::Both)
            .expect("shutdown client unix stream");
        drop(std_reader);
        // On macOS/BSD, peer close can already disconnect the socket (ENOTCONN).
        if let Err(err) = AsyncWriteExt::shutdown(&mut local_writer).await {
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::NotConnected,
                "shutdown server unix writer: {err}"
            );
        }
    }
    #[cfg(not(unix))]
    drop(local_reader);
    assert!(local_writer.write_all(&response_bytes).await.is_err());
    drop(local_writer);
    let committed_bytes = response_bytes.clone();
    drop(executor);
    let profile = match Arc::try_unwrap(profile) {
        Ok(profile) => profile,
        Err(_) => panic!("test profile still referenced"),
    };
    profile
        .shutdown_drain()
        .expect("shutdown lost-reply writer");

    let committed_snapshot = {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        storage
            .verify_integrity()
            .expect("integrity after lost reply");
        let snapshot = snapshot_profile(&mut storage).expect("snapshot after lost reply");
        storage.close().expect("close reopened");
        snapshot
    };
    assert_eq!(committed_snapshot.journal.len(), 1);
    assert_eq!(committed_snapshot.receipts.len(), 1);
    assert_eq!(committed_snapshot.outbox.len(), 1);
    assert_eq!(committed_snapshot.remaining_units, 9);

    // Restart the stand and query by the original key: original receipt, no second event.
    let reopened = Arc::new(start_profile(&db, &pid));
    let executor2 = AtomicTestExecutor {
        profile: Arc::clone(&reopened),
        staged: Mutex::new(None),
    };
    let frame2 = append_frame(
        json!("restart-after-lost-reply"),
        OP_KEY,
        &entry_file(TASK_ID, "j-1", 1),
        Some(1),
    );
    let (replay_response, _) = stage_and_dispatch(&executor2, &pid, &frame2);
    let original: Value = serde_json::from_slice(&committed_bytes).unwrap();
    assert_eq!(replay_response["result"], original["result"]);
    assert_eq!(
        reopened
            .snapshot()
            .expect("snapshot after local restart replay"),
        committed_snapshot
    );
    let receipt_frame = receipt_frame(json!(11), ATOMIC_METHOD_APPEND_JOURNAL, OP_KEY);
    let prepared_get = prepare_get_receipt_frame(receipt_frame.as_bytes(), trusted_ctx(&pid))
        .expect("prepare receipt frame");
    let receipt = match reopened.get_operation_receipt(prepared_get, budget(11)) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("expected receipt after restart, got {other:?}"),
    };
    assert_eq!(receipt.receipt_state, OperationReceiptState::Committed);
    assert!(receipt.replayed);
    assert_eq!(receipt.result, Some(original["result"].clone()));
    assert_eq!(
        reopened.snapshot().expect("snapshot after receipt read"),
        committed_snapshot
    );
    drop(executor2);
    let reopened = match Arc::try_unwrap(reopened) {
        Ok(profile) => profile,
        Err(_) => panic!("reopened profile still referenced"),
    };
    reopened.shutdown_drain().expect("shutdown reopened");
}

#[test]
fn uncertain_outcome_after_commit_panic_reconciles_by_key() {
    let (_tmp, db, pid) = create_seeded_db("uncertain", AtomicLimits::default(), true);
    let hook: AtomicFaultHook = Arc::new(|point| {
        if point == FaultPoint::AfterCommit {
            panic!("simulated post-commit panic");
        }
    });
    let storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let profile = AtomicProfile::start_with_fault_hook(
        storage,
        AdmissionGate::new(),
        WriterConfig::default(),
        Some(hook),
    )
    .expect("start with panic hook");
    let frame = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let prepared = prepare(&frame, &trusted_ctx(&pid));
    let spec = work_spec(&pid, prepared.operation_key());
    let outcome = profile.submit_append_journal(spec, prepared, budget(1));
    match outcome {
        AtomicOutcome::Uncertain {
            operation_key,
            reason,
        } => {
            assert_eq!(operation_key.as_str(), OP_KEY);
            assert_eq!(reason, UncertaintyReason::WriterPanickedDuringExecution);
        }
        other => panic!("expected uncertain outcome, got {other:?}"),
    }
    let _ = profile.shutdown_drain();

    let committed_snapshot = {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        storage
            .verify_integrity()
            .expect("integrity after post-commit panic");
        let snapshot = snapshot_profile(&mut storage).expect("snapshot after panic");
        storage.close().expect("close");
        snapshot
    };
    assert_eq!(committed_snapshot.journal.len(), 1);
    assert_eq!(committed_snapshot.receipts.len(), 1);
    assert_eq!(committed_snapshot.outbox.len(), 1);

    let recovered = start_profile(&db, &pid);
    let replay = append_frame(json!(2), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let (ack, replayed) = committed_ack(submit_frame(&recovered, &pid, &replay));
    assert!(replayed);
    assert_eq!(ack.step_index, 1);
    assert_eq!(
        recovered.snapshot().expect("snapshot after reconciliation"),
        committed_snapshot
    );
    let receipt = match get_receipt_outcome(
        &recovered,
        trusted_ctx(&pid),
        2,
        ATOMIC_METHOD_APPEND_JOURNAL,
        OP_KEY,
        budget(2),
    ) {
        AtomicOutcome::Committed { value, .. } => value,
        other => panic!("expected reconciled receipt, got {other:?}"),
    };
    assert_eq!(receipt.receipt_state, OperationReceiptState::Committed);
    assert_eq!(receipt.result, Some(serde_json::to_value(&ack).unwrap()));
    recovered.shutdown_drain().expect("shutdown recovered");
}

#[test]
fn prepare_frame_negative_checks_and_spoofed_identity_ignored() {
    let pid = profile_id();
    let ctx = trusted_ctx(&pid);
    let good_entry = entry_file(TASK_ID, "j-1", 1);
    let params = serde_json::to_value(&good_entry).unwrap();

    let cases = vec![
        json!({
            "jsonrpc": "2.0",
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": params.clone(),
            "operation_key": OP_KEY,
            "params_schema_version": 1,
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": params.clone(),
            "params_schema_version": 1,
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": params.clone(),
            "operation_key": OP_KEY,
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "task.create",
            "params": params.clone(),
            "operation_key": OP_KEY,
            "params_schema_version": 1,
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": [params.clone()],
            "operation_key": OP_KEY,
            "params_schema_version": 1,
        }),
    ];
    for case in cases {
        let frame = case.to_string();
        assert!(prepare_append_journal_frame(frame.as_bytes(), ctx.clone()).is_err());
    }
    let duplicate = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"task.append_journal","params":{},"params":{},"operation_key":"{OP_KEY}","params_schema_version":1}}"#,
        params, params
    );
    assert!(prepare_append_journal_frame(duplicate.as_bytes(), ctx.clone()).is_err());

    // Mandatory expected_task_version: missing and null must both be refused.
    let missing_version = append_frame(json!(1), OP_KEY, &good_entry, None);
    assert!(prepare_append_journal_frame(missing_version.as_bytes(), ctx.clone()).is_err());
    let mut null_version_params = params.clone();
    null_version_params["expected_task_version"] = Value::Null;
    let null_version_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": null_version_params,
        "operation_key": OP_KEY,
        "params_schema_version": 1,
    })
    .to_string();
    assert!(prepare_append_journal_frame(null_version_frame.as_bytes(), ctx.clone()).is_err());

    let mut invalid_entries = Vec::new();
    let mut max_step = good_entry.clone();
    max_step.step_index = u64::MAX;
    invalid_entries.push(max_step);
    let mut bad_time = good_entry.clone();
    bad_time.timestamp_ms = MAX_SAFE_PLUS_ONE;
    invalid_entries.push(bad_time);
    let mut zero_epoch = good_entry.clone();
    zero_epoch.fencing_epoch = FencingEpoch::new(0);
    invalid_entries.push(zero_epoch);
    let mut bad_id = good_entry.clone();
    bad_id.entry_id = " padded ".to_owned();
    invalid_entries.push(bad_id);
    for bad in invalid_entries {
        let frame = append_frame(json!(1), OP_KEY, &bad, Some(1));
        assert!(prepare_append_journal_frame(frame.as_bytes(), ctx.clone()).is_err());
    }
    let zero_version = append_frame(json!(1), OP_KEY, &good_entry, Some(0));
    assert!(prepare_append_journal_frame(zero_version.as_bytes(), ctx.clone()).is_err());
    let wrong_type: Value = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": {
            "entry_id": "j-1",
            "task_id": TASK_ID,
            "step_index": 1,
            "fencing_epoch": 1,
            "actor_role": "executor",
            "summary": "x",
            "timestamp_ms": 1,
            "expected_task_version": "1",
        },
        "operation_key": OP_KEY,
        "params_schema_version": 1,
    });
    assert!(prepare_append_journal_frame(wrong_type.to_string().as_bytes(), ctx.clone()).is_err());

    // Spoofed identity fields are ignored; metadata comes from the frame and trusted context.
    let mut params_spoofed = params.clone();
    params_spoofed["user_id"] = json!("victim-owner");
    params_spoofed["profile_id"] = json!("victim-profile");
    params_spoofed["expected_task_version"] = json!(1);
    let frame_spoofed = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": params_spoofed,
        "operation_key": OP_KEY,
        "params_schema_version": 1,
    })
    .to_string();
    let prepared = prepare_append_journal_frame(frame_spoofed.as_bytes(), ctx.clone())
        .expect("spoofed extra fields are N-1 tolerated");
    assert_eq!(prepared.task_id, good_entry.task_id);
    assert_eq!(prepared.entry_id, good_entry.entry_id);
    assert_eq!(prepared.step_index, good_entry.step_index);
    assert_eq!(prepared.fencing_epoch, good_entry.fencing_epoch);
    assert_eq!(prepared.expected_task_version, 1);
    assert_eq!(prepared.ctx.owner_id(), OWNER);
    assert_eq!(prepared.ctx.profile_id().as_str(), PROFILE);
    // The frame-derived budget cannot be raised by a caller upper bound.
    let frame_budget = ok_result_byte_budget(Some(&RpcId::Number(9)));
    assert_eq!(prepared.result_budget, frame_budget);
    assert_eq!(
        super::effective_result_budget(prepared.result_budget, Some(usize::MAX)),
        frame_budget
    );
    assert_eq!(
        super::effective_result_budget(prepared.result_budget, None),
        None
    );

    let receipt_spoofed = receipt_frame(json!(10), ATOMIC_METHOD_APPEND_JOURNAL, OP_KEY);
    let parsed_receipt = prepare_get_receipt_frame(receipt_spoofed.as_bytes(), ctx.clone())
        .expect("spoofed identity receipt params tolerated");
    assert_eq!(parsed_receipt.request.method, ATOMIC_METHOD_APPEND_JOURNAL);
    assert_eq!(parsed_receipt.request.operation_key.as_str(), OP_KEY);
    assert_eq!(parsed_receipt.ctx.owner_id(), OWNER);
    assert_eq!(parsed_receipt.ctx.profile_id().as_str(), PROFILE);

    for bad_receipt_frame in [
        r#"{"jsonrpc":"2.0","id":1,"method":"operation.get_receipt","params":{"method":"task.append_journal"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"operation.get_receipt","params":{"method":"task.append_journal","operation_key":"short"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"operation.get_receipt","params":[]}"#,
    ] {
        assert!(prepare_get_receipt_frame(bad_receipt_frame.as_bytes(), ctx.clone()).is_err());
    }
}

#[test]
fn append_journal_rejects_malformed_shape_without_effects() {
    let (_tmp, db, pid) = create_seeded_db("append-bad-shape", AtomicLimits::default(), true);
    let profile = start_profile(&db, &pid);
    let ctx = trusted_ctx(&pid);
    let baseline = profile.snapshot().expect("baseline snapshot");

    let bad_cases = [
        (
            "opk-bad-role-obj-000000001",
            json!({ "executor": null }),
            Value::Null,
        ),
        (
            "opk-bad-role-arr-000000001",
            json!(["executor"]),
            Value::Null,
        ),
        ("opk-bad-role-num-000000001", json!(1), Value::Null),
        (
            "opk-bad-verdict-enum-00001",
            json!("executor"),
            json!({ "outcome": { "pass": null }, "reason": "ok" }),
        ),
        (
            "opk-bad-verdict-arr-000001",
            json!("executor"),
            json!(["pass"]),
        ),
    ];
    for (op_key, actor_role, verdict) in bad_cases {
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": {
                "entry_id": "j-bad-shape",
                "task_id": TASK_ID,
                "step_index": 1,
                "fencing_epoch": 1,
                "actor_role": actor_role,
                "summary": SUMMARY,
                "verdict": verdict,
                "timestamp_ms": 1_734_437_215_000_u64,
                "expected_task_version": 1,
            },
            "operation_key": op_key,
            "params_schema_version": 1,
        })
        .to_string();
        let err = prepare_append_journal_frame(frame.as_bytes(), ctx.clone())
            .expect_err("malformed TaskJournalEntry shape must be rejected");
        assert_eq!(
            err,
            AtomicError::InvalidParams("invalid TaskJournalEntry shape")
        );
    }

    assert_eq!(
        profile.snapshot().expect("snapshot after bad shapes"),
        baseline
    );
    profile.shutdown_drain().expect("shutdown");
}

#[test]
fn cleanup_preserves_other_domain_topics_and_canonical_payload() {
    let (_tmp, db, pid) = create_seeded_db("cleanup-domains", AtomicLimits::default(), true);
    let trust_method = "vault.grant_domain_binding";
    let trust_op = "opk-domain-trust-grant-001";
    let trust_canonical = b"trust-canonical-v1".to_vec();
    let dispatch_method = "vault.use_domain_binding";
    let dispatch_op = "opk-domain-dispatch-use-01";
    let dispatch_canonical = b"dispatch-canonical-v1".to_vec();

    let profile = start_profile(&db, &pid);
    let first = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let second = append_frame(
        json!(2),
        "opk-own-unacked-event-0001",
        &entry_file(TASK_ID, "j-2", 2),
        Some(2),
    );
    committed_ack(submit_frame(&profile, &pid, &first));
    committed_ack(submit_frame(&profile, &pid, &second));
    match profile.acknowledge_outbox(trusted_ctx(&pid), "evt:1".to_owned()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("own ack failed: {other:?}"),
    }
    profile
        .shutdown_drain()
        .expect("shutdown before seeding domain rows");

    let own_canonical_before = {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        let own_blob = storage
            .with_transaction(|tx| {
                let owner = SqlValue::Text(OWNER.to_owned());
                let profile_val = SqlValue::Text(pid.as_str().to_owned());
                for (seq, event_id, topic, method, op_key, canonical) in [
                    (
                        200_i64,
                        "evt:trust-1",
                        "domain_trust.binding_changed",
                        trust_method,
                        trust_op,
                        trust_canonical.as_slice(),
                    ),
                    (
                        201_i64,
                        "evt:dispatch-1",
                        "domain_trust.dispatch_requested",
                        dispatch_method,
                        dispatch_op,
                        dispatch_canonical.as_slice(),
                    ),
                ] {
                    tx.execute(
                        "INSERT INTO atomic_outbox (
                            event_seq, event_id, owner_id, profile_id, topic,
                            payload_json, payload_bytes, delivery_state
                         ) VALUES (?1, ?2, ?3, ?4, ?5, '{}', 2, 'acked');",
                        &[
                            SqlValue::Integer(seq),
                            SqlValue::Text(event_id.to_owned()),
                            owner.clone(),
                            profile_val.clone(),
                            SqlValue::Text(topic.to_owned()),
                        ],
                    )?;
                    let canonical_len =
                        i64::try_from(canonical.len()).expect("canonical len fits i64");
                    tx.execute(
                        "INSERT INTO atomic_receipts (
                            owner_id, profile_id, method, operation_key,
                            params_schema_version, canonical_payload, canonical_payload_len,
                            result_json, receipt_state, delivery_state, outbox_event_id
                         ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, '{}', 'committed', 'acked', ?7);",
                        &[
                            owner.clone(),
                            profile_val.clone(),
                            SqlValue::Text(method.to_owned()),
                            SqlValue::Text(op_key.to_owned()),
                            SqlValue::Blob(canonical.to_vec()),
                            SqlValue::Integer(canonical_len),
                            SqlValue::Text(event_id.to_owned()),
                        ],
                    )?;
                }
                tx.execute(
                    "UPDATE _guanxi_atomic_meta SET used_bytes = used_bytes + 4
                     WHERE singleton_id = 1;",
                    &[],
                )?;
                let row = tx.query_row(
                    "SELECT canonical_payload FROM atomic_receipts
                     WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
                       AND operation_key = ?4;",
                    &[
                        owner,
                        profile_val,
                        SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                        SqlValue::Text(OP_KEY.to_owned()),
                    ],
                )?;
                match row.get(0) {
                    Some(SqlValue::Blob(bytes)) => Ok(bytes.clone()),
                    _ => Err(StorageError::TransactionFailed(
                        "missing canonical_payload blob".to_owned(),
                    )),
                }
            })
            .expect("seed domain outbox rows");
        storage.close().expect("close after domain seed");
        own_blob
    };

    let profile = start_profile(&db, &pid);
    let snap_before = profile.snapshot().expect("snapshot before cleanup");
    let evt1_bytes = snap_before
        .outbox
        .iter()
        .find(|row| row.event_id == "evt:1")
        .expect("evt:1 present before cleanup")
        .payload_bytes;
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 1),
        other => panic!("expected cleanup of only evt:1, got {other:?}"),
    }
    match profile.cleanup_confirmed_outbox(trusted_ctx(&pid), 10) {
        AtomicOutcome::Committed { value, .. } => assert_eq!(value, 0),
        other => panic!("second cleanup must not delete domain rows: {other:?}"),
    }
    let snap_after = profile.snapshot().expect("snapshot after cleanup");
    assert_eq!(snap_after.used_bytes, snap_before.used_bytes - evt1_bytes);
    assert!(!snap_after.outbox.iter().any(|row| row.event_id == "evt:1"));
    assert!(snap_after.outbox.iter().any(|row| row.event_id == "evt:2"
        && row.topic == "task.journal.appended"
        && row.delivery_state == DeliveryState::NotSent));
    assert!(snap_after
        .outbox
        .iter()
        .any(|row| row.event_id == "evt:trust-1"
            && row.topic == "domain_trust.binding_changed"
            && row.delivery_state == DeliveryState::Acked));
    assert!(snap_after
        .outbox
        .iter()
        .any(|row| row.event_id == "evt:dispatch-1"
            && row.topic == "domain_trust.dispatch_requested"
            && row.delivery_state == DeliveryState::Acked));

    // Replay conflict detection and idempotent replay remain intact after cleanup.
    let mut changed_entry = entry_file(TASK_ID, "j-1", 1);
    changed_entry.summary = "mutated after cleanup".to_owned();
    let conflict_frame = append_frame(json!(3), OP_KEY, &changed_entry, Some(1));
    assert_eq!(
        refused_error(submit_frame(&profile, &pid, &conflict_frame)),
        AtomicError::IdempotencyConflict
    );
    let replay_frame = append_frame(json!(4), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    let (_ack, replayed) = committed_ack(submit_frame(&profile, &pid, &replay_frame));
    assert!(replayed);
    assert_eq!(
        profile.snapshot().expect("snapshot after replay"),
        snap_after
    );
    profile.shutdown_drain().expect("shutdown after cleanup");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    storage
        .with_transaction(|tx| {
            let owner = SqlValue::Text(OWNER.to_owned());
            let profile_val = SqlValue::Text(pid.as_str().to_owned());
            for (method, op_key, expected) in [
                (
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    OP_KEY,
                    own_canonical_before.as_slice(),
                ),
                (trust_method, trust_op, trust_canonical.as_slice()),
                (dispatch_method, dispatch_op, dispatch_canonical.as_slice()),
            ] {
                let row = tx.query_row(
                    "SELECT canonical_payload FROM atomic_receipts
                     WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
                       AND operation_key = ?4;",
                    &[
                        owner.clone(),
                        profile_val.clone(),
                        SqlValue::Text(method.to_owned()),
                        SqlValue::Text(op_key.to_owned()),
                    ],
                )?;
                match row.get(0) {
                    Some(SqlValue::Blob(bytes)) => assert_eq!(bytes.as_slice(), expected),
                    _ => panic!("missing canonical_payload for {method}"),
                }
            }
            let own_row = tx.query_row(
                "SELECT result_json FROM atomic_receipts
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
                   AND operation_key = ?4;",
                &[
                    owner,
                    profile_val,
                    SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                    SqlValue::Text(OP_KEY.to_owned()),
                ],
            )?;
            assert!(!own_row.get_text(0)?.contains(SUMMARY));
            Ok(())
        })
        .expect("verify canonical payloads preserved");
    storage.close().expect("close final");
}

const MAX_SAFE_PLUS_ONE: u64 = 9_007_199_254_740_992;

struct StagedAppend {
    prepared: PreparedAppendJournal,
    spec: WorkSpec,
}

struct AtomicTestExecutor {
    profile: Arc<AtomicProfile>,
    staged: Mutex<Option<StagedAppend>>,
}

impl RpcExecutor for AtomicTestExecutor {
    fn execute(&self, command: RpcCommand, reply: Reply) -> EncodedReply {
        match command {
            RpcCommand::TaskAppendJournal(entry) => {
                let Some(staged) = self.staged.lock().unwrap().take() else {
                    return reply.result::<AppendJournalAck>(Err(PortError::new(
                        RpcErrorCode::INVALID_REQUEST,
                        "missing same-frame metadata",
                    )));
                };
                if staged.prepared.task_id != entry.task_id
                    || staged.prepared.entry_id != entry.entry_id
                    || staged.prepared.step_index != entry.step_index
                    || staged.prepared.fencing_epoch != entry.fencing_epoch
                {
                    return reply.result::<AppendJournalAck>(Err(PortError::new(
                        RpcErrorCode::INVALID_PARAMS,
                        "command/frame mismatch",
                    )));
                }
                let result_budget = reply.result_budget();
                match self.profile.submit_append_journal(
                    staged.spec,
                    staged.prepared,
                    result_budget,
                ) {
                    AtomicOutcome::Committed { value, .. } => {
                        reply.result(Ok::<AppendJournalAck, PortError>(value))
                    }
                    AtomicOutcome::Refused { error, .. } => {
                        reply.result::<AppendJournalAck>(Err(error.port_error()))
                    }
                    AtomicOutcome::Uncertain { .. } => reply.result::<AppendJournalAck>(Err(
                        PortError::new(RpcErrorCode::INTERNAL_ERROR, "uncertain outcome"),
                    )),
                }
            }
            _ => reply.result::<AppendJournalAck>(Err(PortError::new(
                RpcErrorCode::INVALID_REQUEST,
                "unexpected command",
            ))),
        }
    }

    fn authorize_shutdown(
        &self,
        _request: &ShutdownRequest,
        _is_notification: bool,
    ) -> Result<(), PortError> {
        Err(PortError::new(RpcErrorCode::POLICY_DENIED, "denied"))
    }
}

fn stage_and_dispatch(
    executor: &AtomicTestExecutor,
    pid: &ProfileId,
    frame: &str,
) -> (Value, Vec<u8>) {
    stage_and_dispatch_bytes(executor, pid, frame.as_bytes())
}

fn stage_and_dispatch_bytes(
    executor: &AtomicTestExecutor,
    pid: &ProfileId,
    frame_bytes: &[u8],
) -> (Value, Vec<u8>) {
    // #83 dispatcher carries only the typed Command; #97 metadata is parsed from the exact same
    // raw frame bytes and cross-checked against Command in the executor (#109 will thread it).
    let frame = std::str::from_utf8(frame_bytes).expect("utf8 dispatch frame");
    let prepared = prepare(frame, &trusted_ctx(pid));
    let spec = work_spec(pid, prepared.operation_key());
    executor
        .staged
        .lock()
        .unwrap()
        .replace(StagedAppend { prepared, spec });
    let out = dispatch_frame_encoded(executor, frame_bytes);
    assert!(!out.shutdown_requested);
    let bytes = out.frame.expect("dispatcher response");
    assert!(bytes.len() <= MAX_FRAME_BYTES);
    let value: Value = serde_json::from_slice(&bytes).expect("valid response JSON");
    (value, bytes)
}

fn spawn_crash_child(db: &Path, pid: &ProfileId, fault: FaultPoint) -> std::process::Output {
    let exe = std::env::current_exe().expect("current test executable");
    ProcessCommand::new(exe)
        .args([
            "--exact",
            "storage::atomic::tests::atomic_crash_child_helper",
            "--nocapture",
        ])
        .env(CHILD_DB, db.to_str().expect("utf8 db path"))
        .env(CHILD_PROFILE, pid.as_str())
        .env(CHILD_KEY, KEY_BYTE.to_string())
        .env(CHILD_FAULT, fault_name(fault))
        .env(CHILD_OPKEY, OP_KEY)
        .env(CHILD_ENTRY, "j-crash")
        .env(CHILD_OWNER, OWNER)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn crash child")
}

#[test]
fn atomic_crash_child_helper() {
    let Ok(db) = std::env::var(CHILD_DB) else {
        return;
    };
    let pid = ProfileId::new(std::env::var(CHILD_PROFILE).unwrap()).unwrap();
    let key_byte: u8 = std::env::var(CHILD_KEY).unwrap().parse().unwrap();
    let fault = parse_fault_name(&std::env::var(CHILD_FAULT).unwrap());
    let op_key = std::env::var(CHILD_OPKEY).unwrap();
    let entry_id = std::env::var(CHILD_ENTRY).unwrap();
    let owner = std::env::var(CHILD_OWNER).unwrap();
    let hook: AtomicFaultHook = Arc::new(move |point| {
        if point == fault {
            println!("ATOMIC_FAULT_HIT");
            let _ = std::io::stdout().flush();
            std::process::exit(86);
        }
    });
    let storage = ProfileStorage::open(
        &StaticResolver {
            path: PathBuf::from(db),
            key_byte,
        },
        pid.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("child open");
    let profile = AtomicProfile::start_with_fault_hook(
        storage,
        AdmissionGate::new(),
        WriterConfig::default(),
        Some(hook),
    )
    .expect("child start");
    let ctx = TrustedContext::new(owner, pid.clone(), 1).expect("child ctx");
    let frame = append_frame(
        json!(1),
        &op_key,
        &entry_file(TASK_ID, &entry_id, 1),
        Some(1),
    );
    let prepared = prepare_append_journal_frame(frame.as_bytes(), ctx).expect("child prepare");
    let spec = work_spec(&pid, prepared.operation_key());
    let outcome = profile.submit_append_journal(spec, prepared, budget(1));
    println!("ATOMIC_CHILD_UNEXPECTED_OUTCOME: {outcome:?}");
    let _ = std::io::stdout().flush();
    std::process::exit(87);
}

#[test]
fn fault_crash_child_after_each_write_and_after_commit() {
    let points = [
        FaultPoint::AfterReserve,
        FaultPoint::AfterTaskState,
        FaultPoint::AfterJournal,
        FaultPoint::AfterReceipt,
        FaultPoint::AfterOutbox,
        FaultPoint::AfterMeta,
    ];
    for fault in points {
        let (_tmp, db, pid) = create_seeded_db(
            &format!("crash-{}", fault_name(fault)),
            AtomicLimits::default(),
            true,
        );
        let output = spawn_crash_child(&db, &pid, fault);
        assert_eq!(
            output.status.code(),
            Some(86),
            "child for {:?} did not hit fault: stdout={} stderr={}",
            fault,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("ATOMIC_FAULT_HIT"));
        {
            let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
            storage
                .verify_integrity()
                .expect("integrity after pre-commit crash");
            let snapshot = snapshot_profile(&mut storage).expect("snapshot after pre-commit crash");
            assert_absent_group(&snapshot);
            storage.close().expect("close after pre-commit crash");
        }
        // Retry by the original key succeeds once after the aborted child.
        let retry = start_profile(&db, &pid);
        let frame = append_frame(
            json!(2),
            OP_KEY,
            &entry_file(TASK_ID, "j-crash", 1),
            Some(1),
        );
        let (ack, replayed) = committed_ack(submit_frame(&retry, &pid, &frame));
        assert!(!replayed);
        assert_eq!(ack.step_index, 1);
        assert_committed_group(&retry.snapshot().expect("snapshot after retry"));
        retry.shutdown_drain().expect("shutdown retry");
    }

    let (_tmp, db, pid) = create_seeded_db("crash-commit", AtomicLimits::default(), true);
    let output = spawn_crash_child(&db, &pid, FaultPoint::AfterCommit);
    assert_eq!(
        output.status.code(),
        Some(86),
        "child for commit did not hit fault: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("ATOMIC_FAULT_HIT"));
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    storage
        .verify_integrity()
        .expect("integrity after commit crash");
    assert_committed_group(&snapshot_profile(&mut storage).expect("snapshot after commit crash"));
    storage.close().expect("close after commit crash");

    // Reopen after crash: original key returns stored receipt without a second event.
    let recovered = start_profile(&db, &pid);
    let replay = append_frame(
        json!("post-crash-replay"),
        OP_KEY,
        &entry_file(TASK_ID, "j-crash", 1),
        Some(1),
    );
    let (ack, replayed) = committed_ack(submit_frame(&recovered, &pid, &replay));
    assert!(replayed);
    assert_eq!(ack.step_index, 1);
    let snapshot = recovered.snapshot().expect("snapshot after crash replay");
    assert_committed_group(&snapshot);
    assert_eq!(snapshot.journal.len(), 1);
    assert_eq!(snapshot.outbox.len(), 1);
    recovered.shutdown_drain().expect("shutdown recovered");
}

#[test]
fn closed_admission_blocks_mutation_but_settlement_ack_persists() {
    let (_tmp, db, pid) = create_seeded_db("closed-ack", AtomicLimits::default(), true);
    let gate = AdmissionGate::new();
    let storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let profile = AtomicProfile::start(storage, gate.clone(), WriterConfig::default())
        .expect("start gated profile");
    let first = append_frame(json!(1), OP_KEY, &entry_file(TASK_ID, "j-1", 1), Some(1));
    committed_ack(submit_frame(&profile, &pid, &first));
    let after_write = profile.snapshot().expect("snapshot after write");
    let event_id = after_write.outbox[0].event_id.clone();

    gate.close_admissions();
    assert!(!gate.is_open());
    let blocked = append_frame(
        json!(2),
        "opk-closed-mutation-000000001",
        &entry_file(TASK_ID, "j-2", 2),
        Some(2),
    );
    assert_eq!(
        refused_error(submit_frame(&profile, &pid, &blocked)),
        AtomicError::Queue(QueueError::AdmissionClosed)
    );

    match profile.acknowledge_outbox(trusted_ctx(&pid), event_id.clone()) {
        AtomicOutcome::Committed { .. } => {}
        other => panic!("expected trusted settlement ack, got {other:?}"),
    }
    profile.shutdown_drain().expect("shutdown gated profile");

    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    storage.verify_integrity().expect("integrity after settle");
    let persisted = snapshot_profile(&mut storage).expect("snapshot after reopen");
    assert_eq!(persisted.journal.len(), 1);
    assert_eq!(persisted.receipts.len(), 1);
    assert_eq!(persisted.outbox.len(), 1);
    assert_eq!(persisted.outbox[0].event_id, event_id);
    assert_eq!(persisted.outbox[0].delivery_state, DeliveryState::Acked);
    assert_eq!(
        persisted.receipts[0].delivery_state,
        Some(DeliveryState::Acked)
    );
    storage.close().expect("close reopened");
}

#[test]
fn create_task_accounts_all_spec_buffers_and_enforces_exact_byte_cap() {
    let (_tmp, db, pid) = create_seeded_db("create-size-cap", AtomicLimits::default(), false);
    {
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        set_authority(&mut storage, OWNER, &pid, ATOMIC_METHOD_CREATE, 1, false)
            .expect("seed create authority");
        storage.close().expect("close seeded");
    }
    let ctx = trusted_ctx(&pid);
    let created_at_ms = 1_734_437_215_000_u64;
    let make_create =
        |task_id: &str, op_key: &str, goal: &str, criteria: &[&str], cons: &[&str]| {
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": ATOMIC_METHOD_CREATE,
                "params": {
                    "task_id": task_id,
                    "parent_task_id": "parent-task-01",
                    "goal": goal,
                    "acceptance_criteria": criteria,
                    "constraints": cons,
                    "budget": {
                        "max_usd_micros": 1000,
                        "max_tokens": 100,
                        "max_wall_time_ms": 5000,
                        "max_steps": 5
                    },
                    "locality": "local_bound",
                    "lease_scope": "LocalSingleNode"
                },
                "operation_key": op_key,
                "params_schema_version": 1,
            })
            .to_string()
        };

    // Every variable stored buffer in TaskSpec is counted alongside canonical_payload.
    let small_op = "opk-create-size-base-0001";
    let base_frame = make_create("task-sz-base", small_op, "g", &["ac-1"], &["co-1"]);
    let base_prepared =
        prepare_create_task_frame(base_frame.as_bytes(), ctx.clone(), created_at_ms)
            .expect("prepare base create");
    let expected_base = base_prepared.canonical_payload.len()
        + "task-sz-base".len()
        + "parent-task-01".len()
        + "g".len()
        + "ac-1".len()
        + "co-1".len()
        + (base_prepared.spec.acceptance_criteria.capacity()
            + base_prepared.spec.constraints.capacity())
            * size_of::<String>()
        + small_op.len()
        + ctx.owner_id().len()
        + ctx.profile_id().as_str().len();
    assert_eq!(base_prepared.declared_payload_bytes(), expected_base);

    // Growing goal by 64 bytes grows declared_payload_bytes by 128 (canonical + spec.goal).
    let grown_frame = make_create(
        "task-sz-base",
        small_op,
        &"g".repeat(65),
        &["ac-1"],
        &["co-1"],
    );
    let grown_prepared =
        prepare_create_task_frame(grown_frame.as_bytes(), ctx.clone(), created_at_ms)
            .expect("prepare grown create");
    assert_eq!(grown_prepared.declared_payload_bytes(), expected_base + 128);

    // Exact per-source byte cap commits; cap + 1 rejects pre-admission with zero DB writes.
    let limit = DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES - ENTRY_OVERHEAD_BYTES;
    let delta_goal = (limit - base_prepared.declared_payload_bytes()) / 2;
    let rem = (limit - base_prepared.declared_payload_bytes()) % 2;
    let ok_op = format!("{small_op}{}", "x".repeat(rem));
    let ok_goal = "g".repeat(1 + delta_goal);
    let ok_frame = make_create("task-sz-base", &ok_op, &ok_goal, &["ac-1"], &["co-1"]);
    let ok_prepared = prepare_create_task_frame(ok_frame.as_bytes(), ctx.clone(), created_at_ms)
        .expect("prepare exact-limit create");
    assert_eq!(ok_prepared.declared_payload_bytes(), limit);

    // Wire bytes alone fit; the retained arrays exceed the source budget.
    let slots = vec![""; 12_000];
    let sparse = make_create("task-many", "opk-create-sparse-0001", "g", &slots, &slots);
    assert!(sparse.len() < limit);
    let many = prepare_create_task_frame(sparse.as_bytes(), ctx.clone(), created_at_ms).unwrap();
    assert!(many.declared_payload_bytes() > limit);

    let over_op = format!("{ok_op}z");
    let over_frame = make_create("task-sz-base", &over_op, &ok_goal, &["ac-1"], &["co-1"]);
    let over_prepared = prepare_create_task_frame(over_frame.as_bytes(), ctx, created_at_ms)
        .expect("prepare limit+1 create");
    assert_eq!(over_prepared.declared_payload_bytes(), limit + 1);

    let profile = start_profile(&db, &pid);
    let ok_spec = work_spec(&pid, ok_prepared.operation_key());
    assert!(matches!(
        profile.submit_create_task(ok_spec, ok_prepared, budget(1)),
        AtomicOutcome::Committed { .. }
    ));
    let after_ok = profile
        .snapshot()
        .expect("snapshot after exact-limit create");

    let over_spec = work_spec(&pid, over_prepared.operation_key());
    match profile.submit_create_task(over_spec, over_prepared, budget(1)) {
        AtomicOutcome::Refused {
            error: AtomicError::Queue(QueueError::SourceLimitExceeded),
            ..
        } => {}
        other => panic!("expected SourceLimitExceeded at limit+1, got {other:?}"),
    }
    let many_spec = work_spec(&pid, many.operation_key());
    assert!(matches!(
        profile.submit_create_task(many_spec, many, budget(1)),
        AtomicOutcome::Refused {
            error: AtomicError::Queue(QueueError::SourceLimitExceeded),
            ..
        }
    ));
    let after_over = profile.snapshot().expect("snapshot after limit+1 refusal");
    assert_eq!(after_over, after_ok);
    assert_eq!(after_over.tasks.len(), 2);
    assert_eq!(after_over.receipts.len(), 1);
    assert_eq!(after_over.outbox.len(), 0);
    profile.shutdown_drain().expect("shutdown size cap profile");
}

#[test]
fn plan_revocation_usage_allows_reserve_only_for_pinned_revoke_methods() {
    use crate::storage::grants::{
        GRANT_METHOD_MINT_ROOT, GRANT_METHOD_MINT_SUBGRANT, GRANT_METHOD_REVOKE,
    };
    use crate::storage::trust::{TRUST_METHOD_GRANT, TRUST_METHOD_REVOKE, TRUST_METHOD_USE};

    use super::{
        decode_refusal, plan_command_usage, plan_revocation_usage, read_meta, CommandMeta,
        CommandRequest, ATOMIC_METHOD_GET_HANDOFF,
    };

    let (_tmp, db, pid) = create_seeded_db("revoke-reserve", AtomicLimits::default(), false);
    let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
    let seeded = storage
        .with_transaction(|tx| read_meta(tx))
        .expect("read seeded atomic meta");
    storage.close().expect("close seeded storage");

    let reserve = 1024_i64;
    let normal_cap = 2048_i64;
    let meta_with = |used_bytes, logical_max_bytes, completion_reserve_logical_bytes| CommandMeta {
        logical_max_bytes,
        completion_reserve_logical_bytes,
        max_journal_entries_per_task: seeded.max_journal_entries_per_task,
        append_reserve_units: seeded.append_reserve_units,
        used_bytes,
        next_event_seq: seeded.next_event_seq,
    };
    let at_normal_cap = meta_with(normal_cap, normal_cap + reserve, reserve);

    let ctx = trusted_ctx(&pid);
    let op_key = OperationKey::new(OP_KEY).expect("op key");
    let make_req = |method| CommandRequest {
        ctx: &ctx,
        method,
        operation_key: &op_key,
        params_schema_version: 1,
        canonical_payload: b"{}",
    };

    // Normal command cannot touch the completion reserve even by 1 byte.
    let normal_err =
        plan_command_usage(&at_normal_cap, 1).expect_err("normal command must keep reserve");
    assert_eq!(
        decode_refusal(&normal_err),
        AtomicError::CapacityLimitExceeded("capacity limit exceeded")
    );

    // Non-revocation methods are rejected by plan_revocation_usage even with free normal quota.
    let with_headroom = meta_with(0, normal_cap + reserve, reserve);
    for method in [
        ATOMIC_METHOD_CREATE,
        ATOMIC_METHOD_APPEND_JOURNAL,
        ATOMIC_METHOD_GET_HANDOFF,
        GRANT_METHOD_MINT_ROOT,
        GRANT_METHOD_MINT_SUBGRANT,
        TRUST_METHOD_GRANT,
        TRUST_METHOD_USE,
    ] {
        let req = make_req(method);
        let err = plan_revocation_usage(&with_headroom, &req, 1)
            .expect_err("non-revoke method must not use revocation reserve");
        assert_eq!(decode_refusal(&err), AtomicError::PolicyDenied);
    }

    // Both pinned revocation methods may use the completion reserve up to logical_max_bytes,
    // including the exact upper boundary, and fail closed at logical_max_bytes + 1.
    for method in [GRANT_METHOD_REVOKE, TRUST_METHOD_REVOKE] {
        let req = make_req(method);
        let exact = plan_revocation_usage(&at_normal_cap, &req, reserve as usize)
            .expect("revocation fits exact completion reserve");
        assert_eq!(exact.new_used_bytes, at_normal_cap.logical_max_bytes);

        let over = plan_revocation_usage(&at_normal_cap, &req, (reserve + 1) as usize)
            .expect_err("revocation must not exceed logical_max_bytes");
        assert_eq!(
            decode_refusal(&over),
            AtomicError::CapacityLimitExceeded("capacity limit exceeded")
        );

        let exhausted = meta_with(normal_cap + reserve, normal_cap + reserve, reserve);
        let full_err = plan_revocation_usage(&exhausted, &req, 1)
            .expect_err("fully exhausted profile must reject revocation");
        assert_eq!(
            decode_refusal(&full_err),
            AtomicError::CapacityLimitExceeded("capacity limit exceeded")
        );
    }

    // Invalid metadata (completion_reserve_logical_bytes > logical_max_bytes) fails closed.
    let invalid_meta = meta_with(normal_cap, normal_cap + reserve, normal_cap + reserve + 1);
    let grant_req = make_req(GRANT_METHOD_REVOKE);
    let invalid_err = plan_revocation_usage(&invalid_meta, &grant_req, 1)
        .expect_err("invalid reserve metadata must fail");
    assert!(matches!(
        invalid_err,
        StorageError::IntegrityCheckFailed { .. }
    ));
}
