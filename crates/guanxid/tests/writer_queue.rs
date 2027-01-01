//! Integration tests for `guanxid::storage::ProfileWriter` (`#32` / `#100` / `ADR-0007` /
//! `ADR-0009` / `ADR-0010`).
//!
//! Uses real encrypted SQLCipher profile databases (`ProfileStorage`) with synthetic data only.
//! Synchronization uses deterministic channels and RAII release guards so panics never deadlock.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guanxid::storage::{
    init_zeroizing_allocator, AdmissionGate, CancelReason, CancelResult, CoalesceKey,
    CoalescePolicy, GatePhase, OpenMode, OperationKey, OrderingKey, ProfileId, ProfileResolver,
    ProfileStorage, ProfileTxHandler, ProfileWriter, QueueError, ResolvedProfile, SourceId,
    SqlValue, StorageConfig, StorageError, StorageKey, SubmitOutcome, UncertaintyReason, WorkClass,
    WorkSpec, WriterCommand, WriterConfig, WriterHandle, DEFAULT_BACKGROUND_MAX_BYTES,
    DEFAULT_DELIVERY_ASSIGN_MAX_BYTES, DEFAULT_NORMAL_MAX_COMMANDS,
    DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES, DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS,
    ENTRY_OVERHEAD_BYTES, WAITER_SLOT_BYTES,
};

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
            let dir = base.join(format!("gx-wr-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create temp dir {}: {e}", dir.display()),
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

const TEST_WAIT: Duration = Duration::from_secs(5);
const STALL_FALLBACK_WAIT: Duration = Duration::from_secs(10);
const UPSERT_STOP_EPOCH_SQL: &str =
    "INSERT INTO stop_state (singleton_id, stop_epoch) VALUES (1, ?1)
     ON CONFLICT(singleton_id) DO UPDATE SET stop_epoch = excluded.stop_epoch
     WHERE excluded.stop_epoch > stop_state.stop_epoch;";
const CRASH_CHILD_DB_ENV: &str = "GUANXI_WRITER_CRASH_CHILD_DB";

#[derive(Default)]
struct StallState {
    generation: u64,
    armed_generation: Option<u64>,
    armed_key: Option<String>,
    entered_generation: u64,
    released_generation: u64,
    exited_generation: u64,
    timed_out: bool,
}

/// Deterministic generation-scoped writer pause controller positioned strictly before `COMMIT`.
///
/// Using monotonic generations ensures an immediate `arm_for_key` after `release` never traps a
/// waiter from the previous generation.
#[derive(Clone, Default)]
struct StallGate {
    inner: Arc<(Mutex<StallState>, Condvar)>,
}

impl StallGate {
    fn arm_for_key(&self, key: &str) -> u64 {
        let mut guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.saturating_add(1);
        let gen = guard.generation;
        guard.armed_generation = Some(gen);
        guard.armed_key = Some(key.to_owned());
        self.inner.1.notify_all();
        gen
    }

    fn wait_entered(&self, gen: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        while guard.entered_generation < gen {
            let now = Instant::now();
            if now >= deadline {
                guard.released_generation = guard.released_generation.max(guard.generation);
                guard.armed_generation = None;
                guard.armed_key = None;
                self.inner.1.notify_all();
                panic!("timed out waiting for writer to hit stall generation {gen}");
            }
            let (next, _) = self
                .inner
                .1
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }

    fn wait_exited(&self, gen: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        while guard.exited_generation < gen {
            let now = Instant::now();
            if now >= deadline {
                guard.released_generation = guard.released_generation.max(guard.generation);
                guard.armed_generation = None;
                guard.armed_key = None;
                self.inner.1.notify_all();
                panic!("timed out waiting for writer to exit stall generation {gen}");
            }
            let (next, _) = self
                .inner
                .1
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        assert!(
            !guard.timed_out,
            "stall waiter hit fallback timeout instead of explicit release"
        );
    }

    fn release(&self) {
        let mut guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.released_generation = guard.released_generation.max(guard.generation);
        guard.armed_generation = None;
        guard.armed_key = None;
        self.inner.1.notify_all();
    }

    fn maybe_block(&self, op_key: &str) {
        let mut guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(my_gen) = guard.armed_generation else {
            return;
        };
        if let Some(ref target) = guard.armed_key {
            if target != op_key {
                return;
            }
        }
        guard.armed_generation = None;
        guard.armed_key = None;
        guard.entered_generation = guard.entered_generation.max(my_gen);
        self.inner.1.notify_all();
        let deadline = Instant::now() + STALL_FALLBACK_WAIT;
        while guard.released_generation < my_gen {
            let now = Instant::now();
            if now >= deadline {
                guard.timed_out = true;
                break;
            }
            let (next, _) = self
                .inner
                .1
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        guard.exited_generation = guard.exited_generation.max(my_gen);
        self.inner.1.notify_all();
    }
}

struct AutoReleaseGuard(StallGate);

impl Drop for AutoReleaseGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

enum TestCmd {
    InitSchema,
    WriteOp {
        op_key: String,
        tag: String,
        payload: Vec<u8>,
        service_delay: Duration,
    },
    WriteBackground {
        op_key: String,
        tag: String,
        payload: Vec<u8>,
        recoverable: bool,
    },
    PersistStop {
        epoch: u64,
        fail_disk_full: bool,
        fail_at_commit_fk: bool,
    },
    PanicPersistStop {
        epoch: u64,
    },
    FailAtCommitDeferredFk {
        op_key: String,
    },
    ReadOp {
        op_key: String,
    },
    ReadLogOrder,
    ReadStopEpoch,
    TriggerPanic,
    MetadataPanic {
        kind: MetaPanic,
        payload_len: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetaPanic {
    PayloadBytes,
    ControlStopEpoch,
    RecoverableBackground,
}

impl WriterCommand for TestCmd {
    fn payload_bytes(&self) -> usize {
        match self {
            Self::WriteOp { payload, .. } | Self::WriteBackground { payload, .. } => payload.len(),
            Self::MetadataPanic {
                kind: MetaPanic::PayloadBytes,
                ..
            } => panic!("synthetic panic reading command payload_bytes"),
            Self::MetadataPanic { payload_len, .. } => *payload_len,
            Self::InitSchema
            | Self::PersistStop { .. }
            | Self::PanicPersistStop { .. }
            | Self::FailAtCommitDeferredFk { .. }
            | Self::ReadOp { .. }
            | Self::ReadLogOrder
            | Self::ReadStopEpoch
            | Self::TriggerPanic => 0,
        }
    }

    fn control_stop_epoch(&self) -> Option<u64> {
        match self {
            Self::PersistStop { epoch, .. } | Self::PanicPersistStop { epoch } => Some(*epoch),
            Self::MetadataPanic {
                kind: MetaPanic::ControlStopEpoch,
                ..
            } => panic!("synthetic panic reading command control_stop_epoch"),
            _ => None,
        }
    }

    fn is_recoverable_background(&self) -> bool {
        match self {
            Self::WriteBackground { recoverable, .. } => *recoverable,
            Self::MetadataPanic {
                kind: MetaPanic::RecoverableBackground,
                ..
            } => panic!("synthetic panic reading command is_recoverable_background"),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TestOut {
    Done,
    Found(Option<String>),
    Order(Vec<String>),
    StopEpoch(Option<i64>),
}

struct TestHandler {
    stall: StallGate,
    dispatch_log: Arc<Mutex<Vec<String>>>,
}

impl ProfileTxHandler for TestHandler {
    type Command = TestCmd;
    type Output = TestOut;

    fn execute_tx(
        &mut self,
        tx: &mut guanxid::storage::StorageTx<'_>,
        cmd: TestCmd,
    ) -> Result<TestOut, StorageError> {
        match cmd {
            TestCmd::InitSchema => {
                tx.execute(
                    "CREATE TABLE IF NOT EXISTS ops (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        op_key TEXT UNIQUE NOT NULL,
                        tag TEXT NOT NULL,
                        payload_len INTEGER NOT NULL
                    );",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE IF NOT EXISTS stop_state (
                        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                        stop_epoch INTEGER NOT NULL
                    );",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE IF NOT EXISTS fk_parent (id INTEGER PRIMARY KEY);",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE IF NOT EXISTS fk_child (
                        id INTEGER PRIMARY KEY,
                        parent_id INTEGER NOT NULL
                            REFERENCES fk_parent(id) DEFERRABLE INITIALLY DEFERRED
                    );",
                    &[],
                )?;
                Ok(TestOut::Done)
            }
            TestCmd::WriteOp {
                op_key,
                tag,
                payload,
                service_delay,
            } => {
                self.dispatch_log
                    .lock()
                    .unwrap()
                    .push(format!("{tag}:{op_key}"));
                tx.execute(
                    "INSERT INTO ops (op_key, tag, payload_len) VALUES (?1, ?2, ?3);",
                    &[
                        SqlValue::Text(op_key.clone()),
                        SqlValue::Text(tag),
                        SqlValue::Integer(i64::try_from(payload.len()).unwrap_or(i64::MAX)),
                    ],
                )?;
                if !service_delay.is_zero() {
                    thread::sleep(service_delay);
                }
                self.stall.maybe_block(&op_key);
                Ok(TestOut::Done)
            }
            TestCmd::WriteBackground {
                op_key,
                tag,
                payload,
                recoverable: _,
            } => {
                self.dispatch_log
                    .lock()
                    .unwrap()
                    .push(format!("{tag}:{op_key}"));
                tx.execute(
                    "INSERT INTO ops (op_key, tag, payload_len) VALUES (?1, ?2, ?3);",
                    &[
                        SqlValue::Text(op_key.clone()),
                        SqlValue::Text(tag),
                        SqlValue::Integer(i64::try_from(payload.len()).unwrap_or(i64::MAX)),
                    ],
                )?;
                self.stall.maybe_block(&op_key);
                Ok(TestOut::Done)
            }
            TestCmd::PersistStop {
                epoch,
                fail_disk_full,
                fail_at_commit_fk,
            } => {
                let op_key = format!("stop-{epoch}");
                self.dispatch_log.lock().unwrap().push(op_key.clone());
                self.stall.maybe_block(&op_key);
                if fail_disk_full {
                    return Err(StorageError::Database {
                        code: 13,
                        extended_code: 13,
                        message: "disk full",
                    });
                }
                if fail_at_commit_fk {
                    tx.execute(
                        "INSERT INTO fk_child (id, parent_id) VALUES (?1, 999999);",
                        &[SqlValue::Integer(i64::try_from(epoch).unwrap_or(1))],
                    )?;
                    return Ok(TestOut::Done);
                }
                tx.execute(
                    UPSERT_STOP_EPOCH_SQL,
                    &[SqlValue::Integer(i64::try_from(epoch).unwrap_or(i64::MAX))],
                )?;
                Ok(TestOut::Done)
            }
            TestCmd::PanicPersistStop { epoch } => {
                self.dispatch_log
                    .lock()
                    .unwrap()
                    .push(format!("panic-stop-{epoch}"));
                panic!("synthetic panic during PersistStop");
            }
            TestCmd::FailAtCommitDeferredFk { op_key } => {
                self.dispatch_log.lock().unwrap().push(op_key.clone());
                tx.execute(
                    "INSERT INTO ops (op_key, tag, payload_len) VALUES (?1, 'fk-fail', 0);",
                    &[SqlValue::Text(op_key)],
                )?;
                // Fails strictly at SQLCipher COMMIT because fk_child references fk_parent
                // DEFERRABLE INITIALLY DEFERRED.
                tx.execute(
                    "INSERT INTO fk_child (id, parent_id) VALUES (1, 424242);",
                    &[],
                )?;
                Ok(TestOut::Done)
            }
            TestCmd::ReadOp { op_key } => {
                match tx.query_row(
                    "SELECT tag FROM ops WHERE op_key = ?1;",
                    &[SqlValue::Text(op_key)],
                ) {
                    Ok(row) => Ok(TestOut::Found(Some(row.get_text(0)?.to_owned()))),
                    Err(StorageError::TransactionFailed(msg))
                        if msg == "query returned no rows" =>
                    {
                        Ok(TestOut::Found(None))
                    }
                    Err(err) => Err(err),
                }
            }
            TestCmd::ReadLogOrder => {
                let count = tx.query_row("SELECT count(*) FROM ops;", &[])?.get_i64(0)?;
                let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
                for seq in 1..=count {
                    let row = tx.query_row(
                        "SELECT tag || ':' || op_key FROM ops WHERE seq = ?1;",
                        &[SqlValue::Integer(seq)],
                    )?;
                    out.push(row.get_text(0)?.to_owned());
                }
                Ok(TestOut::Order(out))
            }
            TestCmd::ReadStopEpoch => Ok(TestOut::StopEpoch(read_stop_epoch_tx(tx)?)),
            TestCmd::TriggerPanic => {
                panic!("synthetic writer panic for fault isolation test");
            }
            TestCmd::MetadataPanic { .. } => {
                panic!("metadata-panic command must never reach execution");
            }
        }
    }
}

fn read_stop_epoch_tx(tx: &guanxid::storage::StorageTx<'_>) -> Result<Option<i64>, StorageError> {
    match tx.query_row(
        "SELECT stop_epoch FROM stop_state WHERE singleton_id = 1;",
        &[],
    ) {
        Ok(row) => Ok(Some(row.get_i64(0)?)),
        Err(StorageError::TransactionFailed(msg)) if msg == "query returned no rows" => Ok(None),
        Err(err) => Err(err),
    }
}

fn restore_gate_from_storage(storage: &mut ProfileStorage) -> Result<AdmissionGate, String> {
    let persisted_epoch = storage
        .with_transaction(|tx| {
            let has_table = match tx.query_row(
                "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'stop_state';",
                &[],
            ) {
                Ok(_) => true,
                Err(StorageError::TransactionFailed(msg)) if msg == "query returned no rows" => {
                    false
                }
                Err(err) => return Err(err),
            };
            if !has_table {
                return Ok(None);
            }
            read_stop_epoch_tx(tx)
        })
        .map_err(|err| format!("read persisted stop_state: {err:?}"))?;

    match persisted_epoch {
        None => Ok(AdmissionGate::new()),
        Some(raw) => {
            let epoch = u64::try_from(raw)
                .map_err(|_| format!("invalid negative stop_epoch in stop_state: {raw}"))?;
            AdmissionGate::closed_persisted(epoch)
                .map_err(|err| format!("restore closed gate for stop_epoch={epoch}: {err}"))
        }
    }
}

fn assert_restored_closed_gate(
    handle: &WriterHandle<TestCmd, TestOut>,
    gate: &AdmissionGate,
    pid: &ProfileId,
    expected_epoch: u64,
) {
    let snap = gate.snapshot();
    assert!(!gate.is_open());
    assert!(!snap.is_open);
    assert_eq!(snap.phase, GatePhase::ClosedPersisted);
    assert_eq!(snap.stop_epoch, expected_epoch);
    assert_eq!(snap.persisted_stop_epoch, expected_epoch);
    assert!(snap.durably_persisted);

    let peer = SourceId::peer("peer-restarted").unwrap();
    for class in [
        WorkClass::NewCommand,
        WorkClass::DeliveryAssign,
        WorkClass::Background,
    ] {
        assert_eq!(
            handle
                .try_reserve(spec(pid, peer.clone(), class, "blocked-after-restart"), 0)
                .unwrap_err(),
            QueueError::AdmissionClosed
        );
    }
}

fn open_test_writer(
    db_path: &Path,
    profile_id: &ProfileId,
    mode: OpenMode,
    cfg: WriterConfig,
    stall: StallGate,
    dispatch_log: Arc<Mutex<Vec<String>>>,
) -> (ProfileWriter<TestCmd, TestOut>, AdmissionGate) {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let resolver = StaticResolver {
        path: db_path.to_path_buf(),
        key_byte: 0x6A,
    };
    let mut storage = ProfileStorage::open(
        &resolver,
        profile_id.clone(),
        mode,
        StorageConfig::default(),
    )
    .expect("open real SQLCipher ProfileStorage");
    let gate = match mode {
        OpenMode::CreateNew => AdmissionGate::new(),
        OpenMode::OpenExisting => {
            restore_gate_from_storage(&mut storage).expect("restore admission gate from storage")
        }
    };
    let writer = ProfileWriter::spawn(
        storage,
        TestHandler {
            stall,
            dispatch_log,
        },
        gate.clone(),
        cfg,
    )
    .expect("spawn ProfileWriter");
    (writer, gate)
}

fn spec(profile_id: &ProfileId, source_id: SourceId, class: WorkClass, op_key: &str) -> WorkSpec {
    WorkSpec {
        profile_id: profile_id.clone(),
        source_id,
        work_class: class,
        operation_key: OperationKey::new(op_key).unwrap(),
        ordering_key: None,
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    }
}

fn submit_ok(
    handle: &WriterHandle<TestCmd, TestOut>,
    s: WorkSpec,
    cmd: TestCmd,
) -> guanxid::storage::SubmitHandle<TestCmd, TestOut> {
    let bytes = cmd.payload_bytes();
    let permit = handle.try_reserve(s, bytes).expect("try_reserve ok");
    handle
        .submit_reserved(permit, cmd)
        .expect("submit_reserved ok")
}

fn init_schema(handle: &WriterHandle<TestCmd, TestOut>, pid: &ProfileId) {
    let core = SourceId::trusted_core("schema-init").unwrap();
    let sh = submit_ok(
        handle,
        spec(pid, core, WorkClass::Control, "init-schema"),
        TestCmd::InitSchema,
    );
    assert!(matches!(
        sh.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
}

fn wait_for_pending_waiters(handle: &WriterHandle<TestCmd, TestOut>, expected: usize) {
    let deadline = Instant::now() + TEST_WAIT;
    while handle.metrics().pending_waiters != expected {
        let pending = handle.metrics().pending_waiters;
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pending_waiters={expected}, got {pending}"
        );
        thread::yield_now();
    }
}

type WaiterBytesResult = Result<usize, QueueError>;

fn spawn_reserve_waiter(
    handle: &WriterHandle<TestCmd, TestOut>,
    spec: WorkSpec,
    timeout: Duration,
) -> (thread::JoinHandle<()>, mpsc::Receiver<WaiterBytesResult>) {
    let (tx, rx) = mpsc::channel();
    let h = handle.clone();
    let join = thread::spawn(move || {
        let res = h.reserve_wait(spec, 0, timeout).map(|permit| {
            let bytes = permit.reserved_bytes();
            drop(permit);
            bytes
        });
        let _ = tx.send(res);
    });
    (join, rx)
}

#[test]
fn single_owner_writer_rejects_second_storage_open_and_foreign_profile_or_control() {
    let tmp = TempDirGuard::new("owner");
    let db = tmp.join("profile.db");
    let pid = ProfileId::new("prof-owner").unwrap();
    let other_pid = ProfileId::new("prof-foreign").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall,
        log,
    );
    let handle = writer.handle();
    init_schema(&handle, &pid);

    // Second ProfileStorage open on the same file fails closed (single owner, EXCLUSIVE kept).
    let second = ProfileStorage::open(
        &StaticResolver {
            path: db.clone(),
            key_byte: 0x6A,
        },
        pid.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    );
    assert!(matches!(second, Err(StorageError::AlreadyOwned)));
    assert!(!sidecar(&db, "-shm").exists());

    // Wrong profile rejected pre-admission with zero effects.
    let peer_core_name = SourceId::peer("core").unwrap();
    let trusted_core = SourceId::trusted_core("core").unwrap();
    assert_eq!(
        handle
            .try_reserve(
                spec(
                    &other_pid,
                    peer_core_name.clone(),
                    WorkClass::NewCommand,
                    "foreign-1"
                ),
                8,
            )
            .unwrap_err(),
        QueueError::ProfileMismatch
    );
    // Untrusted peer cannot assign Control or Settlement even with name "core".
    assert_eq!(
        handle
            .try_reserve(
                spec(
                    &pid,
                    peer_core_name.clone(),
                    WorkClass::Control,
                    "unauth-ctl"
                ),
                0,
            )
            .unwrap_err(),
        QueueError::UnauthorizedControl
    );
    assert_eq!(
        handle
            .try_reserve(
                spec(
                    &pid,
                    peer_core_name.clone(),
                    WorkClass::Settlement,
                    "unauth-settle"
                ),
                0,
            )
            .unwrap_err(),
        QueueError::UnauthorizedWorkClass
    );

    // Both peer("core") and trusted_core("core") work under distinct identities.
    let sh_peer = submit_ok(
        &handle,
        spec(&pid, peer_core_name, WorkClass::NewCommand, "peer-op"),
        TestCmd::WriteOp {
            op_key: "peer-op".to_owned(),
            tag: "peer".to_owned(),
            payload: b"ok".to_vec(),
            service_delay: Duration::ZERO,
        },
    );
    assert!(matches!(
        sh_peer.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));

    let sh_read = submit_ok(
        &handle,
        spec(&pid, trusted_core, WorkClass::Control, "read-op"),
        TestCmd::ReadOp {
            op_key: "peer-op".to_owned(),
        },
    );
    assert_eq!(
        sh_read.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("read-op").unwrap(),
            value: TestOut::Found(Some("peer".to_owned())),
        }
    );

    let m = handle.metrics();
    assert_eq!(m.pre_admission_total.profile_mismatch, 1);
    assert_eq!(m.pre_admission_total.unauthorized_control, 1);
    assert_eq!(m.pre_admission_total.unauthorized_work_class, 1);
    assert_eq!(m.pre_admission_total.total_rejected, 3);
    assert_eq!(m.profile_total_commands, 0);
    assert_eq!(m.profile_total_bytes, 0);
    assert_eq!(m.active_sources, 0);

    writer.shutdown_drain().expect("shutdown cleanly");
    assert!(!sidecar(&db, "-shm").exists());

    // After clean writer shutdown, DB lock is released and data survived.
    let reopened = ProfileStorage::open(
        &StaticResolver {
            path: db,
            key_byte: 0x6A,
        },
        pid,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen after shutdown");
    reopened.verify_integrity().expect("integrity ok");
    reopened.close().expect("close");
}

#[test]
fn limits_exact_plus_one_oversize_overflow_waiters_and_pre_copy_check() {
    let tmp = TempDirGuard::new("limits");
    let db = tmp.join("limits.db");
    let pid = ProfileId::new("prof-limits").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let exact_bytes = ENTRY_OVERHEAD_BYTES + 100;
    let cfg = WriterConfig {
        normal_max_commands: 2,
        normal_max_bytes: exact_bytes + ENTRY_OVERHEAD_BYTES,
        delivery_assign_max_commands: 2,
        delivery_assign_max_bytes: exact_bytes + ENTRY_OVERHEAD_BYTES,
        new_command_max_commands: 2,
        new_command_max_bytes: exact_bytes + ENTRY_OVERHEAD_BYTES,
        background_max_commands: 2,
        background_max_bytes: exact_bytes + ENTRY_OVERHEAD_BYTES,
        settlement_reserve_commands: 1,
        settlement_reserve_bytes: ENTRY_OVERHEAD_BYTES + 64,
        control_reserve_commands: 1,
        control_reserve_bytes: ENTRY_OVERHEAD_BYTES + 64,
        per_source_normal_max_commands: 2,
        per_source_normal_max_bytes: exact_bytes + ENTRY_OVERHEAD_BYTES,
        per_source_settlement_max_commands: 1,
        per_source_settlement_max_bytes: ENTRY_OVERHEAD_BYTES + 64,
        per_source_control_max_commands: 1,
        per_source_control_max_bytes: ENTRY_OVERHEAD_BYTES + 64,
        max_single_command_bytes: 120,
        max_sources: 2,
        max_pending_waiters: 1,
        metrics_window_samples: 64,
        ..WriterConfig::default()
    };
    cfg.validate().expect("custom cfg valid");

    let (writer, _gate) = open_test_writer(&db, &pid, OpenMode::CreateNew, cfg, stall.clone(), log);
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();

    // Pause writer inside first in-flight command (occupies 1 slot + ENTRY_OVERHEAD_BYTES).
    let g_blk = stall.arm_for_key("blocker");
    let blocker = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "blocker"),
        TestCmd::WriteOp {
            op_key: "blocker".to_owned(),
            tag: "blk".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_blk, TEST_WAIT);

    // Remaining normal byte budget is EXACTLY ENTRY_OVERHEAD_BYTES + 100.
    // Check overflow and oversize BEFORE copying.
    let copied = AtomicBool::new(false);
    let reserve_then_copy = |payload_len: usize, extra_buf: usize| -> Result<_, QueueError> {
        let mut s = spec(&pid, peer_a.clone(), WorkClass::NewCommand, "probe");
        s.extra_buffer_bytes = extra_buf;
        let permit = handle.try_reserve(s, payload_len)?;
        copied.store(true, Ordering::SeqCst);
        Ok(permit)
    };

    assert_eq!(
        reserve_then_copy(usize::MAX, 0).unwrap_err(),
        QueueError::SizeOverflow
    );
    assert_eq!(
        reserve_then_copy(usize::MAX - 10, 20).unwrap_err(),
        QueueError::SizeOverflow
    );
    assert_eq!(
        reserve_then_copy(121, 0).unwrap_err(),
        QueueError::CommandTooLarge
    );
    // extra_buffer_bytes must also count against max_single_command_bytes (60 + 61 == 121).
    assert_eq!(
        reserve_then_copy(60, 61).unwrap_err(),
        QueueError::CommandTooLarge
    );
    // Limit + 1 byte (60 + 41 + ENTRY_OVERHEAD_BYTES == remaining + 1) rejected pre-copy.
    assert_eq!(
        reserve_then_copy(60, 41).unwrap_err(),
        QueueError::ByteLimitExceeded
    );
    assert!(
        !copied.load(Ordering::SeqCst),
        "must reject before copying payload"
    );

    // Exact limit (60 + 40 + ENTRY_OVERHEAD_BYTES == remaining) succeeds and accounts bytes.
    let exact_permit = reserve_then_copy(60, 40).expect("exact limit must fit");
    assert!(copied.load(Ordering::SeqCst));
    assert_eq!(exact_permit.reserved_bytes(), exact_bytes);
    assert!(!format!("{exact_permit:?}").contains("probe"));

    // Count limit + 1 rejected while exact_permit holds the 2nd slot.
    assert_eq!(
        handle
            .try_reserve(
                spec(&pid, peer_a.clone(), WorkClass::NewCommand, "over-count"),
                0,
            )
            .unwrap_err(),
        QueueError::QueueFull
    );

    // Pending waiter slot limit (max_pending_waiters = 1) + WAITER_SLOT_BYTES accounted in total.
    let (w_tx, w_rx) = mpsc::channel();
    let h_wait = handle.clone();
    let pid_wait = pid.clone();
    let peer_wait = peer_a.clone();
    let waiter_thread = thread::spawn(move || {
        let res = h_wait.reserve_wait(
            spec(&pid_wait, peer_wait, WorkClass::NewCommand, "waiter-1"),
            0,
            Duration::from_secs(2),
        );
        let _ = w_tx.send(res.map(|_| ()));
    });
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while handle.metrics().pending_waiters == 0 {
        assert!(Instant::now() < wait_deadline, "waiter never entered queue");
        thread::yield_now();
    }
    let m_wait = handle.metrics();
    assert_eq!(m_wait.pending_waiters, 1);
    assert_eq!(m_wait.waiter_bytes, WAITER_SLOT_BYTES);
    assert_eq!(
        m_wait.profile_total_bytes,
        exact_bytes + ENTRY_OVERHEAD_BYTES + WAITER_SLOT_BYTES
    );
    // Second waiter rejected immediately with TooManyWaiters.
    assert_eq!(
        handle
            .reserve_wait(
                spec(&pid, peer_a.clone(), WorkClass::NewCommand, "waiter-2"),
                0,
                Duration::from_millis(50),
            )
            .unwrap_err(),
        QueueError::TooManyWaiters
    );

    // Dropping exact_permit without submitting immediately wakes waiter-1 and hands it the slot.
    drop(exact_permit);
    assert!(w_rx.recv_timeout(Duration::from_secs(2)).unwrap().is_ok());
    waiter_thread.join().unwrap();

    // Check payload exceeding declared reservation is rejected cleanly on submit_reserved.
    let small_permit = handle
        .try_reserve(
            spec(&pid, peer_a.clone(), WorkClass::NewCommand, "small-res"),
            4,
        )
        .expect("reserve 4 bytes");
    assert!(matches!(
        handle.submit_reserved(
            small_permit,
            TestCmd::WriteOp {
                op_key: "small-res".to_owned(),
                tag: "bad".to_owned(),
                payload: vec![1u8; 5],
                service_delay: Duration::ZERO,
            },
        ),
        Err(QueueError::InvalidWorkSpec(_))
    ));

    // Check a foreign-writer permit is rejected cleanly and returned to its own writer.
    let db2 = tmp.join("limits2.db");
    let pid2 = ProfileId::new("prof-limits-2").unwrap();
    let (writer2, _) = open_test_writer(
        &db2,
        &pid2,
        OpenMode::CreateNew,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let foreign_permit = writer2
        .handle()
        .try_reserve(
            spec(&pid2, peer_a.clone(), WorkClass::NewCommand, "foreign-p"),
            4,
        )
        .unwrap();
    assert!(matches!(
        handle.submit_reserved(
            foreign_permit,
            TestCmd::WriteOp {
                op_key: "foreign-p".to_owned(),
                tag: "bad".to_owned(),
                payload: vec![0u8; 4],
                service_delay: Duration::ZERO,
            },
        ),
        Err(QueueError::InvalidWorkSpec(_))
    ));
    assert_eq!(writer2.metrics().profile_total_commands, 0);
    writer2.shutdown_now().unwrap();

    stall.release();
    stall.wait_exited(g_blk, TEST_WAIT);
    assert!(matches!(
        blocker.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));

    let m = handle.metrics();
    assert_eq!(m.profile_total_commands, 0);
    assert_eq!(m.profile_total_bytes, 0);
    assert_eq!(m.pending_waiters, 0);
    assert_eq!(m.waiter_bytes, 0);
    assert_eq!(m.active_sources, 0);
    assert_eq!(m.pre_admission_total.size_overflow, 2);
    assert_eq!(m.pre_admission_total.command_too_large, 2);
    assert_eq!(m.pre_admission_total.byte_limit_exceeded, 1);
    assert_eq!(m.pre_admission_total.queue_full, 1);
    assert_eq!(m.pre_admission_total.too_many_waiters, 1);
    // Pre-admission rejections MUST stay excluded from admitted wait sample count.
    assert_eq!(m.class(WorkClass::NewCommand).sample_count, 1);

    writer.shutdown_drain().unwrap();
}

#[test]
fn two_peers_fairness_dependency_fifo_settlement_progress_and_control_priority() {
    let tmp = TempDirGuard::new("fairness");
    let db = tmp.join("fair.db");
    let pid = ProfileId::new("prof-fair").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let cfg = WriterConfig {
        normal_max_commands: 12,
        delivery_assign_max_commands: 6,
        new_command_max_commands: 6,
        background_max_commands: 6,
        per_source_normal_max_commands: 6,
        max_sources: 2,
        ..WriterConfig::default()
    };
    let (writer, _gate) = open_test_writer(&db, &pid, OpenMode::CreateNew, cfg, stall.clone(), log);
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let peer_b = SourceId::peer("peer-b").unwrap();
    let core_settle = SourceId::trusted_core("settle-worker").unwrap();
    let core_ctl = SourceId::trusted_core("ctl-worker").unwrap();

    let g_blk = stall.arm_for_key("blk");
    let blocker = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "blk"),
        TestCmd::WriteOp {
            op_key: "blk".to_owned(),
            tag: "blk".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_blk, TEST_WAIT);

    // Peer A fills the entire remaining NewCommand cap (5 queued + 1 in-flight = 6).
    let mut handles = Vec::new();
    for i in 1..=3 {
        handles.push(submit_ok(
            &handle,
            spec(
                &pid,
                peer_a.clone(),
                WorkClass::NewCommand,
                &format!("a{i}"),
            ),
            TestCmd::WriteOp {
                op_key: format!("a{i}"),
                tag: "A".to_owned(),
                payload: Vec::new(),
                service_delay: Duration::ZERO,
            },
        ));
    }
    // Peer B submits 1 DeliveryAssign dependent on Peer A's ordering key, then Peer A queues a4.
    let ord_key = OrderingKey::new("shared-task-1").unwrap();
    let mut s_a_dep = spec(&pid, peer_a.clone(), WorkClass::NewCommand, "dep-1");
    s_a_dep.ordering_key = Some(ord_key.clone());
    handles.push(submit_ok(
        &handle,
        s_a_dep,
        TestCmd::WriteOp {
            op_key: "dep-1".to_owned(),
            tag: "DEP1".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    ));
    let mut s_b_dep = spec(&pid, peer_b.clone(), WorkClass::DeliveryAssign, "dep-2");
    s_b_dep.ordering_key = Some(ord_key.clone());
    handles.push(submit_ok(
        &handle,
        s_b_dep,
        TestCmd::WriteOp {
            op_key: "dep-2".to_owned(),
            tag: "DEP2".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    ));
    handles.push(submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "a5"),
        TestCmd::WriteOp {
            op_key: "a5".to_owned(),
            tag: "A".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    ));
    // NewCommand is now at exact cap (6/6) -> extra NewCommand fails closed.
    assert_eq!(
        handle
            .try_reserve(
                spec(&pid, peer_b.clone(), WorkClass::NewCommand, "b-overflow"),
                0,
            )
            .unwrap_err(),
        QueueError::QueueFull
    );

    // Even with max_sources == 2 already full (peer-a, peer-b) AND NewCommand 100% full,
    // Settlement and Control from distinct trusted core sources succeed via dedicated reserves.
    let mut s_settle = spec(&pid, core_settle, WorkClass::Settlement, "settle-1");
    s_settle.ordering_key = Some(ord_key);
    handles.push(submit_ok(
        &handle,
        s_settle,
        TestCmd::WriteOp {
            op_key: "settle-1".to_owned(),
            tag: "S".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    ));
    handles.push(submit_ok(
        &handle,
        spec(&pid, core_ctl.clone(), WorkClass::Control, "ctl-1"),
        TestCmd::WriteOp {
            op_key: "ctl-1".to_owned(),
            tag: "C".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    ));

    stall.release();
    stall.wait_exited(g_blk, TEST_WAIT);
    assert!(matches!(
        blocker.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    for sh in handles {
        assert!(matches!(
            sh.wait_timeout(TEST_WAIT),
            SubmitOutcome::Committed { .. }
        ));
    }

    let order = match submit_ok(
        &handle,
        spec(&pid, core_ctl, WorkClass::Control, "read-order"),
        TestCmd::ReadLogOrder,
    )
    .wait_timeout(TEST_WAIT)
    {
        SubmitOutcome::Committed {
            value: TestOut::Order(v),
            ..
        } => v,
        other => panic!("expected ReadLogOrder committed, got {other:?}"),
    };

    // Blocker ran first; Control ran IMMEDIATELY next (index 1, 0 intervening non-control items).
    assert_eq!(order[0], "blk:blk");
    assert_eq!(order[1], "C:ctl-1");
    // Settlement progressed right away even though NewCommand was 100% full and shared ord_key.
    let settle_pos = order.iter().position(|e| e == "S:settle-1").unwrap();
    assert!(
        settle_pos <= 3,
        "Settlement must progress ahead of flooded NewCommand; got order={order:?}"
    );
    // Dependent ops kept strict FIFO order (`dep-1` strictly before `dep-2`).
    let dep1_pos = order.iter().position(|e| e == "DEP1:dep-1").unwrap();
    let dep2_pos = order.iter().position(|e| e == "DEP2:dep-2").unwrap();
    assert!(dep1_pos < dep2_pos, "dependent FIFO violated: {order:?}");

    writer.shutdown_drain().unwrap();
}

#[test]
fn two_peers_round_robin_prevents_starvation_within_bounded_turns() {
    let tmp = TempDirGuard::new("rr");
    let db = tmp.join("rr.db");
    let pid = ProfileId::new("prof-rr").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        log,
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let peer_b = SourceId::peer("peer-b").unwrap();
    let core_ctl = SourceId::trusted_core("ctl").unwrap();

    let g_blk = stall.arm_for_key("blk");
    let blocker = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "blk"),
        TestCmd::WriteOp {
            op_key: "blk".to_owned(),
            tag: "blk".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_blk, TEST_WAIT);

    let mut handles = Vec::new();
    for i in 1..=5 {
        handles.push(submit_ok(
            &handle,
            spec(
                &pid,
                peer_a.clone(),
                WorkClass::NewCommand,
                &format!("a{i}"),
            ),
            TestCmd::WriteOp {
                op_key: format!("a{i}"),
                tag: "A".to_owned(),
                payload: Vec::new(),
                service_delay: Duration::ZERO,
            },
        ));
    }
    handles.push(submit_ok(
        &handle,
        spec(&pid, peer_b, WorkClass::NewCommand, "b1"),
        TestCmd::WriteOp {
            op_key: "b1".to_owned(),
            tag: "B".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    ));

    stall.release();
    stall.wait_exited(g_blk, TEST_WAIT);
    assert!(matches!(
        blocker.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    for sh in handles {
        assert!(matches!(
            sh.wait_timeout(TEST_WAIT),
            SubmitOutcome::Committed { .. }
        ));
    }

    let order = match submit_ok(
        &handle,
        spec(&pid, core_ctl, WorkClass::Control, "read-rr"),
        TestCmd::ReadLogOrder,
    )
    .wait_timeout(TEST_WAIT)
    {
        SubmitOutcome::Committed {
            value: TestOut::Order(v),
            ..
        } => v,
        other => panic!("expected order, got {other:?}"),
    };
    let b_pos = order.iter().position(|e| e == "B:b1").unwrap();
    // With 2 active peers in NewCommand RR, Peer B waits at most 1 Peer A turn (index <= 2).
    assert!(
        b_pos <= 2,
        "Peer B starved beyond 1 RR turn: order={order:?}"
    );
    writer.shutdown_drain().unwrap();
}

#[test]
fn cancel_before_start_vs_before_commit_timeout_disconnect_and_reconcile_by_key() {
    let tmp = TempDirGuard::new("cancel");
    let db = tmp.join("cancel.db");
    let pid = ProfileId::new("prof-cancel").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let cfg = WriterConfig {
        overrun_thresholds_ns: [1_000_000; 5], // 1 ms SLA to verify overrun recording
        ..WriterConfig::default()
    };
    let (writer, _gate) = open_test_writer(&db, &pid, OpenMode::CreateNew, cfg, stall.clone(), log);
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let core_ctl = SourceId::trusted_core("reconcile").unwrap();

    // Case A/B/C: Writer stalled on blocker; queued cancel, disconnect drop, and timeout.
    let g1 = stall.arm_for_key("in-flight-1");
    let mut in_flight = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "in-flight-1"),
        TestCmd::WriteOp {
            op_key: "in-flight-1".to_owned(),
            tag: "inflight".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g1, TEST_WAIT);

    // A: Explicit cancel before start.
    let mut queued_cancel = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "cancel-me"),
        TestCmd::WriteOp {
            op_key: "cancel-me".to_owned(),
            tag: "no".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    assert_eq!(
        queued_cancel.cancel(),
        CancelResult::CancelledBeforeStart {
            operation_key: OperationKey::new("cancel-me").unwrap(),
        }
    );
    assert_eq!(
        queued_cancel.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("cancel-me").unwrap(),
            reason: CancelReason::CallerCancelled,
        }
    );

    // B: Disconnect (Drop) while still queued frees capacity immediately.
    let queued_drop = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "drop-me"),
        TestCmd::WriteOp {
            op_key: "drop-me".to_owned(),
            tag: "no".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    assert_eq!(handle.metrics().class(WorkClass::NewCommand).depth, 1);
    drop(queued_drop);
    assert_eq!(handle.metrics().class(WorkClass::NewCommand).depth, 0);

    // C: Timeout while still queued -> CancelledBeforeStart(DeadlineExpired) + metrics recorded.
    let queued_timeout = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "expire-me"),
        TestCmd::WriteOp {
            op_key: "expire-me".to_owned(),
            tag: "no".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    assert_eq!(
        queued_timeout.wait_timeout(Duration::from_millis(15)),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("expire-me").unwrap(),
            reason: CancelReason::DeadlineExpired,
        }
    );

    // D: Attempting to cancel or timeout in-flight (before-commit) reports AlreadyDispatched /
    //    UncertainOutcome, never a false absence of DB effect.
    assert_eq!(in_flight.cancel(), CancelResult::AlreadyDispatched);
    assert_eq!(
        in_flight.wait_timeout(Duration::from_millis(15)),
        SubmitOutcome::UncertainOutcome {
            operation_key: OperationKey::new("in-flight-1").unwrap(),
            reason: UncertaintyReason::TimeoutAfterDispatch,
        }
    );
    stall.release();
    stall.wait_exited(g1, TEST_WAIT);

    // E: Dropped handle while in-flight commits durably and increments response_lost.
    let g2 = stall.arm_for_key("drop-inflight");
    let drop_inflight = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "drop-inflight"),
        TestCmd::WriteOp {
            op_key: "drop-inflight".to_owned(),
            tag: "lost".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g2, TEST_WAIT);
    drop(drop_inflight);
    stall.release();
    stall.wait_exited(g2, TEST_WAIT);

    // Reconcile all keys via the same single-owner SQLCipher writer.
    let read_key = |k: &str| match submit_ok(
        &handle,
        spec(
            &pid,
            core_ctl.clone(),
            WorkClass::Control,
            &format!("r-{k}"),
        ),
        TestCmd::ReadOp {
            op_key: k.to_owned(),
        },
    )
    .wait_timeout(TEST_WAIT)
    {
        SubmitOutcome::Committed {
            value: TestOut::Found(v),
            ..
        } => v,
        other => panic!("reconcile read failed for {k}: {other:?}"),
    };

    assert_eq!(read_key("cancel-me"), None);
    assert_eq!(read_key("drop-me"), None);
    assert_eq!(read_key("expire-me"), None);
    assert_eq!(read_key("in-flight-1"), Some("inflight".to_owned()));
    assert_eq!(read_key("drop-inflight"), Some("lost".to_owned()));

    // F: Real SQLCipher COMMIT failure via DEFERRABLE INITIALLY DEFERRED foreign key.
    let fk_out = submit_ok(
        &handle,
        spec(&pid, peer_a, WorkClass::NewCommand, "fk-fail"),
        TestCmd::FailAtCommitDeferredFk {
            op_key: "fk-fail".to_owned(),
        },
    )
    .wait_timeout(TEST_WAIT);
    assert_eq!(
        fk_out,
        SubmitOutcome::UncertainOutcome {
            operation_key: OperationKey::new("fk-fail").unwrap(),
            reason: UncertaintyReason::FailedDuringCommit,
        }
    );
    assert_eq!(read_key("fk-fail"), None);

    let nc = *handle.metrics().class(WorkClass::NewCommand);
    assert_eq!(nc.cancelled_before_start, 3);
    assert_eq!(nc.completed_committed, 2);
    assert_eq!(nc.response_lost, 2);
    assert_eq!(nc.timeouts, 2);
    assert_eq!(nc.uncertain_outcomes, 3);
    assert!(nc.overruns >= 1);

    writer.shutdown_drain().unwrap();
}

#[test]
fn background_coalescing_never_evicts_committed_or_inflight_and_rejects_non_background() {
    let tmp = TempDirGuard::new("coalesce");
    let db = tmp.join("coalesce.db");
    let pid = ProfileId::new("prof-coal").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        log,
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer = SourceId::peer("peer-bg").unwrap();
    let core = SourceId::trusted_core("core-bg").unwrap();
    let ck = CoalesceKey::new("status-card").unwrap();

    // Non-Background classes cannot coalesce.
    for (src, class) in [
        (core.clone(), WorkClass::Control),
        (core.clone(), WorkClass::Settlement),
        (peer.clone(), WorkClass::DeliveryAssign),
        (peer.clone(), WorkClass::NewCommand),
    ] {
        let mut s = spec(&pid, src, class, "bad-coal");
        s.coalesce = CoalescePolicy::ReplacePending(ck.clone());
        assert!(matches!(
            handle.try_reserve(s, 0),
            Err(QueueError::InvalidWorkSpec(_))
        ));
    }

    // Coalescing cannot be combined with ordering_key (preserves dependent FIFO ordering).
    let mut s_ord_coal = spec(&pid, peer.clone(), WorkClass::Background, "bg-ord-coal");
    s_ord_coal.coalesce = CoalescePolicy::ReplacePending(ck.clone());
    s_ord_coal.ordering_key = Some(OrderingKey::new("dep-x").unwrap());
    assert!(matches!(
        handle.try_reserve(s_ord_coal, 0),
        Err(QueueError::InvalidWorkSpec(_))
    ));

    // Non-recoverable Background cannot coalesce.
    let mut s_nonrec = spec(&pid, peer.clone(), WorkClass::Background, "bg-nonrec");
    s_nonrec.coalesce = CoalescePolicy::ReplacePending(ck.clone());
    let p_nonrec = handle.try_reserve(s_nonrec, 0).unwrap();
    assert!(matches!(
        handle.submit_reserved(
            p_nonrec,
            TestCmd::WriteBackground {
                op_key: "bg-nonrec".to_owned(),
                tag: "bg".to_owned(),
                payload: Vec::new(),
                recoverable: false,
            },
        ),
        Err(QueueError::InvalidWorkSpec(_))
    ));

    // Start bg-inflight (must NOT be evicted/coalesced while in-flight).
    let g_inf = stall.arm_for_key("bg-inflight");
    let mut s_inf = spec(&pid, peer.clone(), WorkClass::Background, "bg-inflight");
    s_inf.coalesce = CoalescePolicy::ReplacePending(ck.clone());
    let h_inf = submit_ok(
        &handle,
        s_inf,
        TestCmd::WriteBackground {
            op_key: "bg-inflight".to_owned(),
            tag: "v0".to_owned(),
            payload: Vec::new(),
            recoverable: true,
        },
    );
    stall.wait_entered(g_inf, TEST_WAIT);

    // Queue v1, wait briefly, then replace with v2 (same coalesce key) -> v1 superseded, v2 kept,
    // in-flight untouched, and oldest_wait_ns / max_gap_ns do not reset across coalescing.
    let mut s_v1 = spec(&pid, peer.clone(), WorkClass::Background, "bg-v1");
    s_v1.coalesce = CoalescePolicy::ReplacePending(ck.clone());
    let h_v1 = submit_ok(
        &handle,
        s_v1,
        TestCmd::WriteBackground {
            op_key: "bg-v1".to_owned(),
            tag: "v1".to_owned(),
            payload: vec![1u8; 32],
            recoverable: true,
        },
    );
    thread::sleep(Duration::from_millis(20));
    let before_coal = *handle.metrics().class(WorkClass::Background);
    let mut s_v2 = spec(&pid, peer, WorkClass::Background, "bg-v2");
    s_v2.coalesce = CoalescePolicy::ReplacePending(ck);
    let h_v2 = submit_ok(
        &handle,
        s_v2,
        TestCmd::WriteBackground {
            op_key: "bg-v2".to_owned(),
            tag: "v2".to_owned(),
            payload: vec![2u8; 16],
            recoverable: true,
        },
    );
    let after_coal = *handle.metrics().class(WorkClass::Background);
    assert!(
        after_coal.oldest_wait_ns >= before_coal.oldest_wait_ns,
        "oldest_wait_ns reset on coalescing: before={} after={}",
        before_coal.oldest_wait_ns,
        after_coal.oldest_wait_ns
    );
    assert!(
        after_coal.max_gap_ns >= before_coal.max_gap_ns,
        "max_gap_ns reset on coalescing: before={} after={}",
        before_coal.max_gap_ns,
        after_coal.max_gap_ns
    );

    assert_eq!(
        h_v1.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("bg-v1").unwrap(),
            reason: CancelReason::CoalescedSuperseded,
        }
    );

    stall.release();
    stall.wait_exited(g_inf, TEST_WAIT);
    assert!(matches!(
        h_inf.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert!(matches!(
        h_v2.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));

    let order = match submit_ok(
        &handle,
        spec(&pid, core, WorkClass::Control, "read-coal"),
        TestCmd::ReadLogOrder,
    )
    .wait_timeout(TEST_WAIT)
    {
        SubmitOutcome::Committed {
            value: TestOut::Order(v),
            ..
        } => v,
        other => panic!("expected order, got {other:?}"),
    };
    assert_eq!(order, vec!["v0:bg-inflight", "v2:bg-v2"]);
    assert_eq!(
        handle
            .metrics()
            .class(WorkClass::Background)
            .coalesced_replaced,
        1
    );

    writer.shutdown_drain().unwrap();
}

#[test]
fn admission_gate_fast_stop_disk_full_commit_fail_repeated_stop_and_restart() {
    let tmp = TempDirGuard::new("stop");
    let db = tmp.join("stop.db");
    let pid = ProfileId::new("prof-stop").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let cfg = WriterConfig {
        normal_max_commands: 1,
        new_command_max_commands: 1,
        delivery_assign_max_commands: 1,
        background_max_commands: 1,
        per_source_normal_max_commands: 1,
        max_pending_waiters: 1,
        ..WriterConfig::default()
    };
    let (writer, gate) = open_test_writer(&db, &pid, OpenMode::CreateNew, cfg, stall.clone(), log);
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer = SourceId::peer("peer-1").unwrap();
    let core = SourceId::trusted_core("core-stop").unwrap();

    // Stall writer on a single in-flight NewCommand (normal pool now 100% full).
    let g_stalled = stall.arm_for_key("stalled");
    let stalled = submit_ok(
        &handle,
        spec(&pid, peer.clone(), WorkClass::NewCommand, "stalled"),
        TestCmd::WriteOp {
            op_key: "stalled".to_owned(),
            tag: "stalled".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_stalled, TEST_WAIT);

    // Spawn a blocked waiter on NewCommand to verify gate close wakes it immediately.
    let (w_tx, w_rx) = mpsc::channel();
    let h_w = handle.clone();
    let pid_w = pid.clone();
    let peer_w = peer.clone();
    let waiter = thread::spawn(move || {
        let res = h_w.reserve_wait(
            spec(&pid_w, peer_w, WorkClass::NewCommand, "wait-gate"),
            0,
            Duration::from_secs(5),
        );
        let _ = w_tx.send(res.map(|_| ()));
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while handle.metrics().pending_waiters == 0 {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }

    // Close gate while writer is completely stalled -> immediate, non-blocking, unpersisted.
    let s1 = gate.close_admissions();
    assert!(!s1.is_open);
    assert_eq!(s1.phase, GatePhase::ClosedPendingPersist);
    assert_eq!(s1.stop_epoch, 1);
    assert!(!s1.durably_persisted);
    assert_eq!(
        w_rx.recv_timeout(Duration::from_millis(500)).unwrap(),
        Err(QueueError::AdmissionClosed)
    );
    waiter.join().unwrap();

    // Repeated stop while writer still stalled stays closed and unpersisted.
    let s2 = gate.close_admissions();
    assert!(s2.already_closed);
    assert!(!s2.durably_persisted);
    assert_eq!(s2.stop_requests, 2);

    // All new normal/delivery/background work rejected immediately.
    for class in [
        WorkClass::NewCommand,
        WorkClass::DeliveryAssign,
        WorkClass::Background,
    ] {
        assert_eq!(
            handle
                .try_reserve(spec(&pid, peer.clone(), class, "blocked"), 0)
                .unwrap_err(),
            QueueError::AdmissionClosed
        );
    }

    // 1. Control stop hits DiskFull before commit -> RolledBackBeforeCommit + gate ClosedPersistFailed.
    let stop_disk_full = submit_ok(
        &handle,
        spec(&pid, core.clone(), WorkClass::Control, "stop-diskfull"),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: true,
            fail_at_commit_fk: false,
        },
    );
    stall.release();
    stall.wait_exited(g_stalled, TEST_WAIT);
    assert!(matches!(
        stalled.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(
        stop_disk_full.wait_timeout(TEST_WAIT),
        SubmitOutcome::RolledBackBeforeCommit {
            operation_key: OperationKey::new("stop-diskfull").unwrap(),
            error: StorageError::Database {
                code: 13,
                extended_code: 13,
                message: "disk full",
            },
        }
    );
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersistFailed);
    assert!(!gate.snapshot().durably_persisted);
    assert!(gate.reopen_if_persisted(&core, 1).is_err());

    // 2. Control stop fails at real SQLCipher COMMIT (deferred FK) -> UncertainOutcome + unpersisted.
    let stop_fk = submit_ok(
        &handle,
        spec(&pid, core.clone(), WorkClass::Control, "stop-fk"),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: false,
            fail_at_commit_fk: true,
        },
    );
    assert_eq!(
        stop_fk.wait_timeout(TEST_WAIT),
        SubmitOutcome::UncertainOutcome {
            operation_key: OperationKey::new("stop-fk").unwrap(),
            reason: UncertaintyReason::FailedDuringCommit,
        }
    );
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersistFailed);
    assert!(!gate.snapshot().durably_persisted);

    // 3. Retry Control stop -> commits durably in SQLCipher, only then durably_persisted == true.
    let stop_ok = submit_ok(
        &handle,
        spec(&pid, core.clone(), WorkClass::Control, "stop-ok"),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: false,
            fail_at_commit_fk: false,
        },
    );
    assert!(matches!(
        stop_ok.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersisted);
    assert!(gate.snapshot().durably_persisted);

    // 4. Stale stop_epoch while ClosedPersisted is rejected without regressing phase.
    let stale_closed_permit = handle
        .try_reserve(
            spec(&pid, core.clone(), WorkClass::Control, "stop-stale-closed"),
            0,
        )
        .unwrap();
    assert!(matches!(
        handle.submit_reserved(
            stale_closed_permit,
            TestCmd::PersistStop {
                epoch: 1,
                fail_disk_full: true,
                fail_at_commit_fk: false,
            },
        ),
        Err(QueueError::InvalidWorkSpec(_))
    ));
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersisted);
    assert!(gate.snapshot().durably_persisted);

    // 5. Only trusted core with exact persisted epoch may reopen the gate.
    assert_eq!(
        gate.reopen_if_persisted(&peer, 1),
        Err(QueueError::UnauthorizedControl)
    );
    assert!(gate.reopen_if_persisted(&core, 2).is_err());
    assert!(gate.reopen_if_persisted(&core, 1).unwrap().is_open);

    // 6. Stale stop_epoch after reopen is rejected and never re-closes or corrupts gate state.
    let stale_open_permit = handle
        .try_reserve(
            spec(&pid, core.clone(), WorkClass::Control, "stop-stale-open"),
            0,
        )
        .unwrap();
    assert!(matches!(
        handle.submit_reserved(
            stale_open_permit,
            TestCmd::PersistStop {
                epoch: 1,
                fail_disk_full: true,
                fail_at_commit_fk: false,
            },
        ),
        Err(QueueError::InvalidWorkSpec(_))
    ));
    let after_stale = gate.snapshot();
    assert!(after_stale.is_open);
    assert_eq!(after_stale.phase, GatePhase::Open);
    assert!(after_stale.durably_persisted);
    assert!(handle
        .try_reserve(spec(&pid, peer, WorkClass::NewCommand, "reopened-ok"), 0)
        .is_ok());

    // Restart: reopen encrypted SQLCipher file, restore closed gate before admission, and verify.
    writer.shutdown_drain().unwrap();
    let (writer2, gate2) = open_test_writer(
        &db,
        &pid,
        OpenMode::OpenExisting,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    assert_restored_closed_gate(&writer2.handle(), &gate2, &pid, 1);
    let read_stop = submit_ok(
        &writer2.handle(),
        spec(&pid, core, WorkClass::Control, "read-stop"),
        TestCmd::ReadStopEpoch,
    )
    .wait_timeout(TEST_WAIT);
    assert_eq!(
        read_stop,
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("read-stop").unwrap(),
            value: TestOut::StopEpoch(Some(1)),
        }
    );
    assert!(!sidecar(&db, "-shm").exists());
    writer2.shutdown_drain().unwrap();
}

#[test]
fn writer_panic_marks_faulted_returns_uncertain_and_drains_queued() {
    let tmp = TempDirGuard::new("panic");
    let db = tmp.join("panic.db");
    let pid = ProfileId::new("prof-panic").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        log,
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer = SourceId::peer("peer-p").unwrap();
    let g_pre = stall.arm_for_key("pre-panic");
    let pre = submit_ok(
        &handle,
        spec(&pid, peer.clone(), WorkClass::NewCommand, "pre-panic"),
        TestCmd::WriteOp {
            op_key: "pre-panic".to_owned(),
            tag: "ok".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_pre, TEST_WAIT);

    let panic_h = submit_ok(
        &handle,
        spec(&pid, peer.clone(), WorkClass::NewCommand, "boom"),
        TestCmd::TriggerPanic,
    );
    // Queued behind the panicking command in the same peer FIFO deque -> cancelled cleanly.
    let queued_after = submit_ok(
        &handle,
        spec(&pid, peer.clone(), WorkClass::NewCommand, "after-boom"),
        TestCmd::WriteOp {
            op_key: "after-boom".to_owned(),
            tag: "after".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );

    stall.release();
    stall.wait_exited(g_pre, TEST_WAIT);
    assert!(matches!(
        pre.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(
        panic_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::UncertainOutcome {
            operation_key: OperationKey::new("boom").unwrap(),
            reason: UncertaintyReason::WriterPanickedDuringExecution,
        }
    );
    assert_eq!(
        queued_after.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("after-boom").unwrap(),
            reason: CancelReason::WriterShutdown,
        }
    );
    assert!(!handle.metrics().writer_alive);
    assert_eq!(
        handle
            .try_reserve(spec(&pid, peer, WorkClass::NewCommand, "late"), 0)
            .unwrap_err(),
        QueueError::WriterStopped
    );

    writer.shutdown_now().unwrap();
    // File lock was released cleanly and database remains intact.
    let reopened = ProfileStorage::open(
        &StaticResolver {
            path: db,
            key_byte: 0x6A,
        },
        pid,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen after writer panic");
    reopened.verify_integrity().expect("integrity ok");
    reopened.close().unwrap();
}

#[test]
fn submit_reserved_metadata_panic_releases_quota_and_single_control_slot() {
    let tmp = TempDirGuard::new("meta-panic");
    let db = tmp.join("meta-panic.db");
    let pid = ProfileId::new("prof-meta-panic").unwrap();
    let cfg = WriterConfig {
        control_reserve_commands: 1,
        control_reserve_bytes: ENTRY_OVERHEAD_BYTES + 64,
        per_source_control_max_commands: 1,
        per_source_control_max_bytes: ENTRY_OVERHEAD_BYTES + 64,
        max_single_command_bytes: 64,
        ..WriterConfig::default()
    };
    cfg.validate().expect("metadata-panic cfg valid");
    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        cfg,
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let handle = writer.handle();
    init_schema(&handle, &pid);
    let core = SourceId::trusted_core("core-meta").unwrap();
    let payload_len = 24usize;

    for (idx, (kind, expected_msg)) in [
        (
            MetaPanic::PayloadBytes,
            "synthetic panic reading command payload_bytes",
        ),
        (
            MetaPanic::ControlStopEpoch,
            "synthetic panic reading command control_stop_epoch",
        ),
        (
            MetaPanic::RecoverableBackground,
            "synthetic panic reading command is_recoverable_background",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let before = handle.metrics();
        let permit = handle
            .try_reserve(
                spec(
                    &pid,
                    core.clone(),
                    WorkClass::Control,
                    &format!("meta-{idx}"),
                ),
                payload_len,
            )
            .expect("sole Control slot must be reservable");
        assert_eq!(permit.reserved_bytes(), ENTRY_OVERHEAD_BYTES + payload_len);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle.submit_reserved(permit, TestCmd::MetadataPanic { kind, payload_len })
        }));
        let payload = unwind
            .err()
            .expect("metadata panic must unwind out of submit_reserved");
        let msg = payload.downcast_ref::<&str>().copied().unwrap_or_default();
        assert_eq!(msg, expected_msg, "wrong panic site for {kind:?}");

        let after = handle.metrics();
        assert_eq!(after.profile_total_commands, 0);
        assert_eq!(after.profile_total_bytes, 0);
        assert_eq!(after.control_reserve_commands, 0);
        assert_eq!(after.control_reserve_bytes, 0);
        assert_eq!(after.pending_waiters, 0);
        assert_eq!(after.waiter_bytes, 0);
        assert_eq!(after.active_sources, 0);
        assert_eq!(after.pre_admission_total, before.pre_admission_total);
        let cm = after.class(WorkClass::Control);
        assert_eq!(cm.depth, 0);
        assert_eq!(cm.in_flight, 0);
        assert_eq!(cm.reserved_commands, 0);
        assert_eq!(cm.bytes, 0);
        assert_eq!(
            cm.admitted_total,
            before.class(WorkClass::Control).admitted_total
        );

        // The single Control slot is reusable through the real writer path after each unwind.
        let done = submit_ok(
            &handle,
            spec(
                &pid,
                core.clone(),
                WorkClass::Control,
                &format!("ctl-after-meta-{idx}"),
            ),
            TestCmd::ReadStopEpoch,
        );
        assert!(matches!(
            done.wait_timeout(TEST_WAIT),
            SubmitOutcome::Committed { .. }
        ));
        let settled = handle.metrics();
        assert_eq!(settled.profile_total_commands, 0);
        assert_eq!(settled.profile_total_bytes, 0);
        assert_eq!(settled.control_reserve_commands, 0);
        assert_eq!(settled.control_reserve_bytes, 0);
        assert_eq!(settled.active_sources, 0);
        let settled_cm = settled.class(WorkClass::Control);
        assert_eq!(settled_cm.depth, 0);
        assert_eq!(settled_cm.in_flight, 0);
        assert_eq!(settled_cm.reserved_commands, 0);
        assert_eq!(settled_cm.bytes, 0);
    }
    writer.shutdown_drain().unwrap();
}

#[test]
fn stream_vs_burst_default_calibration_and_metrics_privacy() {
    let tmp = TempDirGuard::new("calib");
    let db_stream = tmp.join("stream.db");
    let db_burst = tmp.join("burst.db");
    let pid_stream = ProfileId::new("prof-stream").unwrap();
    let pid_burst = ProfileId::new("prof-burst").unwrap();
    let peer = SourceId::peer("peer-load").unwrap();
    let core_gate = SourceId::trusted_core("burst-gate").unwrap();
    let secret_marker = "SYNTH_WRITER_SECRET_PAYLOAD_DO_NOT_LEAK_9F3A";
    let entry_bytes = ENTRY_OVERHEAD_BYTES + secret_marker.len();

    let count = 24usize;
    let count_u64 = u64::try_from(count).expect("count fits u64");
    let service_delay = Duration::from_millis(3);
    let service_delay_ns = u64::try_from(service_delay.as_nanos()).expect("delay fits u64");
    // Stream enforces both actual completion of each previous command and >= 12 ms spacing
    // between sends, keeping queue depth non-accumulating even when SQLCipher COMMIT
    // (`synchronous = FULL`) varies across machines/CI runners.
    let interval = Duration::from_millis(12);

    // 1. Steady stream with default WriterConfig bounds (count=24 < per-source cap 32).
    let (w_stream, _) = open_test_writer(
        &db_stream,
        &pid_stream,
        OpenMode::CreateNew,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let hs = w_stream.handle();
    init_schema(&hs, &pid_stream);
    for i in 0..count {
        let send_started = Instant::now();
        let sh = submit_ok(
            &hs,
            spec(
                &pid_stream,
                peer.clone(),
                WorkClass::NewCommand,
                &format!("s-{i}"),
            ),
            TestCmd::WriteOp {
                op_key: format!("s-{i}"),
                tag: "stream".to_owned(),
                payload: secret_marker.as_bytes().to_vec(),
                service_delay,
            },
        );
        assert!(matches!(
            sh.wait_timeout(TEST_WAIT),
            SubmitOutcome::Committed { .. }
        ));
        let mid = hs.metrics();
        let mid_nc = *mid.class(WorkClass::NewCommand);
        assert_eq!(mid_nc.depth, 0);
        assert_eq!(mid_nc.in_flight, 0);
        assert_eq!(mid_nc.reserved_commands, 0);
        assert_eq!(mid_nc.bytes, 0);
        assert_eq!(mid.profile_total_commands, 0);
        assert_eq!(mid.profile_total_bytes, 0);
        if i + 1 < count {
            thread::sleep(interval.saturating_sub(send_started.elapsed()));
        }
    }
    let m_stream = hs.metrics();

    // 2. Simultaneous burst of the exact same command count and service delay.
    // Hold the writer with a separate Control blocker so all `count` NewCommand entries are
    // queued simultaneously without polluting NewCommand class metrics.
    let burst_stall = StallGate::default();
    let (w_burst, _) = open_test_writer(
        &db_burst,
        &pid_burst,
        OpenMode::CreateNew,
        WriterConfig::default(),
        burst_stall.clone(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let _burst_release = AutoReleaseGuard(burst_stall.clone());
    let hb = w_burst.handle();
    init_schema(&hb, &pid_burst);

    let g_blk = burst_stall.arm_for_key("burst-gate");
    let blocker = submit_ok(
        &hb,
        spec(&pid_burst, core_gate, WorkClass::Control, "burst-gate"),
        TestCmd::WriteOp {
            op_key: "burst-gate".to_owned(),
            tag: "gate".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    burst_stall.wait_entered(g_blk, TEST_WAIT);

    let mut burst_handles = Vec::with_capacity(count);
    for i in 0..count {
        burst_handles.push(submit_ok(
            &hb,
            spec(
                &pid_burst,
                peer.clone(),
                WorkClass::NewCommand,
                &format!("b-{i}"),
            ),
            TestCmd::WriteOp {
                op_key: format!("b-{i}"),
                tag: "burst".to_owned(),
                payload: secret_marker.as_bytes().to_vec(),
                service_delay,
            },
        ));
    }

    let m_burst_queued = hb.metrics();
    let cb_queued = *m_burst_queued.class(WorkClass::NewCommand);
    assert_eq!(cb_queued.depth, count);
    assert_eq!(cb_queued.in_flight, 0);
    assert_eq!(cb_queued.reserved_commands, 0);
    assert_eq!(cb_queued.bytes, count * entry_bytes);
    assert_eq!(cb_queued.admitted_total, count_u64);
    assert_eq!(cb_queued.sample_count, 0);
    assert_eq!(cb_queued.total_wait_observations, 0);
    assert_eq!(m_burst_queued.class(WorkClass::Control).in_flight, 1);
    assert_eq!(m_burst_queued.profile_total_commands, count + 1);
    assert_eq!(m_burst_queued.peak_total_commands, count + 1);
    assert_eq!(
        m_burst_queued.peak_total_bytes,
        ENTRY_OVERHEAD_BYTES + count * entry_bytes
    );
    assert_eq!(m_burst_queued.pre_admission_total.total_rejected, 0);

    burst_stall.release();
    burst_stall.wait_exited(g_blk, TEST_WAIT);
    assert!(matches!(
        blocker.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    for sh in burst_handles {
        assert!(matches!(
            sh.wait_timeout(TEST_WAIT),
            SubmitOutcome::Committed { .. }
        ));
    }
    let m_burst = hb.metrics();

    let cs = *m_stream.class(WorkClass::NewCommand);
    let cb = *m_burst.class(WorkClass::NewCommand);
    let queued_count = cb_queued.depth;
    assert_eq!(m_stream.class(WorkClass::Control).completed_committed, 1);
    assert_eq!(m_burst.class(WorkClass::Control).completed_committed, 2);
    assert_eq!(m_stream.peak_total_commands, 1);
    assert_eq!(m_stream.peak_total_bytes, entry_bytes);
    assert_eq!(m_stream.profile_total_commands, 0);
    assert_eq!(m_stream.profile_total_bytes, 0);
    assert_eq!(m_stream.active_sources, 0);
    assert_eq!(m_burst.profile_total_commands, 0);
    assert_eq!(m_burst.profile_total_bytes, 0);
    assert_eq!(m_burst.active_sources, 0);
    assert_eq!(m_burst.peak_total_commands, queued_count + 1);
    assert!(
        m_burst.peak_total_commands > m_stream.peak_total_commands,
        "burst peak ({}) must exceed stream peak ({})",
        m_burst.peak_total_commands,
        m_stream.peak_total_commands
    );

    for cs in [cs, cb] {
        assert_eq!(cs.depth, 0);
        assert_eq!(cs.in_flight, 0);
        assert_eq!(cs.reserved_commands, 0);
        assert_eq!(cs.bytes, 0);
        assert_eq!(cs.oldest_wait_ns, 0);
        assert_eq!(cs.admitted_total, count_u64);
        assert_eq!(cs.completed_committed, count_u64);
        assert_eq!(cs.sample_count, count);
        assert_eq!(cs.total_wait_observations, count_u64);
        assert_eq!(cs.timeouts, 0);
        assert_eq!(
            cs.overrun_ratio,
            Some(cs.overruns as f64 / cs.total_wait_observations as f64)
        );
        assert!(cs.wait_p50_ns.is_some());
        assert!(cs.wait_p50_ns <= cs.wait_p95_ns && cs.wait_p95_ns <= cs.wait_p99_ns);
        assert!(cs.wait_p99_ns <= cs.wait_max_ns);
    }
    // Deterministic wait lower bounds from `service_delay` and the simultaneously queued count.
    // Every burst item was admitted before `burst_stall.release()`, so for any dispatch order the
    // item at 1-based nearest rank `r` waited through at least `r - 1` prior sleeps.
    // Do not assert ordering between two independent wall-clock runs (PR #145 Linux CI failure:
    // burst p95 76.6 ms < un-awaited stream p95 109.1 ms).
    let min_wait_ns = |pct: u8| {
        let rank = (queued_count as u128 * u128::from(pct)).div_ceil(100);
        let prior = u64::try_from(rank.saturating_sub(1)).expect("rank fits u64");
        prior.saturating_mul(service_delay_ns)
    };
    let min_p50_ns = min_wait_ns(50);
    let min_p95_ns = min_wait_ns(95);
    let min_p99_ns = min_wait_ns(99);
    let burst_p50_ns = cb.wait_p50_ns.expect("burst p50 present");
    let burst_p95_ns = cb.wait_p95_ns.expect("burst p95 present");
    let burst_p99_ns = cb.wait_p99_ns.expect("burst p99 present");
    assert!(
        burst_p50_ns >= min_p50_ns,
        "burst p50 ({burst_p50_ns}) below bound ({min_p50_ns}) for queued={queued_count}"
    );
    assert!(
        burst_p95_ns >= min_p95_ns,
        "burst p95 ({burst_p95_ns}) below bound ({min_p95_ns}) for queued={queued_count}"
    );
    assert!(
        burst_p99_ns >= min_p99_ns,
        "burst p99 ({burst_p99_ns}) below bound ({min_p99_ns}) for queued={queued_count}"
    );
    assert!(
        cb.max_gap_ns >= service_delay_ns,
        "burst max_gap_ns ({}) below service_delay ({service_delay_ns})",
        cb.max_gap_ns
    );
    assert_eq!(m_stream.pre_admission_total.total_rejected, 0);
    assert_eq!(m_burst.pre_admission_total.total_rejected, 0);

    // Zero payload bodies, keys, source ids, or secret markers in metrics Debug output.
    for dbg in [format!("{m_stream:?}"), format!("{m_burst:?}")] {
        assert!(!dbg.contains(secret_marker));
        assert!(!dbg.contains("s-0"));
        assert!(!dbg.contains("b-0"));
        assert!(!dbg.contains("peer-load"));
        assert!(!dbg.contains("burst-gate"));
    }

    // Print sanitized summary for calibration records under --nocapture.
    println!(
        "WRITER_STREAM_VS_BURST count={count} service_ms=3 stream_interval_ms=12 \
         stream_peak={} stream_p50_ns={:?} stream_p95_ns={:?} stream_p99_ns={:?} stream_max_ns={:?} \
         burst_peak={} burst_queued_depth={} burst_p50_ns={:?} burst_p95_ns={:?} \
         burst_p99_ns={:?} burst_max_ns={:?} burst_min_p50_ns={min_p50_ns} \
         burst_min_p95_ns={min_p95_ns} burst_min_p99_ns={min_p99_ns} burst_max_gap_ns={}",
        m_stream.peak_total_commands,
        cs.wait_p50_ns,
        cs.wait_p95_ns,
        cs.wait_p99_ns,
        cs.wait_max_ns,
        m_burst.peak_total_commands,
        queued_count,
        cb.wait_p50_ns,
        cb.wait_p95_ns,
        cb.wait_p99_ns,
        cb.wait_max_ns,
        cb.max_gap_ns,
    );

    w_stream.shutdown_drain().unwrap();
    w_burst.shutdown_drain().unwrap();
}

struct OnCommitPanicHandler {
    inner: TestHandler,
    panic_key: String,
}

impl ProfileTxHandler for OnCommitPanicHandler {
    type Command = TestCmd;
    type Output = TestOut;

    fn execute_tx(
        &mut self,
        tx: &mut guanxid::storage::StorageTx<'_>,
        cmd: TestCmd,
    ) -> Result<TestOut, StorageError> {
        self.inner.execute_tx(tx, cmd)
    }

    fn on_committed(&mut self, key: &OperationKey, _work_class: WorkClass) {
        if key.as_str() == self.panic_key {
            panic!("synthetic on_committed panic");
        }
    }
}

#[test]
fn on_committed_panic_and_persist_stop_panic_fail_closed() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("hook-panic");

    // 1. Panic inside on_committed after SQLCipher COMMIT resolves both in-flight and queued
    //    waiters cleanly and marks writer_alive == false.
    let db1 = tmp.join("hook.db");
    let pid1 = ProfileId::new("prof-hook-panic").unwrap();
    let stall1 = StallGate::default();
    let storage1 = ProfileStorage::open(
        &StaticResolver {
            path: db1.clone(),
            key_byte: 0x6A,
        },
        pid1.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("open storage1");
    let writer1 = ProfileWriter::spawn(
        storage1,
        OnCommitPanicHandler {
            inner: TestHandler {
                stall: stall1.clone(),
                dispatch_log: Arc::new(Mutex::new(Vec::new())),
            },
            panic_key: "on-commit-boom".to_owned(),
        },
        AdmissionGate::new(),
        WriterConfig::default(),
    )
    .expect("spawn writer1");
    let _release1 = AutoReleaseGuard(stall1.clone());
    let h1 = writer1.handle();
    init_schema(&h1, &pid1);

    let peer = SourceId::peer("peer-hp").unwrap();
    let g1 = stall1.arm_for_key("on-commit-boom");
    let boom_h = submit_ok(
        &h1,
        spec(&pid1, peer.clone(), WorkClass::NewCommand, "on-commit-boom"),
        TestCmd::WriteOp {
            op_key: "on-commit-boom".to_owned(),
            tag: "committed".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall1.wait_entered(g1, TEST_WAIT);

    let queued_h = submit_ok(
        &h1,
        spec(
            &pid1,
            peer.clone(),
            WorkClass::NewCommand,
            "after-hook-boom",
        ),
        TestCmd::WriteOp {
            op_key: "after-hook-boom".to_owned(),
            tag: "never".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );

    stall1.release();
    stall1.wait_exited(g1, TEST_WAIT);
    assert_eq!(
        boom_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::UncertainOutcome {
            operation_key: OperationKey::new("on-commit-boom").unwrap(),
            reason: UncertaintyReason::WriterPanickedDuringExecution,
        }
    );
    assert_eq!(
        queued_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("after-hook-boom").unwrap(),
            reason: CancelReason::WriterShutdown,
        }
    );
    assert!(!h1.metrics().writer_alive);
    assert_eq!(
        h1.try_reserve(spec(&pid1, peer, WorkClass::NewCommand, "late-hook"), 0)
            .unwrap_err(),
        QueueError::WriterStopped
    );
    writer1.shutdown_now().unwrap();

    // Verify DB state: on-commit-boom committed durably before hook panicked; queued op did not.
    let (recheck, _) = open_test_writer(
        &db1,
        &pid1,
        OpenMode::OpenExisting,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let core = SourceId::trusted_core("recheck").unwrap();
    let check_key = |k: &str| {
        submit_ok(
            &recheck.handle(),
            spec(&pid1, core.clone(), WorkClass::Control, &format!("chk-{k}")),
            TestCmd::ReadOp {
                op_key: k.to_owned(),
            },
        )
        .wait_timeout(TEST_WAIT)
    };
    assert_eq!(
        check_key("on-commit-boom"),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("chk-on-commit-boom").unwrap(),
            value: TestOut::Found(Some("committed".to_owned())),
        }
    );
    assert_eq!(
        check_key("after-hook-boom"),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("chk-after-hook-boom").unwrap(),
            value: TestOut::Found(None),
        }
    );
    recheck.shutdown_drain().unwrap();

    // 2. Panic during PersistStop keeps gate fail-closed and cancels queued Control work.
    let db2 = tmp.join("stop-panic.db");
    let pid2 = ProfileId::new("prof-stop-panic").unwrap();
    let stall2 = StallGate::default();
    let (writer2, gate2) = open_test_writer(
        &db2,
        &pid2,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall2.clone(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let _release2 = AutoReleaseGuard(stall2.clone());
    let h2 = writer2.handle();
    init_schema(&h2, &pid2);

    assert_eq!(gate2.close_admissions().stop_epoch, 1);
    let g2 = stall2.arm_for_key("pre-stop-boom");
    let pre_stop = submit_ok(
        &h2,
        spec(&pid2, core.clone(), WorkClass::Control, "pre-stop-boom"),
        TestCmd::WriteOp {
            op_key: "pre-stop-boom".to_owned(),
            tag: "ok".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall2.wait_entered(g2, TEST_WAIT);

    let stop_boom = submit_ok(
        &h2,
        spec(&pid2, core.clone(), WorkClass::Control, "stop-boom"),
        TestCmd::PanicPersistStop { epoch: 1 },
    );
    let after_stop = submit_ok(
        &h2,
        spec(&pid2, core.clone(), WorkClass::Control, "after-stop-boom"),
        TestCmd::WriteOp {
            op_key: "after-stop-boom".to_owned(),
            tag: "never".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );

    stall2.release();
    stall2.wait_exited(g2, TEST_WAIT);
    assert!(matches!(
        pre_stop.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(
        stop_boom.wait_timeout(TEST_WAIT),
        SubmitOutcome::UncertainOutcome {
            operation_key: OperationKey::new("stop-boom").unwrap(),
            reason: UncertaintyReason::WriterPanickedDuringExecution,
        }
    );
    assert_eq!(
        after_stop.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("after-stop-boom").unwrap(),
            reason: CancelReason::WriterShutdown,
        }
    );
    assert!(!h2.metrics().writer_alive);
    assert!(!gate2.is_open());
    assert_eq!(gate2.snapshot().phase, GatePhase::ClosedPersistFailed);
    assert!(!gate2.snapshot().durably_persisted);
    assert!(gate2.reopen_if_persisted(&core, 1).is_err());
    writer2.shutdown_now().unwrap();
}

#[test]
fn source_quota_too_many_sources_reserve_caps_and_large_wait_timeout() {
    let tmp = TempDirGuard::new("quotas");
    let db = tmp.join("quotas.db");
    let pid = ProfileId::new("prof-quotas").unwrap();
    let stall = StallGate::default();
    let cfg = WriterConfig {
        normal_max_commands: 3,
        normal_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        delivery_assign_max_commands: 3,
        delivery_assign_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        new_command_max_commands: 3,
        new_command_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        background_max_commands: 3,
        background_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        settlement_reserve_commands: 1,
        settlement_reserve_bytes: ENTRY_OVERHEAD_BYTES + 64,
        control_reserve_commands: 1,
        control_reserve_bytes: ENTRY_OVERHEAD_BYTES + 64,
        per_source_normal_max_commands: 1,
        per_source_normal_max_bytes: ENTRY_OVERHEAD_BYTES + 64,
        per_source_settlement_max_commands: 1,
        per_source_settlement_max_bytes: ENTRY_OVERHEAD_BYTES + 64,
        per_source_control_max_commands: 1,
        per_source_control_max_bytes: ENTRY_OVERHEAD_BYTES + 64,
        max_single_command_bytes: 64,
        max_sources: 2,
        max_pending_waiters: 2,
        metrics_window_samples: 64,
        ..WriterConfig::default()
    };
    cfg.validate().expect("quota cfg valid");

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        cfg,
        stall.clone(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let peer_b = SourceId::peer("peer-b").unwrap();
    let peer_c = SourceId::peer("peer-c").unwrap();
    let core_1 = SourceId::trusted_core("core-1").unwrap();
    let core_2 = SourceId::trusted_core("core-2").unwrap();

    let g_blk = stall.arm_for_key("q-blk");
    let blocker = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "q-blk"),
        TestCmd::WriteOp {
            op_key: "q-blk".to_owned(),
            tag: "blk".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_blk, TEST_WAIT);

    // SourceLimitExceeded when peer-a already holds its 1-command quota (< pool cap 3).
    assert_eq!(
        handle
            .try_reserve(
                spec(&pid, peer_a.clone(), WorkClass::NewCommand, "a-second"),
                0,
            )
            .unwrap_err(),
        QueueError::SourceLimitExceeded
    );

    // Active trusted_core reserve sources must NOT consume Normal pool's max_sources quota.
    // Dedicated Control and Settlement reserve command caps are checked while both hold slots.
    let p_ctl = handle
        .try_reserve(spec(&pid, core_1.clone(), WorkClass::Control, "ctl-1"), 0)
        .unwrap();
    assert_eq!(
        handle
            .try_reserve(spec(&pid, core_2.clone(), WorkClass::Control, "ctl-2"), 0)
            .unwrap_err(),
        QueueError::QueueFull
    );
    let p_settle = handle
        .try_reserve(spec(&pid, core_2, WorkClass::Settlement, "set-1"), 0)
        .unwrap();
    assert_eq!(
        handle
            .try_reserve(spec(&pid, core_1, WorkClass::Settlement, "set-2"), 0)
            .unwrap_err(),
        QueueError::QueueFull
    );

    // TooManySources when max_sources == 2 (peer-a, peer-b) and pool cap 3 still has room,
    // unaffected by core-1 (Control) and core-2 (Settlement) reserves.
    let p_b = handle
        .try_reserve(spec(&pid, peer_b, WorkClass::NewCommand, "b-first"), 64)
        .unwrap();
    assert_eq!(
        handle
            .try_reserve(spec(&pid, peer_c, WorkClass::NewCommand, "c-third"), 0)
            .unwrap_err(),
        QueueError::TooManySources
    );
    drop(p_b);
    drop(p_ctl);
    drop(p_settle);

    // WaiterTimedOut increments pre_admission_total.waiter_timed_out and matches total_rejected.
    assert_eq!(
        handle
            .reserve_wait(
                spec(&pid, peer_a.clone(), WorkClass::NewCommand, "w-timeout"),
                0,
                Duration::from_millis(20),
            )
            .unwrap_err(),
        QueueError::WaiterTimedOut
    );
    let pa = handle.metrics().pre_admission_total;
    assert_eq!(pa.source_limit_exceeded, 1);
    assert_eq!(pa.too_many_sources, 1);
    assert_eq!(pa.queue_full, 2);
    assert_eq!(pa.waiter_timed_out, 1);
    let pa_sum = pa.queue_full
        + pa.byte_limit_exceeded
        + pa.source_limit_exceeded
        + pa.command_too_large
        + pa.size_overflow
        + pa.admission_closed
        + pa.unauthorized_control
        + pa.unauthorized_work_class
        + pa.profile_mismatch
        + pa.deadline_expired
        + pa.too_many_waiters
        + pa.too_many_sources
        + pa.writer_stopped
        + pa.invalid_work_spec
        + pa.waiter_timed_out;
    assert_eq!(pa.total_rejected, pa_sum);

    // Duration::MAX waits saturatingly on both SubmitHandle::wait_timeout and reserve_wait.
    let (done_tx, done_rx) = mpsc::channel();
    let t_wait_max = thread::spawn(move || {
        let _ = done_tx.send(blocker.wait_timeout(Duration::MAX));
    });
    assert!(matches!(
        done_rx.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    let (res_tx, res_rx) = mpsc::channel();
    let h_res = handle.clone();
    let pid_res = pid.clone();
    let t_res_max = thread::spawn(move || {
        let res = h_res.reserve_wait(
            spec(&pid_res, peer_a, WorkClass::NewCommand, "res-max"),
            0,
            Duration::MAX,
        );
        let _ = res_tx.send(res.map(|_| ()));
    });
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while handle.metrics().pending_waiters == 0 {
        assert!(
            Instant::now() < wait_deadline,
            "Duration::MAX waiter missing"
        );
        thread::yield_now();
    }
    assert!(matches!(
        res_rx.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    stall.release();
    stall.wait_exited(g_blk, TEST_WAIT);
    assert!(matches!(
        done_rx.recv_timeout(TEST_WAIT).unwrap(),
        SubmitOutcome::Committed { .. }
    ));
    assert!(res_rx.recv_timeout(TEST_WAIT).unwrap().is_ok());
    t_wait_max.join().unwrap();
    t_res_max.join().unwrap();
    writer.shutdown_drain().unwrap();

    // Returning unused reserved payload bytes (slack > 0) wakes byte-blocked waiter promptly.
    let db_slack = tmp.join("slack.db");
    let pid_slack = ProfileId::new("prof-slack").unwrap();
    let stall_s = StallGate::default();
    let cfg_s = WriterConfig {
        normal_max_commands: 3,
        normal_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        delivery_assign_max_commands: 3,
        delivery_assign_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        new_command_max_commands: 3,
        new_command_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        background_max_commands: 3,
        background_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        per_source_normal_max_commands: 3,
        per_source_normal_max_bytes: 3 * ENTRY_OVERHEAD_BYTES + 64,
        max_single_command_bytes: 64,
        ..WriterConfig::default()
    };
    cfg_s.validate().expect("slack cfg valid");
    let (writer_s, _gate_s) = open_test_writer(
        &db_slack,
        &pid_slack,
        OpenMode::CreateNew,
        cfg_s,
        stall_s.clone(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let _release_s = AutoReleaseGuard(stall_s.clone());
    let hs = writer_s.handle();
    init_schema(&hs, &pid_slack);
    let p_slack_src = SourceId::peer("peer-slack").unwrap();

    let g_s = stall_s.arm_for_key("s-blk");
    let blk_s = submit_ok(
        &hs,
        spec(
            &pid_slack,
            p_slack_src.clone(),
            WorkClass::NewCommand,
            "s-blk",
        ),
        TestCmd::WriteOp {
            op_key: "s-blk".to_owned(),
            tag: "blk".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall_s.wait_entered(g_s, TEST_WAIT);

    let p_over = hs
        .try_reserve(
            spec(
                &pid_slack,
                p_slack_src.clone(),
                WorkClass::NewCommand,
                "over",
            ),
            64,
        )
        .unwrap();
    let (sl_tx, sl_rx) = mpsc::channel();
    let hs_w = hs.clone();
    let pid_w = pid_slack.clone();
    let src_w = p_slack_src.clone();
    let t_slack = thread::spawn(move || {
        let res = hs_w.reserve_wait(
            spec(&pid_w, src_w, WorkClass::NewCommand, "wait-bytes"),
            32,
            Duration::from_secs(2),
        );
        let _ = sl_tx.send(res.map(|_| ()));
    });
    let sl_deadline = Instant::now() + Duration::from_secs(2);
    while hs.metrics().pending_waiters == 0 {
        assert!(Instant::now() < sl_deadline, "byte waiter missing");
        thread::yield_now();
    }
    let over_h = hs
        .submit_reserved(
            p_over,
            TestCmd::WriteOp {
                op_key: "over".to_owned(),
                tag: "small".to_owned(),
                payload: Vec::new(),
                service_delay: Duration::ZERO,
            },
        )
        .unwrap();
    assert!(sl_rx.recv_timeout(TEST_WAIT).unwrap().is_ok());
    t_slack.join().unwrap();

    stall_s.release();
    stall_s.wait_exited(g_s, TEST_WAIT);
    assert!(matches!(
        blk_s.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert!(matches!(
        over_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));

    // Expired queued normal commands release slots/bytes on fresh admission while writer stalls.
    let g_exp = stall_s.arm_for_key("s-blk-exp");
    let blk_exp = submit_ok(
        &hs,
        spec(
            &pid_slack,
            p_slack_src.clone(),
            WorkClass::NewCommand,
            "s-blk-exp",
        ),
        TestCmd::WriteOp {
            op_key: "s-blk-exp".to_owned(),
            tag: "blk".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall_s.wait_entered(g_exp, TEST_WAIT);

    let short_dl = Instant::now() + Duration::from_millis(15);
    let mut s_exp1 = spec(
        &pid_slack,
        p_slack_src.clone(),
        WorkClass::NewCommand,
        "exp-1",
    );
    s_exp1.deadline = Some(short_dl);
    let exp1_h = submit_ok(
        &hs,
        s_exp1,
        TestCmd::WriteOp {
            op_key: "exp-1".to_owned(),
            tag: "exp".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    let mut s_exp2 = spec(
        &pid_slack,
        p_slack_src.clone(),
        WorkClass::NewCommand,
        "exp-2",
    );
    s_exp2.deadline = Some(short_dl);
    let exp2_h = submit_ok(
        &hs,
        s_exp2,
        TestCmd::WriteOp {
            op_key: "exp-2".to_owned(),
            tag: "exp".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    thread::sleep(Duration::from_millis(30));
    let fresh_h = submit_ok(
        &hs,
        spec(
            &pid_slack,
            p_slack_src,
            WorkClass::NewCommand,
            "fresh-after-exp",
        ),
        TestCmd::WriteOp {
            op_key: "fresh-after-exp".to_owned(),
            tag: "fresh".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    assert_eq!(
        exp1_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("exp-1").unwrap(),
            reason: CancelReason::DeadlineExpired,
        }
    );
    assert_eq!(
        exp2_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("exp-2").unwrap(),
            reason: CancelReason::DeadlineExpired,
        }
    );
    stall_s.release();
    stall_s.wait_exited(g_exp, TEST_WAIT);
    assert!(matches!(
        blk_exp.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert!(matches!(
        fresh_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    writer_s.shutdown_drain().unwrap();
}

#[test]
fn waiter_source_and_pool_quotas_protect_trusted_pools_and_release_exactly_once() {
    let tmp = TempDirGuard::new("waiter-quotas");
    let db = tmp.join("waiters.db");
    let pid = ProfileId::new("prof-waiters").unwrap();
    let cfg = WriterConfig {
        normal_max_commands: 2,
        delivery_assign_max_commands: 2,
        new_command_max_commands: 2,
        background_max_commands: 2,
        settlement_reserve_commands: 1,
        control_reserve_commands: 1,
        per_source_normal_max_commands: 2,
        per_source_settlement_max_commands: 1,
        per_source_control_max_commands: 1,
        max_sources: 2,
        max_pending_waiters: 4,
        metrics_window_samples: 64,
        ..WriterConfig::default()
    };
    cfg.validate().expect("waiter cfg valid");

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        cfg,
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let peer_b = SourceId::peer("peer-b").unwrap();
    let holder = SourceId::peer("peer-holder").unwrap();
    let core_hold = SourceId::trusted_core("core-hold").unwrap();
    let core_ctl = SourceId::trusted_core("core-ctl").unwrap();
    let core_settle = SourceId::trusted_core("core-settle").unwrap();

    // Fill every pool with held permits so each waiter below really parks. Trusted carrier
    // reserves must not consume Normal pool's max_sources accounting.
    let hold_n1 = handle
        .try_reserve(
            spec(&pid, holder.clone(), WorkClass::NewCommand, "hold-n1"),
            0,
        )
        .unwrap();
    let hold_n2 = handle
        .try_reserve(
            spec(&pid, holder.clone(), WorkClass::NewCommand, "hold-n2"),
            0,
        )
        .unwrap();
    let hold_ctl = handle
        .try_reserve(
            spec(&pid, core_hold.clone(), WorkClass::Control, "hold-ctl"),
            0,
        )
        .unwrap();
    let hold_settle = handle
        .try_reserve(
            spec(&pid, core_hold, WorkClass::Settlement, "hold-settle"),
            0,
        )
        .unwrap();
    let held = handle.metrics();
    assert_eq!(held.pending_waiters, 0);
    assert_eq!(held.profile_total_commands, 4);
    assert_eq!(held.profile_total_bytes, 4 * ENTRY_OVERHEAD_BYTES);

    // Peer A parks its single Normal waiter (M=4 policy: Normal ceiling 2, 1 per source).
    let (join_a, rx_a) = spawn_reserve_waiter(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "wait-a1"),
        TEST_WAIT,
    );
    wait_for_pending_waiters(&handle, 1);
    assert!(matches!(rx_a.try_recv(), Err(mpsc::TryRecvError::Empty)));

    // Limit A + 1 is rejected immediately without parking or changing accounting.
    assert_eq!(
        handle
            .reserve_wait(
                spec(&pid, peer_a.clone(), WorkClass::NewCommand, "wait-a2"),
                0,
                Duration::from_millis(50),
            )
            .unwrap_err(),
        QueueError::TooManyWaiters
    );
    assert_eq!(handle.metrics().pending_waiters, 1);

    // Another confirmed peer can still wait in the Normal pool (reserved for other sources).
    let (join_b, rx_b) = spawn_reserve_waiter(
        &handle,
        spec(&pid, peer_b.clone(), WorkClass::NewCommand, "wait-b1"),
        TEST_WAIT,
    );
    wait_for_pending_waiters(&handle, 2);
    assert!(matches!(rx_b.try_recv(), Err(mpsc::TryRecvError::Empty)));

    // Both trusted pools retain protected waiter access despite Normal waiters and max_sources.
    let (join_ctl, rx_ctl) = spawn_reserve_waiter(
        &handle,
        spec(&pid, core_ctl, WorkClass::Control, "wait-ctl"),
        TEST_WAIT,
    );
    wait_for_pending_waiters(&handle, 3);
    let (join_settle, rx_settle) = spawn_reserve_waiter(
        &handle,
        spec(&pid, core_settle, WorkClass::Settlement, "wait-settle"),
        TEST_WAIT,
    );
    wait_for_pending_waiters(&handle, 4);
    assert!(matches!(rx_ctl.try_recv(), Err(mpsc::TryRecvError::Empty)));
    assert!(matches!(
        rx_settle.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));

    let parked = handle.metrics();
    assert_eq!(parked.pending_waiters, 4);
    assert_eq!(parked.waiter_bytes, 4 * WAITER_SLOT_BYTES);
    assert_eq!(parked.profile_total_commands, 4);
    assert_eq!(
        parked.profile_total_bytes,
        4 * ENTRY_OVERHEAD_BYTES + 4 * WAITER_SLOT_BYTES
    );
    assert_eq!(
        parked.peak_total_bytes,
        4 * ENTRY_OVERHEAD_BYTES + 4 * WAITER_SLOT_BYTES
    );
    assert_eq!(parked.peak_total_commands, 4);

    // Releasing each held permit wakes exactly its waiter and returns waiter accounting.
    drop(hold_ctl);
    assert_eq!(
        rx_ctl.recv_timeout(TEST_WAIT).unwrap(),
        Ok(ENTRY_OVERHEAD_BYTES)
    );
    join_ctl.join().unwrap();
    let after_ctl = handle.metrics();
    assert_eq!(after_ctl.pending_waiters, 3);
    assert_eq!(after_ctl.waiter_bytes, 3 * WAITER_SLOT_BYTES);
    assert_eq!(after_ctl.profile_total_commands, 3);
    assert_eq!(
        after_ctl.profile_total_bytes,
        3 * ENTRY_OVERHEAD_BYTES + 3 * WAITER_SLOT_BYTES
    );

    drop(hold_settle);
    assert_eq!(
        rx_settle.recv_timeout(TEST_WAIT).unwrap(),
        Ok(ENTRY_OVERHEAD_BYTES)
    );
    join_settle.join().unwrap();
    let after_settle = handle.metrics();
    assert_eq!(after_settle.pending_waiters, 2);
    assert_eq!(after_settle.waiter_bytes, 2 * WAITER_SLOT_BYTES);
    assert_eq!(after_settle.profile_total_commands, 2);
    assert_eq!(
        after_settle.profile_total_bytes,
        2 * ENTRY_OVERHEAD_BYTES + 2 * WAITER_SLOT_BYTES
    );

    drop(hold_n1);
    drop(hold_n2);
    let res_a = rx_a.recv_timeout(TEST_WAIT).unwrap();
    let res_b = rx_b.recv_timeout(TEST_WAIT).unwrap();
    assert_eq!(res_a, Ok(ENTRY_OVERHEAD_BYTES));
    assert_eq!(res_b, Ok(ENTRY_OVERHEAD_BYTES));
    join_a.join().unwrap();
    join_b.join().unwrap();

    let drained = handle.metrics();
    assert_eq!(drained.pending_waiters, 0);
    assert_eq!(drained.waiter_bytes, 0);
    assert_eq!(drained.profile_total_commands, 0);
    assert_eq!(drained.profile_total_bytes, 0);
    assert_eq!(drained.active_sources, 0);
    assert_eq!(drained.pre_admission_total.too_many_waiters, 1);

    // Reuse: freed waiter slots/bytes and source entries accept a new wait cycle.
    let reuse_n1 = handle
        .try_reserve(
            spec(&pid, holder.clone(), WorkClass::NewCommand, "reuse-n1"),
            0,
        )
        .unwrap();
    let reuse_n2 = handle
        .try_reserve(
            spec(&pid, holder.clone(), WorkClass::NewCommand, "reuse-n2"),
            0,
        )
        .unwrap();
    let (join_reuse, rx_reuse) = spawn_reserve_waiter(
        &handle,
        spec(&pid, peer_b.clone(), WorkClass::NewCommand, "wait-reuse"),
        TEST_WAIT,
    );
    wait_for_pending_waiters(&handle, 1);
    assert!(matches!(
        rx_reuse.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    drop(reuse_n1);
    drop(reuse_n2);
    assert_eq!(
        rx_reuse.recv_timeout(TEST_WAIT).unwrap(),
        Ok(ENTRY_OVERHEAD_BYTES)
    );
    join_reuse.join().unwrap();
    assert_eq!(handle.metrics().pending_waiters, 0);
    assert_eq!(handle.metrics().waiter_bytes, 0);
    assert_eq!(handle.metrics().profile_total_bytes, 0);

    // Parking with pre-allocated extra_buffer_bytes is explicitly refused; an immediately
    // available permit with extra_buffer_bytes still succeeds and charges it.
    let buf_n1 = handle
        .try_reserve(
            spec(&pid, holder.clone(), WorkClass::NewCommand, "buf-n1"),
            0,
        )
        .unwrap();
    let buf_n2 = handle
        .try_reserve(spec(&pid, holder, WorkClass::NewCommand, "buf-n2"), 0)
        .unwrap();
    let mut parked_extra = spec(&pid, peer_b.clone(), WorkClass::NewCommand, "wait-buf");
    parked_extra.extra_buffer_bytes = 16;
    assert!(matches!(
        handle.reserve_wait(parked_extra, 0, Duration::from_millis(50)),
        Err(QueueError::InvalidWorkSpec(_))
    ));
    let after_extra = handle.metrics();
    assert_eq!(after_extra.pending_waiters, 0);
    assert_eq!(after_extra.waiter_bytes, 0);
    assert_eq!(after_extra.pre_admission_total.invalid_work_spec, 1);
    drop(buf_n1);
    drop(buf_n2);

    let mut immediate_extra = spec(&pid, peer_b, WorkClass::NewCommand, "free-buf");
    immediate_extra.extra_buffer_bytes = 16;
    let immediate_extra_permit = handle
        .reserve_wait(immediate_extra, 4, Duration::from_millis(50))
        .expect("immediate permit with extra_buffer_bytes does not depend on waiter policy");
    assert_eq!(
        immediate_extra_permit.reserved_bytes(),
        ENTRY_OVERHEAD_BYTES + 4 + 16
    );
    drop(immediate_extra_permit);
    assert_eq!(handle.metrics().profile_total_bytes, 0);
    assert_eq!(handle.metrics().pre_admission_total.total_rejected, 2);

    writer.shutdown_drain().unwrap();

    // max_pending_waiters = 0 disables parking but never blocks an immediately available permit.
    let db0 = tmp.join("waiters-zero.db");
    let pid0 = ProfileId::new("prof-waiters-zero").unwrap();
    let cfg0 = WriterConfig {
        normal_max_commands: 1,
        delivery_assign_max_commands: 1,
        new_command_max_commands: 1,
        background_max_commands: 1,
        per_source_normal_max_commands: 1,
        max_pending_waiters: 0,
        ..WriterConfig::default()
    };
    cfg0.validate().expect("zero waiter cfg valid");
    let (writer0, _) = open_test_writer(
        &db0,
        &pid0,
        OpenMode::CreateNew,
        cfg0,
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let handle0 = writer0.handle();
    init_schema(&handle0, &pid0);
    let peer_zero = SourceId::peer("peer-zero").unwrap();
    let free_zero = handle0
        .reserve_wait(
            spec(&pid0, peer_zero.clone(), WorkClass::NewCommand, "zero-free"),
            0,
            Duration::from_millis(50),
        )
        .expect("immediate permit works with max_pending_waiters = 0");
    drop(free_zero);
    let hold_zero = handle0
        .try_reserve(
            spec(&pid0, peer_zero, WorkClass::NewCommand, "zero-hold"),
            0,
        )
        .unwrap();
    assert_eq!(
        handle0
            .reserve_wait(
                spec(
                    &pid0,
                    SourceId::peer("peer-zero-2").unwrap(),
                    WorkClass::NewCommand,
                    "zero-wait",
                ),
                0,
                Duration::from_millis(50),
            )
            .unwrap_err(),
        QueueError::TooManyWaiters
    );
    assert_eq!(handle0.metrics().pending_waiters, 0);
    drop(hold_zero);
    writer0.shutdown_drain().unwrap();
}

#[test]
fn default_budget_sub_limits_prevent_single_source_capture_of_delivery_and_background() {
    let tmp = TempDirGuard::new("default-sublimits");
    let db = tmp.join("sublimits.db");
    let pid = ProfileId::new("prof-sublimits").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, _gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        log,
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let peer_b = SourceId::peer("peer-b").unwrap();

    for (class, class_byte_cap) in [
        (WorkClass::DeliveryAssign, DEFAULT_DELIVERY_ASSIGN_MAX_BYTES),
        (WorkClass::Background, DEFAULT_BACKGROUND_MAX_BYTES),
    ] {
        // 1. Count sub-limit: peer-a fills its default per-source command cap, +1 rejected with
        //    SourceLimitExceeded, and peer-b still admits immediately.
        let mut a_permits = Vec::with_capacity(DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS);
        for i in 0..DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS {
            let s = spec(&pid, peer_a.clone(), class, &format!("cnt-a-{i}"));
            let p = handle
                .try_reserve(s, 0)
                .expect("peer-a slot within default cap");
            a_permits.push(p);
        }
        assert_eq!(
            handle
                .try_reserve(spec(&pid, peer_a.clone(), class, "cnt-a-over"), 0)
                .unwrap_err(),
            QueueError::SourceLimitExceeded
        );
        let b_permit = handle
            .try_reserve(spec(&pid, peer_b.clone(), class, "cnt-b-ok"), 0)
            .expect("peer-b must have count headroom under default config");
        let m_cnt = handle.metrics();
        assert_eq!(
            m_cnt.normal_pool_commands,
            DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS + 1
        );
        assert!(m_cnt.normal_pool_commands < DEFAULT_NORMAL_MAX_COMMANDS);
        drop(a_permits);
        drop(b_permit);
        let m_cnt_freed = handle.metrics();
        assert_eq!(m_cnt_freed.profile_total_commands, 0);
        assert_eq!(m_cnt_freed.profile_total_bytes, 0);
        assert_eq!(m_cnt_freed.active_sources, 0);

        // 2. Byte sub-limit: peer-a hits exact default per-source byte cap with chunked payloads,
        //    +0-payload fails with SourceLimitExceeded, and peer-b gets full byte headroom.
        let chunk_payload = 160 * 1024;
        let chunk_entry = chunk_payload + ENTRY_OVERHEAD_BYTES;
        let mut a_byte_permits = Vec::new();
        for i in 0..3 {
            a_byte_permits.push(
                handle
                    .try_reserve(
                        spec(&pid, peer_a.clone(), class, &format!("byt-a-{i}")),
                        chunk_payload,
                    )
                    .expect("peer-a chunk within default byte cap"),
            );
        }
        let used = 3 * chunk_entry;
        let rem_payload = DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES - used - ENTRY_OVERHEAD_BYTES;
        let rem_spec = spec(&pid, peer_a.clone(), class, "byt-a-rem");
        let rem_permit = handle
            .try_reserve(rem_spec, rem_payload)
            .expect("peer-a exact remaining default byte cap");
        a_byte_permits.push(rem_permit);
        assert_eq!(
            handle
                .try_reserve(spec(&pid, peer_a.clone(), class, "byt-a-over"), 0)
                .unwrap_err(),
            QueueError::SourceLimitExceeded
        );
        let b_max_payload = DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES - ENTRY_OVERHEAD_BYTES;
        let b_byte_spec = spec(&pid, peer_b.clone(), class, "byt-b-ok");
        let b_byte_permit = handle
            .try_reserve(b_byte_spec, b_max_payload)
            .expect("peer-b must have byte headroom under default config");
        let m_byt = handle.metrics();
        assert_eq!(
            m_byt.class(class).bytes,
            2 * DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES
        );
        assert!(m_byt.class(class).bytes <= class_byte_cap);
        drop(a_byte_permits);
        drop(b_byte_permit);
        let m_byt_freed = handle.metrics();
        assert_eq!(m_byt_freed.profile_total_commands, 0);
        assert_eq!(m_byt_freed.profile_total_bytes, 0);
        assert_eq!(m_byt_freed.active_sources, 0);
    }

    assert_eq!(
        handle.metrics().pre_admission_total.source_limit_exceeded,
        4
    );
    writer.shutdown_drain().unwrap();
}

#[test]
fn continuous_delivery_and_background_flood_serves_peer_b_with_stop_and_restart() {
    let tmp = TempDirGuard::new("continuous-flood");
    let db = tmp.join("flood.db");
    let pid = ProfileId::new("prof-flood").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        log.clone(),
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer_a = SourceId::peer("peer-a").unwrap();
    let peer_b = SourceId::peer("peer-b").unwrap();
    let core_ctl = SourceId::trusted_core("ctl-flood").unwrap();
    let core_settle = SourceId::trusted_core("settle-flood").unwrap();

    // Pause writer on a blocker so peer-a hits its default byte sub-limit across both
    // DeliveryAssign and Background before peer-b submits its batch.
    let g_blk = stall.arm_for_key("flood-blk");
    let blk = submit_ok(
        &handle,
        spec(&pid, peer_a.clone(), WorkClass::NewCommand, "flood-blk"),
        TestCmd::WriteOp {
            op_key: "flood-blk".to_owned(),
            tag: "BLK".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_blk, TEST_WAIT);

    // Continuous peer-a flood alternating DeliveryAssign and Background (64 KiB payloads).
    // Uses reserve_wait with bounded timeout on backpressure (no busy-loop).
    let stop_flood = Arc::new(AtomicBool::new(false));
    let a_rejected = Arc::new(AtomicU64::new(0));
    let a_admitted = Arc::new(AtomicU64::new(0));
    let a_handle = handle.clone();
    let a_pid = pid.clone();
    let a_src = peer_a.clone();
    let a_stop = Arc::clone(&stop_flood);
    let a_rej = Arc::clone(&a_rejected);
    let a_adm = Arc::clone(&a_admitted);
    let flood_thread = thread::spawn(move || {
        let payload_len = 64 * 1024;
        let mut seq = 0u64;
        let mut is_da = true;
        let mut handles = Vec::new();
        while !a_stop.load(Ordering::Acquire) {
            let class = if is_da {
                WorkClass::DeliveryAssign
            } else {
                WorkClass::Background
            };
            let op_key = format!("a-flood-{seq}");
            let s = spec(&a_pid, a_src.clone(), class, &op_key);
            let permit = match a_handle.try_reserve(s.clone(), payload_len) {
                Ok(p) => p,
                Err(QueueError::SourceLimitExceeded) => {
                    a_rej.fetch_add(1, Ordering::Relaxed);
                    match a_handle.reserve_wait(s, payload_len, Duration::from_millis(5)) {
                        Ok(p) => p,
                        Err(QueueError::AdmissionClosed | QueueError::WriterStopped) => break,
                        Err(_) => continue,
                    }
                }
                Err(QueueError::AdmissionClosed | QueueError::WriterStopped) => break,
                Err(err) => panic!("unexpected peer-a reserve error: {err:?}"),
            };
            let cmd = if is_da {
                TestCmd::WriteOp {
                    op_key,
                    tag: "ADA".to_owned(),
                    payload: vec![0xA1; payload_len],
                    service_delay: Duration::ZERO,
                }
            } else {
                TestCmd::WriteBackground {
                    op_key,
                    tag: "ABG".to_owned(),
                    payload: vec![0xA2; payload_len],
                    recoverable: false,
                }
            };
            match a_handle.submit_reserved(permit, cmd) {
                Ok(sh) => {
                    a_adm.fetch_add(1, Ordering::Relaxed);
                    handles.push(sh);
                    seq = seq.saturating_add(1);
                    is_da = !is_da;
                }
                Err(QueueError::AdmissionClosed | QueueError::WriterStopped) => break,
                Err(err) => panic!("unexpected peer-a submit error: {err:?}"),
            }
        }
        for sh in handles {
            let _ = sh.wait_timeout(TEST_WAIT);
        }
    });

    // Wait until peer-a hits its default sub-limit while the writer is stalled.
    let wait_deadline = Instant::now() + TEST_WAIT;
    while a_rejected.load(Ordering::Relaxed) == 0 {
        assert!(
            Instant::now() < wait_deadline,
            "peer-a never saturated its default sub-limit"
        );
        thread::yield_now();
    }

    // While peer-a is actively saturated on both DeliveryAssign and Background, peer-b submits
    // 4 DeliveryAssign + 4 Background (32 KiB each, total < default per-source 512 KiB), plus
    // protected Settlement and Control from trusted core sources.
    let b_payload = 32 * 1024;
    let mut b_handles = Vec::new();
    for i in 0..4 {
        b_handles.push(submit_ok(
            &handle,
            spec(
                &pid,
                peer_b.clone(),
                WorkClass::DeliveryAssign,
                &format!("b-da-{i}"),
            ),
            TestCmd::WriteOp {
                op_key: format!("b-da-{i}"),
                tag: "BDA".to_owned(),
                payload: vec![0xB1; b_payload],
                service_delay: Duration::ZERO,
            },
        ));
        b_handles.push(submit_ok(
            &handle,
            spec(
                &pid,
                peer_b.clone(),
                WorkClass::Background,
                &format!("b-bg-{i}"),
            ),
            TestCmd::WriteBackground {
                op_key: format!("b-bg-{i}"),
                tag: "BBG".to_owned(),
                payload: vec![0xB2; b_payload],
                recoverable: false,
            },
        ));
    }
    let b_settle = submit_ok(
        &handle,
        spec(&pid, core_settle, WorkClass::Settlement, "b-settle"),
        TestCmd::WriteOp {
            op_key: "b-settle".to_owned(),
            tag: "SET".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    let b_ctl = submit_ok(
        &handle,
        spec(&pid, core_ctl.clone(), WorkClass::Control, "b-ctl"),
        TestCmd::WriteOp {
            op_key: "b-ctl".to_owned(),
            tag: "CTL".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );

    // Release the stall and wait for all peer-b, Settlement, and Control items to commit while
    // peer-a keeps flooding continuously.
    stall.release();
    stall.wait_exited(g_blk, TEST_WAIT);
    assert!(matches!(
        blk.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert!(matches!(
        b_ctl.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert!(matches!(
        b_settle.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    for sh in b_handles {
        assert!(matches!(
            sh.wait_timeout(TEST_WAIT),
            SubmitOutcome::Committed { .. }
        ));
    }

    // Trigger independent stop while peer-a is still running: must close immediately and never
    // report durable persistence before SQLCipher COMMIT.
    let stop_snap = gate.close_admissions();
    assert!(!stop_snap.is_open);
    assert_eq!(stop_snap.phase, GatePhase::ClosedPendingPersist);
    assert!(!stop_snap.durably_persisted);
    stop_flood.store(true, Ordering::Release);
    flood_thread.join().expect("peer-a flood thread joined");

    // Failed durable stop persistence keeps gate ClosedPersistFailed (no false success).
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPendingPersist);
    assert!(!gate.snapshot().durably_persisted);
    let stop_fail = submit_ok(
        &handle,
        spec(
            &pid,
            core_ctl.clone(),
            WorkClass::Control,
            "flood-stop-fail",
        ),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: true,
            fail_at_commit_fk: false,
        },
    );
    assert!(matches!(
        stop_fail.wait_timeout(TEST_WAIT),
        SubmitOutcome::RolledBackBeforeCommit { .. }
    ));
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersistFailed);
    assert!(!gate.snapshot().durably_persisted);
    assert!(gate.reopen_if_persisted(&core_ctl, 1).is_err());

    // Retrying stop persists durably in SQLCipher.
    let stop_ok = submit_ok(
        &handle,
        spec(&pid, core_ctl.clone(), WorkClass::Control, "flood-stop-ok"),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: false,
            fail_at_commit_fk: false,
        },
    );
    assert!(matches!(
        stop_ok.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersisted);
    assert!(gate.snapshot().durably_persisted);

    // Check strict fairness bounds in dispatch_log.
    let order = log.lock().unwrap().clone();
    assert_eq!(order[0], "BLK:flood-blk");
    assert_eq!(order[1], "CTL:b-ctl");
    let settle_pos = order.iter().position(|e| e == "SET:b-settle").unwrap();
    assert!(
        settle_pos <= 4,
        "Settlement delayed beyond CLASS_SCHEDULE bound: order={order:?}"
    );
    let bda_positions: Vec<usize> = order
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| e.starts_with("BDA:").then_some(idx))
        .collect();
    assert_eq!(bda_positions.len(), 4);
    for pair in bda_positions.windows(2) {
        let a_between = order[pair[0] + 1..pair[1]]
            .iter()
            .filter(|e| e.starts_with("ADA:"))
            .count();
        assert!(
            a_between <= 1,
            "peer-a took {a_between} DeliveryAssign turns between consecutive peer-b items"
        );
    }
    let bbg_positions: Vec<usize> = order
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| e.starts_with("BBG:").then_some(idx))
        .collect();
    assert_eq!(bbg_positions.len(), 4);
    for pair in bbg_positions.windows(2) {
        let a_between = order[pair[0] + 1..pair[1]]
            .iter()
            .filter(|e| e.starts_with("ABG:"))
            .count();
        assert!(
            a_between <= 1,
            "peer-a took {a_between} Background turns between consecutive peer-b items"
        );
    }

    // All reserves, waiter slots, and source entries returned cleanly to zero.
    let final_m = handle.metrics();
    assert_eq!(final_m.profile_total_commands, 0);
    assert_eq!(final_m.profile_total_bytes, 0);
    assert_eq!(final_m.normal_pool_commands, 0);
    assert_eq!(final_m.normal_pool_bytes, 0);
    assert_eq!(final_m.pending_waiters, 0);
    assert_eq!(final_m.waiter_bytes, 0);
    assert_eq!(final_m.active_sources, 0);
    assert!(final_m.pre_admission_total.source_limit_exceeded >= 1);
    assert!(a_admitted.load(Ordering::Relaxed) >= 4);

    // Restart and confirm persisted stop epoch survived cleanly in encrypted SQLCipher storage,
    // with the admission gate restored closed before admitting any normal work.
    writer.shutdown_drain().unwrap();
    let (writer2, gate2) = open_test_writer(
        &db,
        &pid,
        OpenMode::OpenExisting,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    assert_restored_closed_gate(&writer2.handle(), &gate2, &pid, 1);
    let read_stop = submit_ok(
        &writer2.handle(),
        spec(&pid, core_ctl, WorkClass::Control, "flood-read-stop"),
        TestCmd::ReadStopEpoch,
    )
    .wait_timeout(TEST_WAIT);
    assert_eq!(
        read_stop,
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("flood-read-stop").unwrap(),
            value: TestOut::StopEpoch(Some(1)),
        }
    );
    assert!(!sidecar(&db, "-shm").exists());
    writer2.shutdown_drain().unwrap();
}

#[test]
fn control_stop_reordering_skips_stale_epoch_and_keeps_disk_monotonic() {
    let tmp = TempDirGuard::new("stop-reorder");
    let db = tmp.join("stop-reorder.db");
    let pid = ProfileId::new("prof-stop-reorder").unwrap();
    let stall = StallGate::default();
    let log = Arc::new(Mutex::new(Vec::new()));

    let (writer, gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        log.clone(),
    );
    let _release = AutoReleaseGuard(stall.clone());
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer = SourceId::peer("peer-r").unwrap();
    let core_a = SourceId::trusted_core("core-a").unwrap();
    let core_b = SourceId::trusted_core("core-b").unwrap();

    // Stall writer so Control round-robin executes [ReadStopEpoch(A), PersistStop(2)(B), PersistStop(1)(A)].
    let g_blk = stall.arm_for_key("blk");
    let blk = submit_ok(
        &handle,
        spec(&pid, peer, WorkClass::NewCommand, "blk"),
        TestCmd::WriteOp {
            op_key: "blk".to_owned(),
            tag: "BLK".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_blk, TEST_WAIT);

    let read_h = submit_ok(
        &handle,
        spec(&pid, core_a.clone(), WorkClass::Control, "read-before-2"),
        TestCmd::ReadStopEpoch,
    );
    let stop_1_h = submit_ok(
        &handle,
        spec(&pid, core_a.clone(), WorkClass::Control, "stop-1"),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: false,
            fail_at_commit_fk: false,
        },
    );
    let stop_2_h = submit_ok(
        &handle,
        spec(&pid, core_b, WorkClass::Control, "stop-2"),
        TestCmd::PersistStop {
            epoch: 2,
            fail_disk_full: false,
            fail_at_commit_fk: false,
        },
    );

    stall.release();
    stall.wait_exited(g_blk, TEST_WAIT);

    assert!(matches!(
        blk.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(
        read_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("read-before-2").unwrap(),
            value: TestOut::StopEpoch(None),
        }
    );
    assert!(matches!(
        stop_2_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert_eq!(
        stop_1_h.wait_timeout(TEST_WAIT),
        SubmitOutcome::CancelledBeforeStart {
            operation_key: OperationKey::new("stop-1").unwrap(),
            reason: CancelReason::CoalescedSuperseded,
        }
    );

    // Writer skipped stale PersistStop(1) strictly before execute_tx.
    assert_eq!(
        log.lock().unwrap().clone(),
        vec!["BLK:blk".to_owned(), "stop-2".to_owned()]
    );
    let snap = gate.snapshot();
    assert!(!snap.is_open);
    assert_eq!(snap.phase, GatePhase::ClosedPersisted);
    assert_eq!(snap.stop_epoch, 2);
    assert_eq!(snap.persisted_stop_epoch, 2);
    assert!(snap.durably_persisted);

    let ctl_metrics = *handle.metrics().class(WorkClass::Control);
    assert_eq!(ctl_metrics.cancelled_before_start, 1);
    assert_eq!(ctl_metrics.completed_committed, 3);

    writer.shutdown_drain().unwrap();

    // Reopen restores ClosedPersisted(2) before admitting normal work.
    let (writer2, gate2) = open_test_writer(
        &db,
        &pid,
        OpenMode::OpenExisting,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    assert_restored_closed_gate(&writer2.handle(), &gate2, &pid, 2);
    assert_eq!(
        submit_ok(
            &writer2.handle(),
            spec(&pid, core_a, WorkClass::Control, "read-after-reopen"),
            TestCmd::ReadStopEpoch,
        )
        .wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("read-after-reopen").unwrap(),
            value: TestOut::StopEpoch(Some(2)),
        }
    );
    writer2.shutdown_drain().unwrap();

    // Defense-in-depth: direct monotonic UPSERT with stale epoch 1 leaves disk at 2.
    let mut storage = ProfileStorage::open(
        &StaticResolver {
            path: db,
            key_byte: 0x6A,
        },
        pid,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen storage for monotonic UPSERT check");
    storage
        .with_transaction(|tx| {
            let affected = tx.execute(UPSERT_STOP_EPOCH_SQL, &[SqlValue::Integer(1)])?;
            assert_eq!(affected, 0);
            assert_eq!(read_stop_epoch_tx(tx)?, Some(2));
            Ok(())
        })
        .expect("monotonic UPSERT preserves epoch 2");
    storage.close().unwrap();
}

#[test]
fn abrupt_child_exit_helper() {
    use std::io::Write as _;

    let Some(db_raw) = std::env::var_os(CRASH_CHILD_DB_ENV) else {
        return;
    };
    let db = PathBuf::from(db_raw);
    let pid = ProfileId::new("prof-crash").unwrap();
    let stall = StallGate::default();
    let (writer, gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::CreateNew,
        WriterConfig::default(),
        stall.clone(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let handle = writer.handle();
    init_schema(&handle, &pid);

    let peer = SourceId::peer("peer-crash").unwrap();
    let core = SourceId::trusted_core("core-crash").unwrap();

    let pre = submit_ok(
        &handle,
        spec(&pid, peer, WorkClass::NewCommand, "pre-crash-op"),
        TestCmd::WriteOp {
            op_key: "pre-crash-op".to_owned(),
            tag: "pre".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    assert!(matches!(
        pre.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));

    let stop_snap = gate.close_admissions();
    assert_eq!(stop_snap.stop_epoch, 1);
    let stop_ok = submit_ok(
        &handle,
        spec(&pid, core.clone(), WorkClass::Control, "crash-stop-1"),
        TestCmd::PersistStop {
            epoch: 1,
            fail_disk_full: false,
            fail_at_commit_fk: false,
        },
    );
    assert!(matches!(
        stop_ok.wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));
    assert!(gate.snapshot().durably_persisted);

    // Park an uncommitted Settlement write strictly before COMMIT, then exit abruptly (no Drop).
    let g_inf = stall.arm_for_key("inflight-crash");
    let _inflight = submit_ok(
        &handle,
        spec(&pid, core, WorkClass::Settlement, "inflight-crash"),
        TestCmd::WriteOp {
            op_key: "inflight-crash".to_owned(),
            tag: "uncommitted".to_owned(),
            payload: Vec::new(),
            service_delay: Duration::ZERO,
        },
    );
    stall.wait_entered(g_inf, TEST_WAIT);

    let _ = writeln!(std::io::stdout(), "CRASH_READY");
    let _ = std::io::stdout().flush();
    std::process::exit(99);
}

#[test]
fn abrupt_child_exit_and_reopen_restores_closed_gate_and_rolls_back_inflight() {
    let tmp = TempDirGuard::new("crash");
    let db = tmp.join("crash.db");
    let pid = ProfileId::new("prof-crash").unwrap();

    let exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(exe)
        .args(["--exact", "abrupt_child_exit_helper", "--nocapture"])
        .env(CRASH_CHILD_DB_ENV, &db)
        .output()
        .expect("spawn crash child process");
    assert_eq!(
        output.status.code(),
        Some(99),
        "child did not exit abruptly as expected: status={:?} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("CRASH_READY"),
        "child exited before reaching uncommitted stall: stdout={stdout}"
    );
    assert!(!sidecar(&db, "-shm").exists());

    // Reopen must restore ClosedPersisted(1) before any NewCommand/DeliveryAssign/Background admission.
    let (writer, gate) = open_test_writer(
        &db,
        &pid,
        OpenMode::OpenExisting,
        WriterConfig::default(),
        StallGate::default(),
        Arc::new(Mutex::new(Vec::new())),
    );
    let handle = writer.handle();
    assert_restored_closed_gate(&handle, &gate, &pid, 1);

    let peer = SourceId::peer("peer-crash").unwrap();
    let core = SourceId::trusted_core("core-crash").unwrap();

    assert_eq!(
        submit_ok(
            &handle,
            spec(&pid, core.clone(), WorkClass::Control, "chk-stop"),
            TestCmd::ReadStopEpoch,
        )
        .wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("chk-stop").unwrap(),
            value: TestOut::StopEpoch(Some(1)),
        }
    );
    assert_eq!(
        submit_ok(
            &handle,
            spec(&pid, core.clone(), WorkClass::Control, "chk-pre"),
            TestCmd::ReadOp {
                op_key: "pre-crash-op".to_owned(),
            },
        )
        .wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("chk-pre").unwrap(),
            value: TestOut::Found(Some("pre".to_owned())),
        }
    );
    assert_eq!(
        submit_ok(
            &handle,
            spec(&pid, core.clone(), WorkClass::Control, "chk-inflight"),
            TestCmd::ReadOp {
                op_key: "inflight-crash".to_owned(),
            },
        )
        .wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed {
            operation_key: OperationKey::new("chk-inflight").unwrap(),
            value: TestOut::Found(None),
        }
    );

    // Stale stop epoch and unauthorized/mismatched reopen remain rejected.
    let stale_permit = handle
        .try_reserve(
            spec(&pid, core.clone(), WorkClass::Control, "stale-after-crash"),
            0,
        )
        .unwrap();
    assert!(matches!(
        handle.submit_reserved(
            stale_permit,
            TestCmd::PersistStop {
                epoch: 1,
                fail_disk_full: false,
                fail_at_commit_fk: false,
            },
        ),
        Err(QueueError::InvalidWorkSpec(_))
    ));
    assert_eq!(
        gate.reopen_if_persisted(&peer, 1),
        Err(QueueError::UnauthorizedControl)
    );
    assert!(matches!(
        gate.reopen_if_persisted(&core, 2),
        Err(QueueError::InvalidWorkSpec(_))
    ));

    // Only authorized reopen with persisted epoch 1 allows new commands again.
    assert!(gate.reopen_if_persisted(&core, 1).unwrap().is_open);
    assert!(matches!(
        submit_ok(
            &handle,
            spec(&pid, peer, WorkClass::NewCommand, "after-reopen"),
            TestCmd::WriteOp {
                op_key: "after-reopen".to_owned(),
                tag: "post".to_owned(),
                payload: Vec::new(),
                service_delay: Duration::ZERO,
            },
        )
        .wait_timeout(TEST_WAIT),
        SubmitOutcome::Committed { .. }
    ));

    writer.shutdown_drain().unwrap();
    assert!(!sidecar(&db, "-shm").exists());
    let storage = ProfileStorage::open(
        &StaticResolver {
            path: db,
            key_byte: 0x6A,
        },
        pid,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen after crash recovery");
    storage
        .verify_integrity()
        .expect("integrity ok after crash");
    storage.close().unwrap();
}
