//! Minimal pure-`std` executable failure model for `guanxid` Outbox and RPC replay (`Issue #92`).
//!
//! - Zero external dependencies (pure `std`, cross-OS macOS/Linux/Windows).
//! - Separates `client.log`, `sender.log`, `receiver.log`, `wire.log`, and `guard.log` inside a
//!   `0o700` temporary directory (files `0o600` on Unix) and reopens them strictly from disk.
//! - Uses self-re-exec (`current_exe()` + `--exact outbox_child_worker`) and `Child::kill()` with
//!   explicit exit status confirmation and zero `sleep()` calls.
//! - Simulates no network, no real payments, no user data, and no production daemon.
//!   Process termination (`SIGKILL`) does not model power-loss filesystem behavior, and a local
//!   test receiver does not generalize to arbitrary external services.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

const MODEL_VERSION: &str = "outbox-model-v1";
const STORE_HEADER: &str = "guanxi_outbox_model=1";
const MODEL_SEED: u64 = 202_612_230_092;
const CI_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SAFE_JS_INT: u64 = 9_007_199_254_740_991;
const DEFAULT_RESERVE_UNITS: u64 = 100;
const DEFAULT_QUEUE_CAP: usize = 4;

// Error codes aligned with `crates/guanxi-contract/src/rpc/mod.rs` and `#84` proposal (`-32008`).
const ERR_PARSE_ERROR: i32 = -32700;
const ERR_METHOD_NOT_FOUND: i32 = -32601;
const ERR_INTERNAL_ERROR: i32 = -32603;
const ERR_POLICY_DENIED: i32 = -32001;
const ERR_FENCING_CONFLICT: i32 = -32003;
const ERR_NOT_FOUND: i32 = -32006;
const ERR_CAPACITY_LIMIT_EXCEEDED: i32 = -32007;
const ERR_IDEMPOTENCY_CONFLICT: i32 = -32008;

const ENV_CHILD: &str = "GUANXI_OUTBOX_MODEL_CHILD";
const ENV_DIR: &str = "GUANXI_OUTBOX_DIR";
const ENV_FAULT: &str = "GUANXI_OUTBOX_FAULT";
const ENV_MODE: &str = "GUANXI_OUTBOX_MODE";
const ENV_OP_KEY: &str = "GUANXI_OUTBOX_OP_KEY";
const ENV_EVENT_ID: &str = "GUANXI_OUTBOX_EVENT_ID";
const ENV_SEED: &str = "GUANXI_OUTBOX_SEED";
const READY_PREFIX: &str = "OUTBOX_READY:";

static TMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Deterministic PRNG (`SplitMix64`) and canonical request digest (`canon-v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_key_hex(&mut self, prefix: &str) -> String {
        let hi = self.next_u64();
        let lo = self.next_u64();
        format!("{prefix}-{hi:016x}{lo:016x}")
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn is_transport_field(key: &str) -> bool {
    matches!(
        key,
        "jsonrpc" | "id" | "conn_id" | "attempt_no" | "operation_key"
    )
}

fn canonical_request_digest(
    method: &str,
    params_schema_version: u32,
    raw_pairs: &[(&str, &str)],
    numeric_fields: &[(&str, u64)],
) -> Result<String, i32> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut sorted: BTreeMap<String, String> = BTreeMap::new();
    for &(k, v) in raw_pairs {
        if !seen.insert(k) {
            return Err(ERR_PARSE_ERROR);
        }
        if is_transport_field(k) {
            continue;
        }
        sorted.insert(k.to_owned(), format!("s:{v}"));
    }
    for &(k, v) in numeric_fields {
        if !seen.insert(k) {
            return Err(ERR_PARSE_ERROR);
        }
        if is_transport_field(k) {
            continue;
        }
        if v > MAX_SAFE_JS_INT {
            return Err(ERR_PARSE_ERROR);
        }
        sorted.insert(k.to_owned(), format!("u:{v}"));
    }
    let mut canon = format!("v{params_schema_version}|{}:{method}|", method.len());
    for (k, v) in sorted {
        let _ = std::fmt::Write::write_fmt(
            &mut canon,
            format_args!("{}:{k}={}:{v};", k.len(), v.len()),
        );
    }
    Ok(format!("fnv1a64-{:016x}", fnv1a_64(canon.as_bytes())))
}

// ---------------------------------------------------------------------------
// Separate domain IDs and finite state enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiptState {
    Absent,
    InProgress,
    Committed,
    RejectedPreCommit,
    ExpiredTtl,
    StorageUnavailable,
}

impl ReceiptState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::InProgress => "in_progress",
            Self::Committed => "committed",
            Self::RejectedPreCommit => "rejected_pre_commit",
            Self::ExpiredTtl => "expired_ttl",
            Self::StorageUnavailable => "storage_unavailable",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "absent" => Ok(Self::Absent),
            "in_progress" => Ok(Self::InProgress),
            "committed" => Ok(Self::Committed),
            "rejected_pre_commit" => Ok(Self::RejectedPreCommit),
            "expired_ttl" => Ok(Self::ExpiredTtl),
            "storage_unavailable" => Ok(Self::StorageUnavailable),
            other => Err(format!("unknown receipt_state: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryState {
    NotSent,
    MaybeSent,
    Acked,
}

impl DeliveryState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotSent => "not_sent",
            Self::MaybeSent => "maybe_sent",
            Self::Acked => "acked",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "not_sent" => Ok(Self::NotSent),
            "maybe_sent" => Ok(Self::MaybeSent),
            "acked" => Ok(Self::Acked),
            other => Err(format!("unknown delivery_state: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventState {
    Pending,
    MaybeSent,
    Acked,
    CancelledPreDispatch,
    RevokedPreDispatch,
    NeedsReconciliation,
    SnapshotRollbackFrozen,
}

impl EventState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::MaybeSent => "maybe_sent",
            Self::Acked => "acked",
            Self::CancelledPreDispatch => "cancelled_pre_dispatch",
            Self::RevokedPreDispatch => "revoked_pre_dispatch",
            Self::NeedsReconciliation => "needs_reconciliation",
            Self::SnapshotRollbackFrozen => "snapshot_rollback_frozen",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "pending" => Ok(Self::Pending),
            "maybe_sent" => Ok(Self::MaybeSent),
            "acked" => Ok(Self::Acked),
            "cancelled_pre_dispatch" => Ok(Self::CancelledPreDispatch),
            "revoked_pre_dispatch" => Ok(Self::RevokedPreDispatch),
            "needs_reconciliation" => Ok(Self::NeedsReconciliation),
            "snapshot_rollback_frozen" => Ok(Self::SnapshotRollbackFrozen),
            other => Err(format!("unknown event_state: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptState {
    MaybeSent,
    Acked,
    StaleRejected,
    UnknownOutcome,
}

impl AttemptState {
    fn as_str(self) -> &'static str {
        match self {
            Self::MaybeSent => "maybe_sent",
            Self::Acked => "acked",
            Self::StaleRejected => "stale_rejected",
            Self::UnknownOutcome => "unknown_outcome",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "maybe_sent" => Ok(Self::MaybeSent),
            "acked" => Ok(Self::Acked),
            "stale_rejected" => Ok(Self::StaleRejected),
            "unknown_outcome" => Ok(Self::UnknownOutcome),
            other => Err(format!("unknown attempt_state: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReserveState {
    Held,
    Settled,
    Released,
}

impl ReserveState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Settled => "settled",
            Self::Released => "released",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "held" => Ok(Self::Held),
            "settled" => Ok(Self::Settled),
            "released" => Ok(Self::Released),
            other => Err(format!("unknown reserve_state: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DedupMode {
    DedupSupported,
    NoDedupSafe,
    NoDedupBlindRetry,
}

impl DedupMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::DedupSupported => "dedup_supported",
            Self::NoDedupSafe => "no_dedup_safe",
            Self::NoDedupBlindRetry => "no_dedup_blind_retry",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "dedup_supported" => Ok(Self::DedupSupported),
            "no_dedup_safe" => Ok(Self::NoDedupSafe),
            "no_dedup_blind_retry" => Ok(Self::NoDedupBlindRetry),
            other => Err(format!("unknown dedup_mode: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FaultPoint {
    BeforeInsert,
    BeforeCommit,
    AfterCommit,
    AfterMarkBeforeByte,
    AfterEffectBeforeAck,
    AfterAck,
}

impl FaultPoint {
    const ALL: [Self; 6] = [
        Self::BeforeInsert,
        Self::BeforeCommit,
        Self::AfterCommit,
        Self::AfterMarkBeforeByte,
        Self::AfterEffectBeforeAck,
        Self::AfterAck,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::BeforeInsert => "before_insert",
            Self::BeforeCommit => "before_commit",
            Self::AfterCommit => "after_commit",
            Self::AfterMarkBeforeByte => "after_mark_before_byte",
            Self::AfterEffectBeforeAck => "after_effect_before_ack",
            Self::AfterAck => "after_ack",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "before_insert" => Ok(Self::BeforeInsert),
            "before_commit" => Ok(Self::BeforeCommit),
            "after_commit" => Ok(Self::AfterCommit),
            "after_mark_before_byte" => Ok(Self::AfterMarkBeforeByte),
            "after_effect_before_ack" => Ok(Self::AfterEffectBeforeAck),
            "after_ack" => Ok(Self::AfterAck),
            other => Err(format!("unknown fault_point: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedChannel {
    owner_user_id: String,
    profile_id: String,
    revoked: bool,
    permission_revision: u64,
    supports_rpc_replay_v1: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReceiptKey {
    owner_user_id: String,
    profile_id: String,
    method: String,
    operation_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiptRecord {
    key: ReceiptKey,
    params_schema_version: u32,
    request_digest: String,
    state: ReceiptState,
    event_id: String,
    delivery_state: Option<DeliveryState>,
    result_summary: String,
    expires_at_ms: u64,
    task_id: String,
    run_id: String,
    previous_run_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutboxEvent {
    event_id: String,
    operation_key: String,
    task_id: String,
    owner_user_id: String,
    profile_id: String,
    state: EventState,
    reserve_state: ReserveState,
    reserve_units: u64,
    charged_units: u64,
    fencing_epoch: u64,
    permission_revision: u64,
    active_worker_id: String,
    active_attempt_id: String,
    cancelled: bool,
    revoked: bool,
    has_receiver_barrier: bool,
    dedup_expires_at_ms: u64,
    acked_attempt_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AttemptRecord {
    attempt_id: String,
    event_id: String,
    operation_key: String,
    worker_id: String,
    fencing_epoch: u64,
    state: AttemptState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientIntentRecord {
    operation_key: String,
    method: String,
    params_schema_version: u32,
    request_digest: String,
    task_id: String,
    run_id: String,
    previous_run_id: String,
    status: String,
    last_rpc_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiverKeyRecord {
    dedup_key: String,
    fencing_epoch: u64,
    applied_attempt_id: String,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WireFrame {
    event_id: String,
    attempt_id: String,
    operation_key: String,
    fencing_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RpcAck {
    receipt_state: ReceiptState,
    delivery_state: Option<DeliveryState>,
    replayed: bool,
    result_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RpcErr {
    code: i32,
    receipt_state: Option<ReceiptState>,
    reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientLookupOutcome {
    Found(RpcAck),
    Absent,
    DeniedNoOracle,
    UnsupportedServer,
    Conflict,
    StorageUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RpcInput<'a> {
    operation_key: &'a str,
    method: &'a str,
    params_schema_version: u32,
    request_digest: &'a str,
    requires_delivery: bool,
    event_id: &'a str,
    task_id: &'a str,
    run_id: &'a str,
    previous_run_id: &'a str,
    ttl_ms: u64,
    dedup_expires_at_ms: u64,
    reserve_units: u64,
    has_receiver_barrier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiverCall<'a> {
    dedup_key: &'a str,
    attempt_id: &'a str,
    fencing_epoch: u64,
    now_ms: u64,
    dedup_expires_at_ms: u64,
    mode: DedupMode,
    enforce_epoch_barrier: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiverDecision {
    Applied,
    Deduplicated,
    StaleEpochRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AckInput<'a> {
    event_id: &'a str,
    attempt_id: &'a str,
    worker_id: &'a str,
    fencing_epoch: u64,
    charged_units: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AckOutcome {
    SettledNow,
    DuplicateNoOp,
    LateSettledAfterRevoke,
    StaleRejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryOutcome {
    NoOp,
    RetriedAndAcked,
    HeldNeedsReconciliation,
    DuplicateEffectObserved,
    FrozenRollback,
}

// ---------------------------------------------------------------------------
// Temp directory (`0o700`) and atomic file persistence (`0o600` + staging)
// ---------------------------------------------------------------------------

struct IsolatedTempDir {
    path: PathBuf,
}

impl IsolatedTempDir {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-obx-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        let mode = fs::symlink_metadata(&dir)
                            .expect("stat temp dir")
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(mode, 0o700, "temp dir must be mode 0700, got {mode:o}");
                    }
                    return Self { path: dir };
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create temp dir {}: {e}", dir.display()),
            }
        }
        panic!("exhausted temp dir attempts for {tag}");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StorePaths {
    client: PathBuf,
    sender: PathBuf,
    receiver: PathBuf,
    wire: PathBuf,
    guard: PathBuf,
}

impl StorePaths {
    fn in_dir(dir: &Path) -> Self {
        Self {
            client: dir.join("client.log"),
            sender: dir.join("sender.log"),
            receiver: dir.join("receiver.log"),
            wire: dir.join("wire.log"),
            guard: dir.join("guard.log"),
        }
    }
}

fn staging_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(".staging");
    PathBuf::from(os)
}

fn has_staging_file(path: &Path) -> bool {
    staging_path(path).exists()
}

fn check_safe_field(val: &str) {
    assert!(
        !val.chars()
            .any(|c| c == '\n' || c == '\r' || c == '\t' || c == '|'),
        "invalid delimiter in synthetic field: {val:?}"
    );
}

fn open_private_truncate(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        let mode = file.metadata()?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "store file must be mode 0600, got {mode:o}");
    }
    Ok(file)
}

fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_staging_only(path: &Path, lines: &[String]) -> io::Result<()> {
    let stg = staging_path(path);
    let mut file = open_private_truncate(&stg)?;
    writeln!(file, "{STORE_HEADER}")?;
    for line in lines {
        writeln!(file, "{line}")?;
    }
    file.sync_all()?;
    drop(file);
    sync_parent_dir(&stg)?;
    Ok(())
}

fn write_atomic_lines(path: &Path, lines: &[String]) -> io::Result<()> {
    let stg = staging_path(path);
    write_staging_only(path, lines)?;
    fs::rename(&stg, path)?;
    sync_parent_dir(path)?;
    Ok(())
}

fn read_lines_checked(path: &Path) -> Result<(Vec<String>, bool), String> {
    let stg = staging_path(path);
    let mut discarded_staging = false;
    if stg.exists() {
        discarded_staging = true;
        fs::remove_file(&stg)
            .map_err(|e| format!("remove stale staging {}: {e}", stg.display()))?;
        sync_parent_dir(&stg).map_err(|e| format!("sync after staging cleanup: {e}"))?;
    }
    if !path.exists() {
        return Ok((Vec::new(), discarded_staging));
    }
    let content = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut iter = content.lines();
    let Some(header) = iter.next() else {
        return Err(format!(
            "truncated store file without header: {}",
            path.display()
        ));
    };
    if header != STORE_HEADER {
        return Err(format!(
            "unexpected header {header:?} in {}",
            path.display()
        ));
    }
    Ok((iter.map(str::to_owned).collect(), discarded_staging))
}

fn parse_u64(s: &str, label: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .map_err(|e| format!("invalid u64 for {label}: {e}"))
}

fn parse_u32(s: &str, label: &str) -> Result<u32, String> {
    s.parse::<u32>()
        .map_err(|e| format!("invalid u32 for {label}: {e}"))
}

fn parse_bool(s: &str, label: &str) -> Result<bool, String> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("invalid bool for {label}: {other}")),
    }
}

fn expect_fields<'a>(line: &'a str, tag: &str, expected: usize) -> Result<Vec<&'a str>, String> {
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != expected {
        return Err(format!(
            "record {tag} expected {expected} fields, got {}",
            parts.len()
        ));
    }
    Ok(parts)
}

// ---------------------------------------------------------------------------
// Separate durable stores
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ClientIntentStore {
    path: PathBuf,
    intents: BTreeMap<String, ClientIntentRecord>,
}

impl ClientIntentStore {
    fn open(path: &Path) -> Result<Self, String> {
        let (lines, _) = read_lines_checked(path)?;
        let mut intents = BTreeMap::new();
        for line in lines {
            let p = expect_fields(&line, "intent", 10)?;
            if p[0] != "intent" {
                return Err(format!("unexpected client record tag: {}", p[0]));
            }
            let rec = ClientIntentRecord {
                operation_key: p[1].to_owned(),
                method: p[2].to_owned(),
                params_schema_version: parse_u32(p[3], "params_schema_version")?,
                request_digest: p[4].to_owned(),
                task_id: p[5].to_owned(),
                run_id: p[6].to_owned(),
                previous_run_id: p[7].to_owned(),
                status: p[8].to_owned(),
                last_rpc_id: parse_u64(p[9], "last_rpc_id")?,
            };
            if intents.insert(rec.operation_key.clone(), rec).is_some() {
                return Err("duplicate client intent operation_key".into());
            }
        }
        Ok(Self {
            path: path.to_owned(),
            intents,
        })
    }

    fn save(&self) -> Result<(), String> {
        let mut lines = Vec::with_capacity(self.intents.len());
        for rec in self.intents.values() {
            for f in [
                rec.operation_key.as_str(),
                rec.method.as_str(),
                rec.request_digest.as_str(),
                rec.task_id.as_str(),
                rec.run_id.as_str(),
                rec.previous_run_id.as_str(),
                rec.status.as_str(),
            ] {
                check_safe_field(f);
            }
            lines.push(format!(
                "intent|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                rec.operation_key,
                rec.method,
                rec.params_schema_version,
                rec.request_digest,
                rec.task_id,
                rec.run_id,
                rec.previous_run_id,
                rec.status,
                rec.last_rpc_id
            ));
        }
        write_atomic_lines(&self.path, &lines).map_err(|e| format!("save client store: {e}"))
    }

    fn record_before_send(&mut self, rec: ClientIntentRecord) -> Result<(), String> {
        let mut next = self.clone();
        next.intents.insert(rec.operation_key.clone(), rec);
        next.save()?;
        *self = next;
        Ok(())
    }

    fn handoff_to_run(
        &mut self,
        operation_key: &str,
        next_run_id: &str,
        next_rpc_id: u64,
    ) -> Result<ClientIntentRecord, String> {
        let mut next = self.clone();
        let rec = next
            .intents
            .get_mut(operation_key)
            .ok_or_else(|| "missing client intent for handoff".to_owned())?;
        rec.previous_run_id = rec.run_id.clone();
        rec.run_id = next_run_id.to_owned();
        rec.last_rpc_id = next_rpc_id;
        rec.status = "handoff_pending".to_owned();
        let cloned = rec.clone();
        next.save()?;
        *self = next;
        Ok(cloned)
    }
}

#[derive(Debug, Default)]
struct GuardDelta<'a> {
    perm_rev: Option<(&'a str, &'a str, u64)>,
    revoked_profile: Option<(&'a str, &'a str)>,
    revoked_event: Option<&'a str>,
    cancelled_event: Option<(&'a str, bool)>,
    settled_event: Option<(&'a str, u64, &'a str)>,
}

#[derive(Clone)]
struct GuardWatermark {
    path: PathBuf,
    high_water_gen: u64,
    min_perm_revisions: BTreeMap<(String, String), u64>,
    revoked_profiles: BTreeSet<(String, String)>,
    revoked_events: BTreeSet<String>,
    cancelled_events: BTreeMap<String, bool>,
    settled_events: BTreeMap<String, (u64, String)>,
}

impl GuardWatermark {
    fn open(path: &Path) -> Result<Self, String> {
        let (lines, _) = read_lines_checked(path)?;
        let mut high_water_gen = 0u64;
        let mut min_perm_revisions = BTreeMap::new();
        let mut revoked_profiles = BTreeSet::new();
        let mut revoked_events = BTreeSet::new();
        let mut cancelled_events = BTreeMap::new();
        let mut settled_events = BTreeMap::new();
        for line in lines {
            if line.starts_with("meta|") {
                let p = expect_fields(&line, "meta", 2)?;
                high_water_gen = parse_u64(p[1], "high_water_gen")?;
            } else if line.starts_with("perm_rev|") {
                let p = expect_fields(&line, "perm_rev", 4)?;
                min_perm_revisions.insert(
                    (p[1].to_owned(), p[2].to_owned()),
                    parse_u64(p[3], "min_permission_revision")?,
                );
            } else if line.starts_with("revoked_profile|") {
                let p = expect_fields(&line, "revoked_profile", 3)?;
                revoked_profiles.insert((p[1].to_owned(), p[2].to_owned()));
            } else if line.starts_with("revoked_event|") {
                let p = expect_fields(&line, "revoked_event", 2)?;
                revoked_events.insert(p[1].to_owned());
            } else if line.starts_with("cancelled_event|") {
                let p = expect_fields(&line, "cancelled_event", 3)?;
                cancelled_events
                    .insert(p[1].to_owned(), parse_bool(p[2], "released_pre_dispatch")?);
            } else if line.starts_with("settled|") {
                let p = expect_fields(&line, "settled", 4)?;
                let units = parse_u64(p[2], "charged_units")?;
                settled_events.insert(p[1].to_owned(), (units, p[3].to_owned()));
            } else {
                return Err(format!("unexpected guard record: {line}"));
            }
        }
        Ok(Self {
            path: path.to_owned(),
            high_water_gen,
            min_perm_revisions,
            revoked_profiles,
            revoked_events,
            cancelled_events,
            settled_events,
        })
    }

    fn save(&self) -> Result<(), String> {
        let mut lines = vec![format!("meta|{}", self.high_water_gen)];
        for ((owner, prof), min_rev) in &self.min_perm_revisions {
            check_safe_field(owner);
            check_safe_field(prof);
            lines.push(format!("perm_rev|{owner}|{prof}|{min_rev}"));
        }
        for (owner, prof) in &self.revoked_profiles {
            check_safe_field(owner);
            check_safe_field(prof);
            lines.push(format!("revoked_profile|{owner}|{prof}"));
        }
        for ev_id in &self.revoked_events {
            check_safe_field(ev_id);
            lines.push(format!("revoked_event|{ev_id}"));
        }
        for (ev_id, released) in &self.cancelled_events {
            check_safe_field(ev_id);
            lines.push(format!("cancelled_event|{ev_id}|{released}"));
        }
        for (ev_id, (units, att_id)) in &self.settled_events {
            check_safe_field(ev_id);
            check_safe_field(att_id);
            lines.push(format!("settled|{ev_id}|{units}|{att_id}"));
        }
        write_atomic_lines(&self.path, &lines).map_err(|e| format!("save guard: {e}"))
    }

    fn min_perm_rev(&self, owner_user_id: &str, profile_id: &str) -> u64 {
        self.min_perm_revisions
            .get(&(owner_user_id.to_owned(), profile_id.to_owned()))
            .copied()
            .unwrap_or(1)
    }

    fn is_profile_revoked(&self, owner_user_id: &str, profile_id: &str) -> bool {
        self.revoked_profiles
            .contains(&(owner_user_id.to_owned(), profile_id.to_owned()))
    }

    fn commit_intent(&mut self, next_gen: u64, delta: &GuardDelta<'_>) -> Result<(), String> {
        let mut next = self.clone();
        if next_gen > next.high_water_gen {
            next.high_water_gen = next_gen;
        }
        if let Some((owner, prof, min_rev)) = delta.perm_rev {
            let entry = next
                .min_perm_revisions
                .entry((owner.to_owned(), prof.to_owned()))
                .or_insert(1);
            if min_rev > *entry {
                *entry = min_rev;
            }
        }
        if let Some((owner, prof)) = delta.revoked_profile {
            next.revoked_profiles
                .insert((owner.to_owned(), prof.to_owned()));
        }
        if let Some(ev_id) = delta.revoked_event {
            next.revoked_events.insert(ev_id.to_owned());
        }
        if let Some((ev_id, released)) = delta.cancelled_event {
            let entry = next
                .cancelled_events
                .entry(ev_id.to_owned())
                .or_insert(released);
            *entry |= released;
        }
        if let Some((ev_id, units, att_id)) = delta.settled_event {
            next.settled_events
                .entry(ev_id.to_owned())
                .or_insert_with(|| (units, att_id.to_owned()));
        }
        next.save()?;
        *self = next;
        Ok(())
    }
}

#[derive(Clone)]
struct SenderStore {
    path: PathBuf,
    discarded_staging: bool,
    generation: u64,
    fencing_epoch: u64,
    profile_perm_revisions: BTreeMap<(String, String), u64>,
    queue_cap: usize,
    storage_unavailable: bool,
    frozen_rollback: bool,
    poisoned_commit: bool,
    attempt_seq: u64,
    receipts: BTreeMap<ReceiptKey, ReceiptRecord>,
    events: BTreeMap<String, OutboxEvent>,
    attempts: Vec<AttemptRecord>,
    revoked_keys: BTreeSet<(String, String)>,
    missing_revoked_events: BTreeSet<String>,
    missing_cancelled_events: BTreeMap<String, bool>,
    missing_settled_events: BTreeMap<String, (u64, String)>,
    journal_entries: Vec<String>,
}

impl SenderStore {
    fn open(path: &Path) -> Result<Self, String> {
        let (lines, discarded_staging) = read_lines_checked(path)?;
        let mut store = Self {
            path: path.to_owned(),
            discarded_staging,
            generation: 0,
            fencing_epoch: 1,
            profile_perm_revisions: BTreeMap::new(),
            queue_cap: DEFAULT_QUEUE_CAP,
            storage_unavailable: false,
            frozen_rollback: false,
            poisoned_commit: false,
            attempt_seq: 0,
            receipts: BTreeMap::new(),
            events: BTreeMap::new(),
            attempts: Vec::new(),
            revoked_keys: BTreeSet::new(),
            missing_revoked_events: BTreeSet::new(),
            missing_cancelled_events: BTreeMap::new(),
            missing_settled_events: BTreeMap::new(),
            journal_entries: Vec::new(),
        };
        for line in lines {
            if line.starts_with("meta|") {
                let p = expect_fields(&line, "meta", 6)?;
                store.generation = parse_u64(p[1], "generation")?;
                store.fencing_epoch = parse_u64(p[2], "fencing_epoch")?;
                store.queue_cap = parse_u64(p[3], "queue_cap")? as usize;
                store.frozen_rollback = parse_bool(p[4], "frozen_rollback")?;
                store.attempt_seq = parse_u64(p[5], "attempt_seq")?;
            } else if line.starts_with("perm_rev|") {
                let p = expect_fields(&line, "perm_rev", 4)?;
                store.profile_perm_revisions.insert(
                    (p[1].to_owned(), p[2].to_owned()),
                    parse_u64(p[3], "permission_revision")?,
                );
            } else if line.starts_with("receipt|") {
                let p = expect_fields(&line, "receipt", 15)?;
                let key = ReceiptKey {
                    owner_user_id: p[1].to_owned(),
                    profile_id: p[2].to_owned(),
                    method: p[3].to_owned(),
                    operation_key: p[4].to_owned(),
                };
                let delivery_state = if p[8] == "-" {
                    None
                } else {
                    Some(DeliveryState::parse(p[8])?)
                };
                let rec = ReceiptRecord {
                    key: key.clone(),
                    params_schema_version: parse_u32(p[5], "params_schema_version")?,
                    request_digest: p[6].to_owned(),
                    state: ReceiptState::parse(p[7])?,
                    delivery_state,
                    event_id: p[9].to_owned(),
                    result_summary: p[10].to_owned(),
                    expires_at_ms: parse_u64(p[11], "expires_at_ms")?,
                    task_id: p[12].to_owned(),
                    run_id: p[13].to_owned(),
                    previous_run_id: p[14].to_owned(),
                };
                if store.receipts.insert(key, rec).is_some() {
                    return Err("duplicate receipt primary key in sender.log".into());
                }
            } else if line.starts_with("event|") {
                let p = expect_fields(&line, "event", 19)?;
                let ev = OutboxEvent {
                    event_id: p[1].to_owned(),
                    operation_key: p[2].to_owned(),
                    task_id: p[3].to_owned(),
                    owner_user_id: p[4].to_owned(),
                    profile_id: p[5].to_owned(),
                    state: EventState::parse(p[6])?,
                    reserve_state: ReserveState::parse(p[7])?,
                    reserve_units: parse_u64(p[8], "reserve_units")?,
                    charged_units: parse_u64(p[9], "charged_units")?,
                    fencing_epoch: parse_u64(p[10], "fencing_epoch")?,
                    permission_revision: parse_u64(p[11], "permission_revision")?,
                    active_worker_id: p[12].to_owned(),
                    active_attempt_id: p[13].to_owned(),
                    cancelled: parse_bool(p[14], "cancelled")?,
                    revoked: parse_bool(p[15], "revoked")?,
                    has_receiver_barrier: parse_bool(p[16], "has_receiver_barrier")?,
                    dedup_expires_at_ms: parse_u64(p[17], "dedup_expires_at_ms")?,
                    acked_attempt_id: p[18].to_owned(),
                };
                if store.events.insert(ev.event_id.clone(), ev).is_some() {
                    return Err("duplicate event_id in sender.log".into());
                }
            } else if line.starts_with("attempt|") {
                let p = expect_fields(&line, "attempt", 7)?;
                store.attempts.push(AttemptRecord {
                    attempt_id: p[1].to_owned(),
                    event_id: p[2].to_owned(),
                    operation_key: p[3].to_owned(),
                    worker_id: p[4].to_owned(),
                    fencing_epoch: parse_u64(p[5], "fencing_epoch")?,
                    state: AttemptState::parse(p[6])?,
                });
            } else if line.starts_with("revoked|") {
                let p = expect_fields(&line, "revoked", 3)?;
                store
                    .revoked_keys
                    .insert((p[1].to_owned(), p[2].to_owned()));
            } else if line.starts_with("missing_revoked|") {
                let p = expect_fields(&line, "missing_revoked", 2)?;
                store.missing_revoked_events.insert(p[1].to_owned());
            } else if line.starts_with("missing_cancelled|") {
                let p = expect_fields(&line, "missing_cancelled", 3)?;
                store
                    .missing_cancelled_events
                    .insert(p[1].to_owned(), parse_bool(p[2], "released_pre_dispatch")?);
            } else if line.starts_with("missing_settled|") {
                let p = expect_fields(&line, "missing_settled", 4)?;
                let units = parse_u64(p[2], "charged_units")?;
                store
                    .missing_settled_events
                    .insert(p[1].to_owned(), (units, p[3].to_owned()));
            } else if line.starts_with("journal|") {
                let p = expect_fields(&line, "journal", 2)?;
                store.journal_entries.push(p[1].to_owned());
            } else {
                return Err(format!("unexpected sender record: {line}"));
            }
        }
        Ok(store)
    }

    fn serialize(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!(
            "meta|{}|{}|{}|{}|{}",
            self.generation,
            self.fencing_epoch,
            self.queue_cap,
            self.frozen_rollback,
            self.attempt_seq
        ));
        for ((owner, prof), rev) in &self.profile_perm_revisions {
            check_safe_field(owner);
            check_safe_field(prof);
            lines.push(format!("perm_rev|{owner}|{prof}|{rev}"));
        }
        for rec in self.receipts.values() {
            let deliv = rec.delivery_state.map_or("-", DeliveryState::as_str);
            for f in [
                rec.key.owner_user_id.as_str(),
                rec.key.profile_id.as_str(),
                rec.key.method.as_str(),
                rec.key.operation_key.as_str(),
                rec.request_digest.as_str(),
                rec.event_id.as_str(),
                rec.result_summary.as_str(),
                rec.task_id.as_str(),
                rec.run_id.as_str(),
                rec.previous_run_id.as_str(),
            ] {
                check_safe_field(f);
            }
            lines.push(format!(
                "receipt|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                rec.key.owner_user_id,
                rec.key.profile_id,
                rec.key.method,
                rec.key.operation_key,
                rec.params_schema_version,
                rec.request_digest,
                rec.state.as_str(),
                deliv,
                rec.event_id,
                rec.result_summary,
                rec.expires_at_ms,
                rec.task_id,
                rec.run_id,
                rec.previous_run_id
            ));
        }
        for ev in self.events.values() {
            for f in [
                ev.event_id.as_str(),
                ev.operation_key.as_str(),
                ev.task_id.as_str(),
                ev.owner_user_id.as_str(),
                ev.profile_id.as_str(),
                ev.active_worker_id.as_str(),
                ev.active_attempt_id.as_str(),
                ev.acked_attempt_id.as_str(),
            ] {
                check_safe_field(f);
            }
            lines.push(format!(
                "event|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                ev.event_id,
                ev.operation_key,
                ev.task_id,
                ev.owner_user_id,
                ev.profile_id,
                ev.state.as_str(),
                ev.reserve_state.as_str(),
                ev.reserve_units,
                ev.charged_units,
                ev.fencing_epoch,
                ev.permission_revision,
                ev.active_worker_id,
                ev.active_attempt_id,
                ev.cancelled,
                ev.revoked,
                ev.has_receiver_barrier,
                ev.dedup_expires_at_ms,
                ev.acked_attempt_id
            ));
        }
        for att in &self.attempts {
            for f in [
                att.attempt_id.as_str(),
                att.event_id.as_str(),
                att.operation_key.as_str(),
                att.worker_id.as_str(),
            ] {
                check_safe_field(f);
            }
            lines.push(format!(
                "attempt|{}|{}|{}|{}|{}|{}",
                att.attempt_id,
                att.event_id,
                att.operation_key,
                att.worker_id,
                att.fencing_epoch,
                att.state.as_str()
            ));
        }
        for (owner, prof) in &self.revoked_keys {
            check_safe_field(owner);
            check_safe_field(prof);
            lines.push(format!("revoked|{owner}|{prof}"));
        }
        for ev_id in &self.missing_revoked_events {
            check_safe_field(ev_id);
            lines.push(format!("missing_revoked|{ev_id}"));
        }
        for (ev_id, released) in &self.missing_cancelled_events {
            check_safe_field(ev_id);
            lines.push(format!("missing_cancelled|{ev_id}|{released}"));
        }
        for (ev_id, (units, att_id)) in &self.missing_settled_events {
            check_safe_field(ev_id);
            check_safe_field(att_id);
            lines.push(format!("missing_settled|{ev_id}|{units}|{att_id}"));
        }
        for je in &self.journal_entries {
            check_safe_field(je);
            lines.push(format!("journal|{je}"));
        }
        lines
    }

    fn profile_perm_rev(&self, owner_user_id: &str, profile_id: &str) -> u64 {
        self.profile_perm_revisions
            .get(&(owner_user_id.to_owned(), profile_id.to_owned()))
            .copied()
            .unwrap_or(1)
    }

    fn is_profile_revoked(&self, owner_user_id: &str, profile_id: &str) -> bool {
        self.revoked_keys
            .contains(&(owner_user_id.to_owned(), profile_id.to_owned()))
    }

    fn commit_with_guard(
        &mut self,
        mut next: Self,
        guard: &mut GuardWatermark,
        delta: &GuardDelta<'_>,
    ) -> Result<(), String> {
        if self.poisoned_commit {
            return Err("commit_failed_reopen_required".to_owned());
        }
        if self.frozen_rollback {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let next_gen = self.generation + 1;
        // Persist monotonic watermark + intent atomically to guard.log BEFORE sender.log.
        // An interruption between the two writes leaves sender.generation < guard.high_water_gen,
        // forcing freeze and restoration of guard facts on the next operation.
        // Any commit failure keeps `self` unmutated and poisons this instance until reopen.
        if let Err(e) = guard.commit_intent(next_gen, delta) {
            self.poisoned_commit = true;
            return Err(e);
        }
        next.generation = next_gen;
        if let Err(e) = write_atomic_lines(&next.path, &next.serialize()) {
            self.poisoned_commit = true;
            return Err(format!("commit sender.log: {e}"));
        }
        *self = next;
        Ok(())
    }

    fn pending_queue_len(&self) -> usize {
        self.events
            .values()
            .filter(|e| e.state == EventState::Pending)
            .count()
    }

    fn is_diverged_from_guard(&self, guard: &GuardWatermark) -> bool {
        if self.generation != guard.high_water_gen {
            return true;
        }
        if guard
            .revoked_profiles
            .iter()
            .any(|scope| !self.revoked_keys.contains(scope))
        {
            return true;
        }
        if guard
            .min_perm_revisions
            .iter()
            .any(|((owner, prof), min_rev)| self.profile_perm_rev(owner, prof) < *min_rev)
        {
            return true;
        }
        if guard.revoked_events.iter().any(|ev_id| {
            !matches!(self.events.get(ev_id), Some(ev) if ev.revoked)
                && !self.missing_revoked_events.contains(ev_id)
        }) {
            return true;
        }
        for (ev_id, &pre_dispatch_released) in &guard.cancelled_events {
            match self.events.get(ev_id) {
                Some(ev) => {
                    if !ev.cancelled
                        || (pre_dispatch_released
                            && ev.state != EventState::Acked
                            && !guard.settled_events.contains_key(ev_id)
                            && ev.reserve_state != ReserveState::Released)
                    {
                        return true;
                    }
                }
                None => {
                    if !matches!(
                        self.missing_cancelled_events.get(ev_id),
                        Some(&released) if released || !pre_dispatch_released
                    ) {
                        return true;
                    }
                }
            }
        }
        for (ev_id, (charged, acked_att_id)) in &guard.settled_events {
            match self.events.get(ev_id) {
                Some(ev) => {
                    if ev.state != EventState::Acked
                        || ev.reserve_state != ReserveState::Settled
                        || ev.charged_units != *charged
                        || ev.acked_attempt_id != *acked_att_id
                    {
                        return true;
                    }
                    if self.attempts.iter().any(|att| {
                        att.event_id == *ev_id
                            && att.attempt_id == *acked_att_id
                            && att.state != AttemptState::Acked
                    }) {
                        return true;
                    }
                    if self.receipts.values().any(|rec| {
                        rec.event_id == *ev_id && rec.delivery_state != Some(DeliveryState::Acked)
                    }) {
                        return true;
                    }
                }
                None => {
                    if self.missing_settled_events.get(ev_id)
                        != Some(&(*charged, acked_att_id.clone()))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn has_durable_maybe_sent(
        &self,
        event_id: &str,
        attempt_id: &str,
        operation_key: &str,
        epoch: u64,
        guard: &GuardWatermark,
    ) -> bool {
        if self.poisoned_commit || self.frozen_rollback || self.is_diverged_from_guard(guard) {
            return false;
        }
        let Some(ev) = self.events.get(event_id) else {
            return false;
        };
        let current_rev = self.profile_perm_rev(&ev.owner_user_id, &ev.profile_id);
        if ev.operation_key != operation_key
            || ev.state != EventState::MaybeSent
            || ev.reserve_state != ReserveState::Held
            || ev.cancelled
            || ev.revoked
            || self.is_profile_revoked(&ev.owner_user_id, &ev.profile_id)
            || ev.permission_revision != current_rev
            || ev.fencing_epoch != epoch
            || self.fencing_epoch != epoch
            || ev.active_attempt_id != attempt_id
        {
            return false;
        }
        self.attempts.iter().any(|a| {
            a.event_id == event_id
                && a.attempt_id == attempt_id
                && a.operation_key == operation_key
                && a.worker_id == ev.active_worker_id
                && a.fencing_epoch == epoch
                && a.state == AttemptState::MaybeSent
        })
    }

    fn check_rollback_against_guard(&mut self, guard: &GuardWatermark) -> Result<bool, String> {
        if self.poisoned_commit {
            return Err("commit_failed_reopen_required".to_owned());
        }
        if !self.frozen_rollback && !self.is_diverged_from_guard(guard) {
            return Ok(false);
        }
        let mut next = self.clone();
        let mut changed = false;
        if !next.frozen_rollback {
            next.frozen_rollback = true;
            changed = true;
        }
        for scope in &guard.revoked_profiles {
            if next.revoked_keys.insert(scope.clone()) {
                changed = true;
            }
        }
        for (scope, min_rev) in &guard.min_perm_revisions {
            let entry = next
                .profile_perm_revisions
                .entry(scope.clone())
                .or_insert(1);
            if *entry < *min_rev {
                *entry = *min_rev;
                changed = true;
            }
        }
        for ev_id in &guard.revoked_events {
            if let Some(ev) = next.events.get_mut(ev_id) {
                if !ev.revoked {
                    ev.revoked = true;
                    changed = true;
                }
            } else if next.missing_revoked_events.insert(ev_id.clone()) {
                changed = true;
            }
        }
        for (ev_id, &pre_dispatch_released) in &guard.cancelled_events {
            if let Some(ev) = next.events.get_mut(ev_id) {
                if !ev.cancelled {
                    ev.cancelled = true;
                    changed = true;
                }
                if pre_dispatch_released
                    && ev.state != EventState::Acked
                    && !guard.settled_events.contains_key(ev_id)
                    && ev.reserve_state != ReserveState::Released
                {
                    ev.reserve_state = ReserveState::Released;
                    changed = true;
                }
            } else if let Some(entry) = next.missing_cancelled_events.get_mut(ev_id) {
                if pre_dispatch_released && !*entry {
                    *entry = true;
                    changed = true;
                }
            } else {
                next.missing_cancelled_events
                    .insert(ev_id.clone(), pre_dispatch_released);
                changed = true;
            }
        }
        for (ev_id, (charged, acked_att_id)) in &guard.settled_events {
            if let Some(ev) = next.events.get_mut(ev_id) {
                if ev.state != EventState::Acked {
                    ev.state = EventState::Acked;
                    changed = true;
                }
                if ev.reserve_state != ReserveState::Settled {
                    ev.reserve_state = ReserveState::Settled;
                    changed = true;
                }
                if ev.charged_units != *charged {
                    ev.charged_units = *charged;
                    changed = true;
                }
                if ev.acked_attempt_id != *acked_att_id {
                    ev.acked_attempt_id = acked_att_id.clone();
                    changed = true;
                }
                for att in &mut next.attempts {
                    if att.event_id == *ev_id
                        && att.attempt_id == *acked_att_id
                        && att.state != AttemptState::Acked
                    {
                        att.state = AttemptState::Acked;
                        changed = true;
                    }
                }
                for rec in next.receipts.values_mut() {
                    if rec.event_id == *ev_id && rec.delivery_state != Some(DeliveryState::Acked) {
                        rec.delivery_state = Some(DeliveryState::Acked);
                        changed = true;
                    }
                }
            } else {
                let target = (*charged, acked_att_id.clone());
                if next.missing_settled_events.get(ev_id) != Some(&target) {
                    next.missing_settled_events.insert(ev_id.clone(), target);
                    changed = true;
                }
            }
        }
        for ev in next.events.values_mut() {
            if ev.state != EventState::Acked && ev.state != EventState::SnapshotRollbackFrozen {
                ev.state = EventState::SnapshotRollbackFrozen;
                changed = true;
            }
        }
        if changed {
            if let Err(e) = write_atomic_lines(&next.path, &next.serialize()) {
                self.poisoned_commit = true;
                return Err(format!("persist rollback freeze: {e}"));
            }
            *self = next;
        }
        Ok(true)
    }

    /// Order of checks from #84 §2.3 / §2.5:
    /// rollback/guard integrity -> current authz/revocation (BEFORE lookup) -> storage availability
    /// -> lookup inside trusted profile -> compare `(params_schema_version, request_digest, task_id)`.
    fn admit_rpc(
        &mut self,
        chan: &TrustedChannel,
        input: &RpcInput<'_>,
        now_ms: u64,
        guard: &mut GuardWatermark,
    ) -> Result<RpcAck, RpcErr> {
        if self.poisoned_commit {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "commit_failed_reopen_required",
            });
        }
        let frozen = self
            .check_rollback_against_guard(guard)
            .map_err(|_| RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "rollback_freeze_persist_failed",
            })?;
        if frozen {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "snapshot_rollback_frozen",
            });
        }
        if chan.revoked || self.is_profile_revoked(&chan.owner_user_id, &chan.profile_id) {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "revoked_before_lookup",
            });
        }
        let current_rev = self.profile_perm_rev(&chan.owner_user_id, &chan.profile_id);
        if chan.permission_revision != current_rev {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "stale_permission_revision",
            });
        }
        if self.storage_unavailable {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "authz_storage_unavailable_fail_closed",
            });
        }

        let key = ReceiptKey {
            owner_user_id: chan.owner_user_id.clone(),
            profile_id: chan.profile_id.clone(),
            method: input.method.to_owned(),
            operation_key: input.operation_key.to_owned(),
        };

        if let Some(existing) = self.receipts.get(&key) {
            if existing.params_schema_version != input.params_schema_version
                || existing.request_digest != input.request_digest
                || existing.task_id != input.task_id
            {
                return Err(RpcErr {
                    code: ERR_IDEMPOTENCY_CONFLICT,
                    receipt_state: None,
                    reason: "idempotency_params_or_schema_mismatch",
                });
            }
            if existing.state == ReceiptState::Committed && now_ms > existing.expires_at_ms {
                return Ok(RpcAck {
                    receipt_state: ReceiptState::ExpiredTtl,
                    delivery_state: existing.delivery_state,
                    replayed: true,
                    result_summary: "expired_requires_reconciliation".to_owned(),
                });
            }
            return Ok(RpcAck {
                receipt_state: existing.state,
                delivery_state: existing.delivery_state,
                replayed: true,
                result_summary: existing.result_summary.clone(),
            });
        }

        if input.requires_delivery
            && (input.event_id.is_empty()
                || self.events.contains_key(input.event_id)
                || self.missing_revoked_events.contains(input.event_id)
                || self.missing_cancelled_events.contains_key(input.event_id)
                || self.missing_settled_events.contains_key(input.event_id))
        {
            return Err(RpcErr {
                code: ERR_IDEMPOTENCY_CONFLICT,
                receipt_state: None,
                reason: "event_id_empty_or_already_exists",
            });
        }

        // Pre-admission queue check leaves zero reserve and zero Outbox events.
        if input.requires_delivery && self.pending_queue_len() >= self.queue_cap {
            return Err(RpcErr {
                code: ERR_CAPACITY_LIMIT_EXCEEDED,
                receipt_state: Some(ReceiptState::RejectedPreCommit),
                reason: "queue_full_rejected_pre_commit",
            });
        }

        let (event_id, delivery_state) = if input.requires_delivery {
            (input.event_id.to_owned(), Some(DeliveryState::NotSent))
        } else {
            (String::new(), None)
        };

        let result_summary = if input.requires_delivery {
            format!("queued_{}", input.event_id)
        } else {
            format!("journal_{}", input.operation_key)
        };

        let mut next = self.clone();
        next.receipts.insert(
            key.clone(),
            ReceiptRecord {
                key,
                params_schema_version: input.params_schema_version,
                request_digest: input.request_digest.to_owned(),
                state: ReceiptState::Committed,
                event_id: event_id.clone(),
                delivery_state,
                result_summary: result_summary.clone(),
                expires_at_ms: now_ms.saturating_add(input.ttl_ms),
                task_id: input.task_id.to_owned(),
                run_id: input.run_id.to_owned(),
                previous_run_id: input.previous_run_id.to_owned(),
            },
        );

        if input.requires_delivery {
            next.events.insert(
                event_id.clone(),
                OutboxEvent {
                    event_id,
                    operation_key: input.operation_key.to_owned(),
                    task_id: input.task_id.to_owned(),
                    owner_user_id: chan.owner_user_id.clone(),
                    profile_id: chan.profile_id.clone(),
                    state: EventState::Pending,
                    reserve_state: ReserveState::Held,
                    reserve_units: input.reserve_units,
                    charged_units: 0,
                    fencing_epoch: next.fencing_epoch,
                    permission_revision: current_rev,
                    active_worker_id: String::new(),
                    active_attempt_id: String::new(),
                    cancelled: false,
                    revoked: false,
                    has_receiver_barrier: input.has_receiver_barrier,
                    dedup_expires_at_ms: input.dedup_expires_at_ms,
                    acked_attempt_id: String::new(),
                },
            );
        } else {
            next.journal_entries.push(input.operation_key.to_owned());
        }

        self.commit_with_guard(next, guard, &GuardDelta::default())
            .map_err(|_| RpcErr {
                code: ERR_INTERNAL_ERROR,
                receipt_state: Some(ReceiptState::StorageUnavailable),
                reason: "commit_failed",
            })?;

        Ok(RpcAck {
            receipt_state: ReceiptState::Committed,
            delivery_state,
            replayed: false,
            result_summary,
        })
    }

    fn insert_in_progress_receipt(
        &mut self,
        chan: &TrustedChannel,
        input: &RpcInput<'_>,
        now_ms: u64,
        guard: &mut GuardWatermark,
    ) -> Result<(), String> {
        if self.check_rollback_against_guard(guard)? {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let key = ReceiptKey {
            owner_user_id: chan.owner_user_id.clone(),
            profile_id: chan.profile_id.clone(),
            method: input.method.to_owned(),
            operation_key: input.operation_key.to_owned(),
        };
        let mut next = self.clone();
        next.receipts.insert(
            key.clone(),
            ReceiptRecord {
                key,
                params_schema_version: input.params_schema_version,
                request_digest: input.request_digest.to_owned(),
                state: ReceiptState::InProgress,
                event_id: String::new(),
                delivery_state: None,
                result_summary: "in_progress".to_owned(),
                expires_at_ms: now_ms.saturating_add(input.ttl_ms),
                task_id: input.task_id.to_owned(),
                run_id: input.run_id.to_owned(),
                previous_run_id: input.previous_run_id.to_owned(),
            },
        );
        self.commit_with_guard(next, guard, &GuardDelta::default())
    }

    fn get_receipt(
        &self,
        chan: &TrustedChannel,
        method: &str,
        operation_key: &str,
        now_ms: u64,
        guard: &GuardWatermark,
    ) -> Result<RpcAck, RpcErr> {
        if !chan.supports_rpc_replay_v1 {
            return Err(RpcErr {
                code: ERR_METHOD_NOT_FOUND,
                receipt_state: None,
                reason: "unsupported_server_missing_rpc_replay_v1",
            });
        }
        // Authz / revocation / guard integrity checks strictly BEFORE lookup, omitting `receipt_state` (zero oracle).
        if chan.revoked
            || self.is_profile_revoked(&chan.owner_user_id, &chan.profile_id)
            || guard.is_profile_revoked(&chan.owner_user_id, &chan.profile_id)
        {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "revoked_before_lookup",
            });
        }
        if self.poisoned_commit {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "commit_failed_reopen_required",
            });
        }
        if self.frozen_rollback || self.is_diverged_from_guard(guard) {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "snapshot_rollback_frozen",
            });
        }
        let current_rev = self
            .profile_perm_rev(&chan.owner_user_id, &chan.profile_id)
            .max(guard.min_perm_rev(&chan.owner_user_id, &chan.profile_id));
        if chan.permission_revision != current_rev {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "stale_permission_revision",
            });
        }
        if self.storage_unavailable {
            return Err(RpcErr {
                code: ERR_POLICY_DENIED,
                receipt_state: None,
                reason: "authz_storage_unavailable_fail_closed",
            });
        }
        let key = ReceiptKey {
            owner_user_id: chan.owner_user_id.clone(),
            profile_id: chan.profile_id.clone(),
            method: method.to_owned(),
            operation_key: operation_key.to_owned(),
        };
        let Some(rec) = self.receipts.get(&key) else {
            return Err(RpcErr {
                code: ERR_NOT_FOUND,
                receipt_state: Some(ReceiptState::Absent),
                reason: "not_found_in_caller_profile",
            });
        };
        let effective_state = if rec.state == ReceiptState::Committed && now_ms > rec.expires_at_ms
        {
            ReceiptState::ExpiredTtl
        } else {
            rec.state
        };
        Ok(RpcAck {
            receipt_state: effective_state,
            delivery_state: rec.delivery_state,
            replayed: true,
            result_summary: rec.result_summary.clone(),
        })
    }

    fn stage_without_commit(
        &self,
        input: &RpcInput<'_>,
        chan: &TrustedChannel,
        now_ms: u64,
    ) -> Result<(), String> {
        if self.poisoned_commit {
            return Err("commit_failed_reopen_required".to_owned());
        }
        let mut lines = self.serialize();
        lines.push(format!(
            "receipt|{}|{}|{}|{}|{}|{}|committed|not_sent|{}|staged|{}|{}|{}|{}",
            chan.owner_user_id,
            chan.profile_id,
            input.method,
            input.operation_key,
            input.params_schema_version,
            input.request_digest,
            input.event_id,
            now_ms.saturating_add(input.ttl_ms),
            input.task_id,
            input.run_id,
            input.previous_run_id
        ));
        lines.push(format!(
            "event|{}|{}|{}|{}|{}|pending|held|{}|0|{}|{}|||false|false|{}|{}|",
            input.event_id,
            input.operation_key,
            input.task_id,
            chan.owner_user_id,
            chan.profile_id,
            input.reserve_units,
            self.fencing_epoch,
            chan.permission_revision,
            input.has_receiver_barrier,
            input.dedup_expires_at_ms
        ));
        write_staging_only(&self.path, &lines).map_err(|e| format!("write staging: {e}"))
    }

    fn cancel_before_dispatch(
        &mut self,
        event_id: &str,
        guard: &mut GuardWatermark,
    ) -> Result<bool, String> {
        if self.check_rollback_against_guard(guard)? {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let mut next = self.clone();
        let ev = next
            .events
            .get_mut(event_id)
            .ok_or_else(|| "missing event".to_owned())?;
        ev.cancelled = true;
        let released = if ev.state == EventState::Pending {
            ev.state = EventState::CancelledPreDispatch;
            ev.reserve_state = ReserveState::Released;
            true
        } else {
            // Outcome already uncertain (`MaybeSent`): reserve stays `Held`.
            false
        };
        self.commit_with_guard(
            next,
            guard,
            &GuardDelta {
                cancelled_event: Some((event_id, released)),
                ..GuardDelta::default()
            },
        )?;
        Ok(released)
    }

    fn bump_profile_perm_revision(
        &mut self,
        owner_user_id: &str,
        profile_id: &str,
        guard: &mut GuardWatermark,
    ) -> Result<u64, String> {
        if self.check_rollback_against_guard(guard)? {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let mut next = self.clone();
        let scope = (owner_user_id.to_owned(), profile_id.to_owned());
        let next_rev = next.profile_perm_rev(owner_user_id, profile_id) + 1;
        next.profile_perm_revisions.insert(scope, next_rev);
        self.commit_with_guard(
            next,
            guard,
            &GuardDelta {
                perm_rev: Some((owner_user_id, profile_id, next_rev)),
                ..GuardDelta::default()
            },
        )?;
        Ok(next_rev)
    }

    fn revoke_event_or_profile(
        &mut self,
        owner_user_id: &str,
        profile_id: &str,
        event_id: &str,
        guard: &mut GuardWatermark,
    ) -> Result<bool, String> {
        if self.check_rollback_against_guard(guard)? {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let mut next = self.clone();
        let ev = next
            .events
            .get_mut(event_id)
            .ok_or_else(|| "missing event".to_owned())?;
        if ev.owner_user_id != owner_user_id || ev.profile_id != profile_id {
            return Err("event belongs to different owner or profile".to_owned());
        }
        ev.revoked = true;
        let released = if ev.state == EventState::Pending {
            ev.state = EventState::RevokedPreDispatch;
            ev.reserve_state = ReserveState::Released;
            true
        } else {
            // After durable `MaybeSent`, revocation MUST NOT release the reserve.
            false
        };
        let scope = (owner_user_id.to_owned(), profile_id.to_owned());
        let next_rev = next.profile_perm_rev(owner_user_id, profile_id) + 1;
        next.profile_perm_revisions.insert(scope.clone(), next_rev);
        next.revoked_keys.insert(scope);
        self.commit_with_guard(
            next,
            guard,
            &GuardDelta {
                perm_rev: Some((owner_user_id, profile_id, next_rev)),
                revoked_profile: Some((owner_user_id, profile_id)),
                revoked_event: Some(event_id),
                cancelled_event: None,
                settled_event: None,
            },
        )?;
        Ok(released)
    }

    fn mark_maybe_sent(
        &mut self,
        event_id: &str,
        worker_id: &str,
        expected_epoch: u64,
        expected_perm_rev: u64,
        guard: &mut GuardWatermark,
    ) -> Result<AttemptRecord, i32> {
        if self
            .check_rollback_against_guard(guard)
            .map_err(|_| ERR_POLICY_DENIED)?
        {
            return Err(ERR_POLICY_DENIED);
        }
        let op_key = {
            let Some(ev) = self.events.get(event_id) else {
                return Err(ERR_NOT_FOUND);
            };
            if ev.cancelled
                || ev.revoked
                || self.is_profile_revoked(&ev.owner_user_id, &ev.profile_id)
            {
                return Err(ERR_POLICY_DENIED);
            }
            if ev.fencing_epoch != expected_epoch || self.fencing_epoch != expected_epoch {
                return Err(ERR_FENCING_CONFLICT);
            }
            let current_rev = self.profile_perm_rev(&ev.owner_user_id, &ev.profile_id);
            if ev.permission_revision != expected_perm_rev || current_rev != expected_perm_rev {
                return Err(ERR_POLICY_DENIED);
            }
            if ev.reserve_state != ReserveState::Held {
                return Err(ERR_POLICY_DENIED);
            }
            if !matches!(ev.state, EventState::Pending | EventState::MaybeSent) {
                return Err(ERR_POLICY_DENIED);
            }
            ev.operation_key.clone()
        };

        let mut next = self.clone();
        next.attempt_seq += 1;
        let att = AttemptRecord {
            attempt_id: format!("att-{}", next.attempt_seq),
            event_id: event_id.to_owned(),
            operation_key: op_key,
            worker_id: worker_id.to_owned(),
            fencing_epoch: expected_epoch,
            state: AttemptState::MaybeSent,
        };
        next.attempts.push(att.clone());
        if let Some(ev) = next.events.get_mut(event_id) {
            ev.state = EventState::MaybeSent;
            ev.active_worker_id = worker_id.to_owned();
            ev.active_attempt_id = att.attempt_id.clone();
        }
        for rec in next.receipts.values_mut() {
            if rec.event_id == event_id {
                rec.delivery_state = Some(DeliveryState::MaybeSent);
            }
        }
        self.commit_with_guard(next, guard, &GuardDelta::default())
            .map_err(|_| ERR_INTERNAL_ERROR)?;
        Ok(att)
    }

    fn attempt_transfer_owner(
        &mut self,
        event_id: &str,
        new_worker_id: &str,
        new_epoch: u64,
        receiver: Option<&mut ReceiverStore>,
        guard: &mut GuardWatermark,
    ) -> Result<(), &'static str> {
        if self.poisoned_commit {
            return Err("commit_failed_reopen_required");
        }
        if self
            .check_rollback_against_guard(guard)
            .map_err(|_| "rollback_freeze_persist_failed")?
        {
            return Err("snapshot_rollback_frozen");
        }
        let (state, has_barrier, cancelled, revoked, reserve_state, ev_perm_rev, owner, profile) = {
            let ev = self.events.get(event_id).ok_or("missing_event")?;
            (
                ev.state,
                ev.has_receiver_barrier,
                ev.cancelled,
                ev.revoked,
                ev.reserve_state,
                ev.permission_revision,
                ev.owner_user_id.clone(),
                ev.profile_id.clone(),
            )
        };
        if cancelled || revoked || self.is_profile_revoked(&owner, &profile) {
            return Err("event_cancelled_or_revoked");
        }
        if ev_perm_rev != self.profile_perm_rev(&owner, &profile) {
            return Err("stale_permission_revision");
        }
        if reserve_state != ReserveState::Held {
            return Err("reserve_not_held");
        }
        if !matches!(state, EventState::Pending | EventState::MaybeSent) {
            return Err("invalid_state_for_transfer");
        }
        if state == EventState::MaybeSent && !has_barrier {
            // ADR-0007: without an atomic owner/epoch barrier at receiver, dangerous transfer is blocked.
            let mut next = self.clone();
            if let Some(ev) = next.events.get_mut(event_id) {
                ev.state = EventState::NeedsReconciliation;
            }
            self.commit_with_guard(next, guard, &GuardDelta::default())
                .map_err(|_| "commit_failed")?;
            return Err("transfer_blocked_without_barrier");
        }
        // Single global `fencing_epoch` model: refuse transfer while another active event
        // (`Pending` or `MaybeSent`) coexists so parallel events are not silently blocked.
        if self.events.values().any(|other| {
            other.event_id != event_id
                && matches!(other.state, EventState::Pending | EventState::MaybeSent)
        }) {
            return Err("transfer_requires_single_active_event");
        }
        if new_epoch <= self.fencing_epoch {
            return Err("epoch_must_increase");
        }
        if has_barrier {
            let recv = receiver.ok_or("missing_receiver_barrier")?;
            recv.advance_epoch_barrier(new_epoch)
                .map_err(|_| "receiver_barrier_commit_failed")?;
        }
        let mut next = self.clone();
        next.fencing_epoch = new_epoch;
        if let Some(ev) = next.events.get_mut(event_id) {
            ev.fencing_epoch = new_epoch;
            ev.active_worker_id = new_worker_id.to_owned();
            ev.active_attempt_id.clear();
        }
        self.commit_with_guard(next, guard, &GuardDelta::default())
            .map_err(|_| "commit_failed")?;
        Ok(())
    }

    fn apply_ack(
        &mut self,
        ack: &AckInput<'_>,
        guard: &mut GuardWatermark,
    ) -> Result<AckOutcome, String> {
        if self.check_rollback_against_guard(guard)? {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let (
            ev_state,
            ev_reserve_state,
            ev_epoch,
            ev_worker_id,
            ev_active_att_id,
            ev_acked_att_id,
            ev_revoked,
        ) = {
            let ev = self
                .events
                .get(ack.event_id)
                .ok_or_else(|| "missing event for ack".to_owned())?;
            (
                ev.state,
                ev.reserve_state,
                ev.fencing_epoch,
                ev.active_worker_id.clone(),
                ev.active_attempt_id.clone(),
                ev.acked_attempt_id.clone(),
                ev.revoked,
            )
        };

        let att_idx = self
            .attempts
            .iter()
            .position(|a| {
                a.event_id == ack.event_id
                    && a.attempt_id == ack.attempt_id
                    && a.worker_id == ack.worker_id
                    && a.fencing_epoch == ack.fencing_epoch
            })
            .ok_or_else(|| "unknown or mismatched attempt for ack".to_owned())?;

        // Duplicate ACK for the already-settled event is a pure idempotent no-op.
        if ev_state == EventState::Acked {
            if ev_acked_att_id == ack.attempt_id
                && self.attempts[att_idx].state == AttemptState::Acked
            {
                return Ok(AckOutcome::DuplicateNoOp);
            }
            return Ok(AckOutcome::StaleRejected);
        }

        if !matches!(
            ev_state,
            EventState::MaybeSent | EventState::NeedsReconciliation
        ) {
            return Err(format!(
                "invalid event state for ack: {}",
                ev_state.as_str()
            ));
        }
        if ev_reserve_state != ReserveState::Held {
            return Err("event reserve is not held".to_owned());
        }
        if self.attempts[att_idx].state == AttemptState::StaleRejected {
            return Ok(AckOutcome::StaleRejected);
        }

        // Stale executor, epoch, or superseded attempt MUST NOT alter current result or reserve.
        if ack.fencing_epoch != ev_epoch
            || ack.worker_id != ev_worker_id
            || ack.attempt_id != ev_active_att_id
        {
            let mut next = self.clone();
            next.attempts[att_idx].state = AttemptState::StaleRejected;
            self.commit_with_guard(next, guard, &GuardDelta::default())?;
            return Ok(AckOutcome::StaleRejected);
        }

        let mut next = self.clone();
        if let Some(ev) = next.events.get_mut(ack.event_id) {
            ev.state = EventState::Acked;
            ev.reserve_state = ReserveState::Settled;
            ev.charged_units = ack.charged_units;
            ev.acked_attempt_id = ack.attempt_id.to_owned();
        }
        next.attempts[att_idx].state = AttemptState::Acked;
        for rec in next.receipts.values_mut() {
            if rec.event_id == ack.event_id {
                rec.delivery_state = Some(DeliveryState::Acked);
            }
        }
        // NOTE: `next.revoked_keys` and `ev.revoked` are NEVER cleared by late ACK.
        self.commit_with_guard(
            next,
            guard,
            &GuardDelta {
                perm_rev: None,
                revoked_profile: None,
                revoked_event: None,
                cancelled_event: None,
                settled_event: Some((ack.event_id, ack.charged_units, ack.attempt_id)),
            },
        )?;
        if ev_revoked {
            Ok(AckOutcome::LateSettledAfterRevoke)
        } else {
            Ok(AckOutcome::SettledNow)
        }
    }

    fn mark_needs_reconciliation(
        &mut self,
        event_id: &str,
        guard: &mut GuardWatermark,
    ) -> Result<(), String> {
        if self.check_rollback_against_guard(guard)? {
            return Err("snapshot_rollback_frozen".to_owned());
        }
        let mut next = self.clone();
        let ev = next
            .events
            .get_mut(event_id)
            .ok_or_else(|| "missing event".to_owned())?;
        ev.state = EventState::NeedsReconciliation;
        // Reserve remains strictly `Held` while outcome is uncertain.
        for att in &mut next.attempts {
            if att.event_id == event_id && att.state == AttemptState::MaybeSent {
                att.state = AttemptState::UnknownOutcome;
            }
        }
        self.commit_with_guard(next, guard, &GuardDelta::default())
    }
}

struct WireLog {
    path: PathBuf,
    frames: Vec<WireFrame>,
}

impl WireLog {
    fn open(path: &Path) -> Result<Self, String> {
        let (lines, _) = read_lines_checked(path)?;
        let mut frames = Vec::new();
        for line in lines {
            let p = expect_fields(&line, "frame", 5)?;
            if p[0] != "frame" {
                return Err(format!("unexpected wire tag: {}", p[0]));
            }
            frames.push(WireFrame {
                event_id: p[1].to_owned(),
                attempt_id: p[2].to_owned(),
                operation_key: p[3].to_owned(),
                fencing_epoch: parse_u64(p[4], "fencing_epoch")?,
            });
        }
        Ok(Self {
            path: path.to_owned(),
            frames,
        })
    }

    fn emit_checked(
        &mut self,
        sender_path: &Path,
        guard_path: &Path,
        frame: WireFrame,
    ) -> Result<(), String> {
        // Hard invariant: reopen sender.log and guard.log from disk and prove a live, consistent,
        // active durable MaybeSent mark BEFORE any external byte.
        let disk_guard = GuardWatermark::open(guard_path)?;
        let disk_sender = SenderStore::open(sender_path)?;
        if !disk_sender.has_durable_maybe_sent(
            &frame.event_id,
            &frame.attempt_id,
            &frame.operation_key,
            frame.fencing_epoch,
            &disk_guard,
        ) {
            return Err("refused external byte without live active MaybeSent mark on disk".into());
        }
        check_safe_field(&frame.event_id);
        check_safe_field(&frame.attempt_id);
        check_safe_field(&frame.operation_key);
        let mut lines: Vec<String> = self
            .frames
            .iter()
            .map(|f| {
                format!(
                    "frame|{}|{}|{}|{}",
                    f.event_id, f.attempt_id, f.operation_key, f.fencing_epoch
                )
            })
            .collect();
        lines.push(format!(
            "frame|{}|{}|{}|{}",
            frame.event_id, frame.attempt_id, frame.operation_key, frame.fencing_epoch
        ));
        write_atomic_lines(&self.path, &lines).map_err(|e| format!("write wire.log: {e}"))?;
        self.frames.push(frame);
        Ok(())
    }
}

#[derive(Clone)]
struct ReceiverStore {
    path: PathBuf,
    attempts_received: u64,
    effects_applied: u64,
    highest_epoch: u64,
    keys: BTreeMap<String, ReceiverKeyRecord>,
    applied_log: Vec<String>,
}

impl ReceiverStore {
    fn open(path: &Path) -> Result<Self, String> {
        let (lines, _) = read_lines_checked(path)?;
        let mut store = Self {
            path: path.to_owned(),
            attempts_received: 0,
            effects_applied: 0,
            highest_epoch: 0,
            keys: BTreeMap::new(),
            applied_log: Vec::new(),
        };
        for line in lines {
            if line.starts_with("meta|") {
                let p = expect_fields(&line, "meta", 4)?;
                store.attempts_received = parse_u64(p[1], "attempts_received")?;
                store.effects_applied = parse_u64(p[2], "effects_applied")?;
                store.highest_epoch = parse_u64(p[3], "highest_epoch")?;
            } else if line.starts_with("key|") {
                let p = expect_fields(&line, "key", 5)?;
                let rec = ReceiverKeyRecord {
                    dedup_key: p[1].to_owned(),
                    fencing_epoch: parse_u64(p[2], "fencing_epoch")?,
                    applied_attempt_id: p[3].to_owned(),
                    expires_at_ms: parse_u64(p[4], "expires_at_ms")?,
                };
                if store.keys.insert(rec.dedup_key.clone(), rec).is_some() {
                    return Err("duplicate dedup_key in receiver.log".into());
                }
            } else if line.starts_with("effect|") {
                let p = expect_fields(&line, "effect", 2)?;
                store.applied_log.push(p[1].to_owned());
            } else {
                return Err(format!("unexpected receiver record: {line}"));
            }
        }
        Ok(store)
    }

    fn save(&self) -> Result<(), String> {
        let mut lines = vec![format!(
            "meta|{}|{}|{}",
            self.attempts_received, self.effects_applied, self.highest_epoch
        )];
        for rec in self.keys.values() {
            check_safe_field(&rec.dedup_key);
            check_safe_field(&rec.applied_attempt_id);
            lines.push(format!(
                "key|{}|{}|{}|{}",
                rec.dedup_key, rec.fencing_epoch, rec.applied_attempt_id, rec.expires_at_ms
            ));
        }
        for e in &self.applied_log {
            check_safe_field(e);
            lines.push(format!("effect|{e}"));
        }
        write_atomic_lines(&self.path, &lines).map_err(|e| format!("save receiver.log: {e}"))
    }

    fn expire_keys(&mut self, now_ms: u64) -> Result<(), String> {
        let mut next = self.clone();
        next.keys.retain(|_, rec| now_ms <= rec.expires_at_ms);
        next.save()?;
        *self = next;
        Ok(())
    }

    fn advance_epoch_barrier(&mut self, new_epoch: u64) -> Result<(), String> {
        if new_epoch > self.highest_epoch {
            let mut next = self.clone();
            next.highest_epoch = new_epoch;
            next.save()?;
            *self = next;
        }
        Ok(())
    }

    fn apply(&mut self, call: &ReceiverCall<'_>) -> Result<ReceiverDecision, String> {
        let mut next = self.clone();
        next.attempts_received += 1;
        if call.enforce_epoch_barrier && call.fencing_epoch < next.highest_epoch {
            next.save()?;
            *self = next;
            return Ok(ReceiverDecision::StaleEpochRejected);
        }
        if call.mode == DedupMode::DedupSupported {
            if let Some(existing) = next.keys.get(call.dedup_key) {
                if call.now_ms <= existing.expires_at_ms {
                    next.save()?;
                    *self = next;
                    return Ok(ReceiverDecision::Deduplicated);
                }
            }
        }
        if call.fencing_epoch > next.highest_epoch {
            next.highest_epoch = call.fencing_epoch;
        }
        next.effects_applied += 1;
        next.applied_log
            .push(format!("{}:{}", call.dedup_key, call.attempt_id));
        if call.mode == DedupMode::DedupSupported {
            next.keys.insert(
                call.dedup_key.to_owned(),
                ReceiverKeyRecord {
                    dedup_key: call.dedup_key.to_owned(),
                    fencing_epoch: call.fencing_epoch,
                    applied_attempt_id: call.attempt_id.to_owned(),
                    expires_at_ms: call.dedup_expires_at_ms,
                },
            );
        }
        next.save()?;
        *self = next;
        Ok(ReceiverDecision::Applied)
    }

    fn has_duplicate_effect(&self) -> bool {
        let mut seen = BTreeSet::new();
        for item in &self.applied_log {
            let key = item.rsplit_once(':').map_or(item.as_str(), |(k, _)| k);
            if !seen.insert(key) {
                return true;
            }
        }
        false
    }
}

fn client_query_receipt(
    sender: &SenderStore,
    chan: &TrustedChannel,
    method: &str,
    operation_key: &str,
    now_ms: u64,
    guard: &GuardWatermark,
) -> ClientLookupOutcome {
    match sender.get_receipt(chan, method, operation_key, now_ms, guard) {
        Ok(ack) => ClientLookupOutcome::Found(ack),
        Err(err) if err.code == ERR_METHOD_NOT_FOUND => ClientLookupOutcome::UnsupportedServer,
        Err(err)
            if err.code == ERR_NOT_FOUND && err.receipt_state == Some(ReceiptState::Absent) =>
        {
            ClientLookupOutcome::Absent
        }
        Err(err) if err.code == ERR_POLICY_DENIED && err.receipt_state.is_none() => {
            ClientLookupOutcome::DeniedNoOracle
        }
        Err(err) if err.code == ERR_IDEMPOTENCY_CONFLICT => ClientLookupOutcome::Conflict,
        Err(_) => ClientLookupOutcome::StorageUnavailable,
    }
}

fn recover_after_crash(
    paths: &StorePaths,
    event_id: &str,
    mode: DedupMode,
    now_ms: u64,
    worker_id: &str,
) -> Result<RecoveryOutcome, String> {
    let mut guard = GuardWatermark::open(&paths.guard)?;
    let mut sender = SenderStore::open(&paths.sender)?;
    if sender.check_rollback_against_guard(&guard)? {
        return Ok(RecoveryOutcome::FrozenRollback);
    }
    let Some(ev) = sender.events.get(event_id).cloned() else {
        return Ok(RecoveryOutcome::NoOp);
    };
    if matches!(
        ev.state,
        EventState::Acked | EventState::CancelledPreDispatch | EventState::RevokedPreDispatch
    ) {
        return Ok(RecoveryOutcome::NoOp);
    }

    let mut wire = WireLog::open(&paths.wire)?;
    let mut receiver = ReceiverStore::open(&paths.receiver)?;

    match ev.state {
        EventState::Pending | EventState::MaybeSent => {
            if ev.state == EventState::MaybeSent {
                let dedup_valid =
                    mode == DedupMode::DedupSupported && now_ms <= ev.dedup_expires_at_ms;
                if !dedup_valid && mode != DedupMode::NoDedupBlindRetry {
                    sender.mark_needs_reconciliation(event_id, &mut guard)?;
                    return Ok(RecoveryOutcome::HeldNeedsReconciliation);
                }
            }
            let att = sender
                .mark_maybe_sent(
                    event_id,
                    worker_id,
                    ev.fencing_epoch,
                    ev.permission_revision,
                    &mut guard,
                )
                .map_err(|code| format!("mark_maybe_sent failed with {code}"))?;
            wire.emit_checked(
                &paths.sender,
                &paths.guard,
                WireFrame {
                    event_id: event_id.to_owned(),
                    attempt_id: att.attempt_id.clone(),
                    operation_key: ev.operation_key.clone(),
                    fencing_epoch: att.fencing_epoch,
                },
            )?;
            let decision = receiver.apply(&ReceiverCall {
                dedup_key: &ev.operation_key,
                attempt_id: &att.attempt_id,
                fencing_epoch: att.fencing_epoch,
                now_ms,
                dedup_expires_at_ms: ev.dedup_expires_at_ms,
                mode,
                enforce_epoch_barrier: ev.has_receiver_barrier,
            })?;
            if matches!(
                decision,
                ReceiverDecision::Applied | ReceiverDecision::Deduplicated
            ) {
                sender.apply_ack(
                    &AckInput {
                        event_id,
                        attempt_id: &att.attempt_id,
                        worker_id,
                        fencing_epoch: att.fencing_epoch,
                        charged_units: ev.reserve_units,
                    },
                    &mut guard,
                )?;
                if receiver.has_duplicate_effect() {
                    Ok(RecoveryOutcome::DuplicateEffectObserved)
                } else {
                    Ok(RecoveryOutcome::RetriedAndAcked)
                }
            } else {
                sender.mark_needs_reconciliation(event_id, &mut guard)?;
                Ok(RecoveryOutcome::HeldNeedsReconciliation)
            }
        }
        EventState::NeedsReconciliation | EventState::SnapshotRollbackFrozen => {
            Ok(RecoveryOutcome::HeldNeedsReconciliation)
        }
        EventState::Acked | EventState::CancelledPreDispatch | EventState::RevokedPreDispatch => {
            Ok(RecoveryOutcome::NoOp)
        }
    }
}

// ---------------------------------------------------------------------------
// Self-re-exec child worker & verified `Child::kill()` harness (0 `sleep()`)
// ---------------------------------------------------------------------------

fn sample_channel() -> TrustedChannel {
    TrustedChannel {
        owner_user_id: "user-alice".to_owned(),
        profile_id: "prof-main".to_owned(),
        revoked: false,
        permission_revision: 1,
        supports_rpc_replay_v1: true,
    }
}

fn park_until_killed(fault: FaultPoint) {
    let mut stderr = io::stderr();
    writeln!(stderr, "{READY_PREFIX}{}", fault.as_str()).expect("write child ready marker");
    stderr.flush().expect("flush child ready marker");
    let mut line = String::new();
    let n = io::stdin()
        .read_line(&mut line)
        .expect("child wait on stdin");
    panic!("child expected Child::kill before stdin EOF/input (read {n} bytes)");
}

fn wait_child_with_timeout(mut child: Child, timeout: Duration) -> ExitStatus {
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait());
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => panic!("wait on child pid {pid} failed: {e}"),
        Err(_) => panic!("child pid {pid} did not terminate within {timeout:?} after kill"),
    }
}

fn assert_killed_status(status: ExitStatus, fault: FaultPoint) {
    assert!(
        !status.success(),
        "expected non-success status after Child::kill at {}",
        fault.as_str()
    );
    #[cfg(unix)]
    assert_eq!(
        status.signal(),
        Some(9),
        "expected SIGKILL (9) at {}, got {status:?}",
        fault.as_str()
    );
    #[cfg(not(unix))]
    assert!(
        status.code().is_some(),
        "expected explicit terminated exit code at {}, got {status:?}",
        fault.as_str()
    );
}

fn spawn_and_kill_at_fault(
    dir: &Path,
    fault: FaultPoint,
    mode: DedupMode,
    op_key: &str,
    event_id: &str,
    seed: u64,
) -> ExitStatus {
    let exe = env::current_exe().expect("resolve current test executable");
    let mut child = Command::new(exe)
        .args(["--exact", "outbox_child_worker", "--nocapture"])
        .env(ENV_CHILD, "1")
        .env(ENV_DIR, dir)
        .env(ENV_FAULT, fault.as_str())
        .env(ENV_MODE, mode.as_str())
        .env(ENV_OP_KEY, op_key)
        .env(ENV_EVENT_ID, event_id)
        .env(ENV_SEED, seed.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn outbox_child_worker");

    let stderr = child.stderr.take().expect("stderr must be piped");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut buf = String::new();
        let mut log = String::new();
        loop {
            buf.clear();
            match reader.read_line(&mut buf) {
                Ok(0) => {
                    let _ = tx.send(Err(format!(
                        "child exited before ready marker; stderr={log}"
                    )));
                    break;
                }
                Ok(_) => {
                    if let Some(marker) = buf.trim().strip_prefix(READY_PREFIX) {
                        let _ = tx.send(Ok(marker.to_owned()));
                        let mut sink = Vec::new();
                        let _ = reader.read_to_end(&mut sink);
                        break;
                    }
                    log.push_str(&buf);
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("stderr read error: {e}")));
                    break;
                }
            }
        }
    });

    let failure_msg = match rx.recv_timeout(CI_TIMEOUT) {
        Ok(Ok(marker)) if marker == fault.as_str() => None,
        Ok(Ok(marker)) => Some(format!(
            "unexpected ready marker from child: got {marker:?}, expected {:?}",
            fault.as_str()
        )),
        Ok(Err(msg)) => Some(format!("child failed at {}: {msg}", fault.as_str())),
        Err(_) => Some(format!(
            "timed out waiting for child ready at {}",
            fault.as_str()
        )),
    };
    if let Some(msg) = failure_msg {
        let _ = child.kill();
        let _ = child.wait();
        panic!("{msg}");
    }

    child.kill().expect("Child::kill must succeed");
    let status = wait_child_with_timeout(child, CI_TIMEOUT);
    assert_killed_status(status, fault);
    status
}

#[test]
fn outbox_child_worker() {
    if env::var_os(ENV_CHILD).is_none() {
        return;
    }
    let dir = PathBuf::from(env::var_os(ENV_DIR).expect("missing ENV_DIR"));
    let fault =
        FaultPoint::parse(&env::var(ENV_FAULT).expect("missing ENV_FAULT")).expect("parse fault");
    let mode =
        DedupMode::parse(&env::var(ENV_MODE).expect("missing ENV_MODE")).expect("parse mode");
    let op_key = env::var(ENV_OP_KEY).expect("missing ENV_OP_KEY");
    let event_id = env::var(ENV_EVENT_ID).expect("missing ENV_EVENT_ID");
    let seed =
        parse_u64(&env::var(ENV_SEED).expect("missing ENV_SEED"), ENV_SEED).expect("parse seed");
    assert!(seed > 0, "ENV_SEED must be positive");

    let paths = StorePaths::in_dir(&dir);
    let chan = sample_channel();
    let now_ms = 1_766_500_000_000u64;
    let digest = canonical_request_digest(
        "external.deliver",
        1,
        &[("target", "synth-sink"), ("task_id", "task-92")],
        &[
            ("fencing_epoch", 1),
            ("reserve_units", DEFAULT_RESERVE_UNITS),
        ],
    )
    .expect("canonical digest");
    let rpc = RpcInput {
        operation_key: &op_key,
        method: "external.deliver",
        params_schema_version: 1,
        request_digest: &digest,
        requires_delivery: true,
        event_id: &event_id,
        task_id: "task-92",
        run_id: "run-1",
        previous_run_id: "-",
        ttl_ms: 60_000,
        dedup_expires_at_ms: now_ms + 60_000,
        reserve_units: DEFAULT_RESERVE_UNITS,
        has_receiver_barrier: true,
    };

    let mut client = ClientIntentStore::open(&paths.client).expect("open client");
    client
        .record_before_send(ClientIntentRecord {
            operation_key: op_key.clone(),
            method: "external.deliver".to_owned(),
            params_schema_version: 1,
            request_digest: digest.clone(),
            task_id: "task-92".to_owned(),
            run_id: "run-1".to_owned(),
            previous_run_id: "-".to_owned(),
            status: "intent_persisted".to_owned(),
            last_rpc_id: 1,
        })
        .expect("persist client intent");

    let mut guard = GuardWatermark::open(&paths.guard).expect("open guard");
    let mut sender = SenderStore::open(&paths.sender).expect("open sender");

    if fault == FaultPoint::BeforeInsert {
        park_until_killed(fault);
    }

    if fault == FaultPoint::BeforeCommit {
        sender
            .stage_without_commit(&rpc, &chan, now_ms)
            .expect("write staging record");
        park_until_killed(fault);
    }

    sender
        .admit_rpc(&chan, &rpc, now_ms, &mut guard)
        .expect("commit local rpc");

    if fault == FaultPoint::AfterCommit {
        park_until_killed(fault);
    }

    let att = sender
        .mark_maybe_sent(&event_id, "worker-a", 1, 1, &mut guard)
        .expect("mark maybe_sent");

    if fault == FaultPoint::AfterMarkBeforeByte {
        park_until_killed(fault);
    }

    let mut wire = WireLog::open(&paths.wire).expect("open wire");
    wire.emit_checked(
        &paths.sender,
        &paths.guard,
        WireFrame {
            event_id: event_id.clone(),
            attempt_id: att.attempt_id.clone(),
            operation_key: op_key.clone(),
            fencing_epoch: att.fencing_epoch,
        },
    )
    .expect("emit checked wire frame");

    let mut receiver = ReceiverStore::open(&paths.receiver).expect("open receiver");
    let decision = receiver
        .apply(&ReceiverCall {
            dedup_key: &op_key,
            attempt_id: &att.attempt_id,
            fencing_epoch: att.fencing_epoch,
            now_ms,
            dedup_expires_at_ms: rpc.dedup_expires_at_ms,
            mode,
            enforce_epoch_barrier: true,
        })
        .expect("receiver apply");
    assert_eq!(decision, ReceiverDecision::Applied);

    if fault == FaultPoint::AfterEffectBeforeAck {
        park_until_killed(fault);
    }

    let ack_out = sender
        .apply_ack(
            &AckInput {
                event_id: &event_id,
                attempt_id: &att.attempt_id,
                worker_id: "worker-a",
                fencing_epoch: att.fencing_epoch,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut guard,
        )
        .expect("apply ack");
    assert_eq!(ack_out, AckOutcome::SettledNow);
    park_until_killed(FaultPoint::AfterAck);
}

struct TestStores {
    paths: StorePaths,
    guard: GuardWatermark,
    sender: SenderStore,
    wire: WireLog,
    receiver: ReceiverStore,
}

impl TestStores {
    fn open(dir: &Path) -> Self {
        let paths = StorePaths::in_dir(dir);
        let guard = GuardWatermark::open(&paths.guard).expect("open guard");
        let sender = SenderStore::open(&paths.sender).expect("open sender");
        let wire = WireLog::open(&paths.wire).expect("open wire");
        let receiver = ReceiverStore::open(&paths.receiver).expect("open receiver");
        Self {
            paths,
            guard,
            sender,
            wire,
            receiver,
        }
    }

    fn send_one(&mut self, rpc: &RpcInput<'_>, worker_id: &str, now_ms: u64) -> AttemptRecord {
        let att = self
            .sender
            .mark_maybe_sent(rpc.event_id, worker_id, 1, 1, &mut self.guard)
            .expect("mark maybe_sent");
        self.wire
            .emit_checked(
                &self.paths.sender,
                &self.paths.guard,
                WireFrame {
                    event_id: rpc.event_id.to_owned(),
                    attempt_id: att.attempt_id.clone(),
                    operation_key: rpc.operation_key.to_owned(),
                    fencing_epoch: att.fencing_epoch,
                },
            )
            .expect("emit wire frame");
        assert_eq!(
            self.receiver
                .apply(&ReceiverCall {
                    dedup_key: rpc.operation_key,
                    attempt_id: &att.attempt_id,
                    fencing_epoch: att.fencing_epoch,
                    now_ms,
                    dedup_expires_at_ms: rpc.dedup_expires_at_ms,
                    mode: DedupMode::DedupSupported,
                    enforce_epoch_barrier: true,
                })
                .expect("receiver apply"),
            ReceiverDecision::Applied
        );
        att
    }
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

#[test]
fn child_process_six_fault_points_and_disk_recovery() {
    let mut prng = SplitMix64::new(MODEL_SEED);
    let now_ms = 1_766_500_000_000u64;
    let mut visited = BTreeSet::new();

    for fault in FaultPoint::ALL {
        visited.insert(fault);
        let dir = IsolatedTempDir::new(fault.as_str());
        let paths = StorePaths::in_dir(dir.path());
        let op_key = prng.next_key_hex("op");
        let event_id = format!("ev-{}", fault.as_str());

        let _status = spawn_and_kill_at_fault(
            dir.path(),
            fault,
            DedupMode::DedupSupported,
            &op_key,
            &event_id,
            MODEL_SEED,
        );

        let client = ClientIntentStore::open(&paths.client).expect("reopen client");
        assert_eq!(client.intents.len(), 1);
        let staging_present = has_staging_file(&paths.sender);
        let sender = SenderStore::open(&paths.sender).expect("reopen sender");
        let wire = WireLog::open(&paths.wire).expect("reopen wire");
        let receiver = ReceiverStore::open(&paths.receiver).expect("reopen receiver");

        match fault {
            FaultPoint::BeforeInsert => {
                assert!(!staging_present);
                assert!(sender.receipts.is_empty());
                assert!(sender.events.is_empty());
                assert!(sender.attempts.is_empty());
                assert!(wire.frames.is_empty());
                assert_eq!(receiver.attempts_received, 0);
                assert_eq!(receiver.effects_applied, 0);
            }
            FaultPoint::BeforeCommit => {
                assert!(
                    staging_present,
                    "uncommitted staging file must exist before reopen"
                );
                assert!(
                    sender.discarded_staging,
                    "open() must discard uncommitted staging"
                );
                assert!(sender.receipts.is_empty(), "0 partial receipts allowed");
                assert!(sender.events.is_empty(), "0 partial events allowed");
                assert!(sender.attempts.is_empty());
                assert!(wire.frames.is_empty());
                assert_eq!(receiver.attempts_received, 0);
                assert_eq!(receiver.effects_applied, 0);

                // Also verify BeforeCommit over an already-committed record preserves prior state.
                let dir_ne = IsolatedTempDir::new("before-commit-nonempty");
                let p_ne = StorePaths::in_dir(dir_ne.path());
                let base_digest = canonical_request_digest(
                    "external.deliver",
                    1,
                    &[("target", "synth-sink"), ("task_id", "task-base")],
                    &[
                        ("fencing_epoch", 1),
                        ("reserve_units", DEFAULT_RESERVE_UNITS),
                    ],
                )
                .unwrap();
                let base_rpc = RpcInput {
                    operation_key: "op-base",
                    method: "external.deliver",
                    params_schema_version: 1,
                    request_digest: &base_digest,
                    requires_delivery: true,
                    event_id: "ev-base",
                    task_id: "task-base",
                    run_id: "run-0",
                    previous_run_id: "-",
                    ttl_ms: 60_000,
                    dedup_expires_at_ms: now_ms + 60_000,
                    reserve_units: DEFAULT_RESERVE_UNITS,
                    has_receiver_barrier: true,
                };
                let mut c_ne = ClientIntentStore::open(&p_ne.client).expect("open ne client");
                c_ne.record_before_send(ClientIntentRecord {
                    operation_key: "op-base".to_owned(),
                    method: "external.deliver".to_owned(),
                    params_schema_version: 1,
                    request_digest: base_digest.clone(),
                    task_id: "task-base".to_owned(),
                    run_id: "run-0".to_owned(),
                    previous_run_id: "-".to_owned(),
                    status: "committed".to_owned(),
                    last_rpc_id: 1,
                })
                .expect("record base intent");
                let mut g_ne = GuardWatermark::open(&p_ne.guard).expect("open ne guard");
                let mut s_ne = SenderStore::open(&p_ne.sender).expect("open ne sender");
                s_ne.admit_rpc(&sample_channel(), &base_rpc, now_ms, &mut g_ne)
                    .expect("commit base record");
                let op_staged = prng.next_key_hex("op");
                spawn_and_kill_at_fault(
                    dir_ne.path(),
                    FaultPoint::BeforeCommit,
                    DedupMode::DedupSupported,
                    &op_staged,
                    "ev-staged",
                    MODEL_SEED,
                );
                assert!(has_staging_file(&p_ne.sender));
                let s_ne_after = SenderStore::open(&p_ne.sender).expect("reopen ne sender");
                let g_ne_after = GuardWatermark::open(&p_ne.guard).expect("reopen ne guard");
                let c_ne_after = ClientIntentStore::open(&p_ne.client).expect("reopen ne client");
                assert!(s_ne_after.discarded_staging);
                assert!(!s_ne_after.is_diverged_from_guard(&g_ne_after));
                assert_eq!(s_ne_after.generation, 1);
                assert_eq!(g_ne_after.high_water_gen, 1);
                assert_eq!(s_ne_after.receipts.len(), 1);
                assert_eq!(s_ne_after.events.len(), 1);
                assert!(s_ne_after.events.contains_key("ev-base"));
                assert!(!s_ne_after.events.contains_key("ev-staged"));
                assert_eq!(c_ne_after.intents.len(), 2);
                assert!(WireLog::open(&p_ne.wire)
                    .expect("open ne wire")
                    .frames
                    .is_empty());
                assert_eq!(
                    ReceiverStore::open(&p_ne.receiver)
                        .expect("open ne receiver")
                        .effects_applied,
                    0
                );
            }
            FaultPoint::AfterCommit => {
                assert!(!staging_present);
                assert_eq!(sender.receipts.len(), 1);
                assert_eq!(sender.events.len(), 1);
                let ev = &sender.events[&event_id];
                assert_eq!(ev.state, EventState::Pending);
                assert_eq!(ev.reserve_state, ReserveState::Held);
                assert!(sender.attempts.is_empty());
                assert!(wire.frames.is_empty());
                assert_eq!(receiver.effects_applied, 0);

                let out = recover_after_crash(
                    &paths,
                    &event_id,
                    DedupMode::DedupSupported,
                    now_ms + 5,
                    "worker-recovery",
                )
                .expect("recover after commit");
                assert_eq!(out, RecoveryOutcome::RetriedAndAcked);
                let r_after = ReceiverStore::open(&paths.receiver).expect("reopen receiver");
                assert_eq!(r_after.attempts_received, 1);
                assert_eq!(r_after.effects_applied, 1);
            }
            FaultPoint::AfterMarkBeforeByte => {
                assert_eq!(sender.events[&event_id].state, EventState::MaybeSent);
                assert_eq!(sender.events[&event_id].reserve_state, ReserveState::Held);
                assert_eq!(sender.attempts.len(), 1);
                assert!(wire.frames.is_empty(), "0 bytes sent before wire write");
                assert_eq!(receiver.attempts_received, 0);
                assert_eq!(receiver.effects_applied, 0);

                // Safe mode without dedup holds reserve and emits 0 bytes.
                let dir_safe = IsolatedTempDir::new("mark-nodedup");
                let p_safe = StorePaths::in_dir(dir_safe.path());
                let op_safe = prng.next_key_hex("op");
                let ev_safe = "ev-mark-nodedup";
                spawn_and_kill_at_fault(
                    dir_safe.path(),
                    FaultPoint::AfterMarkBeforeByte,
                    DedupMode::NoDedupSafe,
                    &op_safe,
                    ev_safe,
                    MODEL_SEED,
                );
                let safe_out = recover_after_crash(
                    &p_safe,
                    ev_safe,
                    DedupMode::NoDedupSafe,
                    now_ms + 5,
                    "worker-b",
                )
                .expect("safe recover after mark");
                assert_eq!(safe_out, RecoveryOutcome::HeldNeedsReconciliation);
                let s_safe = SenderStore::open(&p_safe.sender).expect("reopen safe sender");
                assert_eq!(s_safe.attempts.len(), 1);
                assert_eq!(s_safe.events[ev_safe].reserve_state, ReserveState::Held);
                assert!(WireLog::open(&p_safe.wire)
                    .expect("open safe wire")
                    .frames
                    .is_empty());

                // Dedup-supported mode retries and settles cleanly with 1 effect.
                let dedup_out = recover_after_crash(
                    &paths,
                    &event_id,
                    DedupMode::DedupSupported,
                    now_ms + 5,
                    "worker-recovery",
                )
                .expect("dedup recover after mark");
                assert_eq!(dedup_out, RecoveryOutcome::RetriedAndAcked);
                let s_after = SenderStore::open(&paths.sender).expect("reopen sender");
                let r_after = ReceiverStore::open(&paths.receiver).expect("reopen receiver");
                assert_eq!(s_after.attempts.len(), 2);
                assert_eq!(r_after.attempts_received, 1);
                assert_eq!(r_after.effects_applied, 1);
                assert_eq!(
                    s_after.events[&event_id].reserve_state,
                    ReserveState::Settled
                );
            }
            FaultPoint::AfterEffectBeforeAck => {
                assert_eq!(sender.events[&event_id].state, EventState::MaybeSent);
                assert_eq!(sender.events[&event_id].reserve_state, ReserveState::Held);
                assert_eq!(wire.frames.len(), 1);
                assert_eq!(receiver.attempts_received, 1);
                assert_eq!(receiver.effects_applied, 1);
            }
            FaultPoint::AfterAck => {
                assert_eq!(sender.events[&event_id].state, EventState::Acked);
                assert_eq!(
                    sender.events[&event_id].reserve_state,
                    ReserveState::Settled
                );
                assert_eq!(sender.attempts.len(), 1);
                assert_eq!(wire.frames.len(), 1);
                assert_eq!(receiver.attempts_received, 1);
                assert_eq!(receiver.effects_applied, 1);

                let out = recover_after_crash(
                    &paths,
                    &event_id,
                    DedupMode::DedupSupported,
                    now_ms + 5,
                    "worker-recovery",
                )
                .expect("recover after ack");
                assert_eq!(out, RecoveryOutcome::NoOp);
                let s_after = SenderStore::open(&paths.sender).expect("reopen sender");
                let w_after = WireLog::open(&paths.wire).expect("reopen wire");
                let r_after = ReceiverStore::open(&paths.receiver).expect("reopen receiver");
                assert_eq!(s_after.attempts.len(), 1);
                assert_eq!(w_after.frames.len(), 1);
                assert_eq!(r_after.effects_applied, 1);
            }
        }
    }

    assert_eq!(visited.len(), FaultPoint::ALL.len());
}

#[test]
fn ack_loss_three_modes_and_negative_control_duplicate_detection() {
    let mut prng = SplitMix64::new(MODEL_SEED ^ 0xA001);
    let now_ms = 1_766_500_000_000u64;

    // 1. DedupSupported: 2 attempts / 1 effect, reserve Settled.
    let dir_dedup = IsolatedTempDir::new("ack-dedup");
    let p_dedup = StorePaths::in_dir(dir_dedup.path());
    spawn_and_kill_at_fault(
        dir_dedup.path(),
        FaultPoint::AfterEffectBeforeAck,
        DedupMode::DedupSupported,
        &prng.next_key_hex("op"),
        "ev-dedup",
        MODEL_SEED,
    );
    let out_dedup = recover_after_crash(
        &p_dedup,
        "ev-dedup",
        DedupMode::DedupSupported,
        now_ms + 10,
        "worker-b",
    )
    .expect("dedup recovery");
    assert_eq!(out_dedup, RecoveryOutcome::RetriedAndAcked);
    let s_dedup = SenderStore::open(&p_dedup.sender).unwrap();
    let r_dedup = ReceiverStore::open(&p_dedup.receiver).unwrap();
    assert_eq!(s_dedup.attempts.len(), 2);
    assert_eq!(r_dedup.attempts_received, 2);
    assert_eq!(r_dedup.effects_applied, 1);
    assert_eq!(
        s_dedup.events["ev-dedup"].reserve_state,
        ReserveState::Settled
    );
    assert!(!r_dedup.has_duplicate_effect());

    // 2. NoDedupSafe: 1 attempt, reserve stays Held, NeedsReconciliation.
    let dir_safe = IsolatedTempDir::new("ack-safe");
    let p_safe = StorePaths::in_dir(dir_safe.path());
    spawn_and_kill_at_fault(
        dir_safe.path(),
        FaultPoint::AfterEffectBeforeAck,
        DedupMode::NoDedupSafe,
        &prng.next_key_hex("op"),
        "ev-safe",
        MODEL_SEED,
    );
    let out_safe = recover_after_crash(
        &p_safe,
        "ev-safe",
        DedupMode::NoDedupSafe,
        now_ms + 10,
        "worker-b",
    )
    .expect("safe recovery");
    assert_eq!(out_safe, RecoveryOutcome::HeldNeedsReconciliation);
    let s_safe = SenderStore::open(&p_safe.sender).unwrap();
    let r_safe = ReceiverStore::open(&p_safe.receiver).unwrap();
    assert_eq!(s_safe.attempts.len(), 1);
    assert_eq!(r_safe.attempts_received, 1);
    assert_eq!(r_safe.effects_applied, 1);
    assert_eq!(
        s_safe.events["ev-safe"].state,
        EventState::NeedsReconciliation
    );
    assert_eq!(s_safe.events["ev-safe"].reserve_state, ReserveState::Held);

    // 3. Negative control (NoDedupBlindRetry): MUST produce 2 attempts / 2 effects and catch dup.
    let dir_neg = IsolatedTempDir::new("ack-neg");
    let p_neg = StorePaths::in_dir(dir_neg.path());
    spawn_and_kill_at_fault(
        dir_neg.path(),
        FaultPoint::AfterEffectBeforeAck,
        DedupMode::NoDedupBlindRetry,
        &prng.next_key_hex("op"),
        "ev-neg",
        MODEL_SEED,
    );
    let out_neg = recover_after_crash(
        &p_neg,
        "ev-neg",
        DedupMode::NoDedupBlindRetry,
        now_ms + 10,
        "worker-b",
    )
    .expect("negative control recovery");
    let s_neg = SenderStore::open(&p_neg.sender).unwrap();
    let r_neg = ReceiverStore::open(&p_neg.receiver).unwrap();
    assert_eq!(out_neg, RecoveryOutcome::DuplicateEffectObserved);
    assert_eq!(s_neg.attempts.len(), 2);
    assert_eq!(r_neg.attempts_received, 2);
    assert_eq!(r_neg.effects_applied, 2);
    assert!(
        r_neg.has_duplicate_effect(),
        "negative control MUST detect duplicate effect"
    );

    // 4. Delayed ACK (no retry needed): arrives later and settles cleanly once.
    let dir_del = IsolatedTempDir::new("ack-delay");
    let p_del = StorePaths::in_dir(dir_del.path());
    spawn_and_kill_at_fault(
        dir_del.path(),
        FaultPoint::AfterEffectBeforeAck,
        DedupMode::NoDedupSafe,
        &prng.next_key_hex("op"),
        "ev-delay",
        MODEL_SEED,
    );
    let mut g_del = GuardWatermark::open(&p_del.guard).unwrap();
    let mut s_del = SenderStore::open(&p_del.sender).unwrap();
    let att_id = s_del.attempts[0].attempt_id.clone();
    assert_eq!(
        s_del
            .apply_ack(
                &AckInput {
                    event_id: "ev-delay",
                    attempt_id: &att_id,
                    worker_id: "worker-a",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut g_del,
            )
            .unwrap(),
        AckOutcome::SettledNow
    );
    assert_eq!(
        s_del
            .apply_ack(
                &AckInput {
                    event_id: "ev-delay",
                    attempt_id: &att_id,
                    worker_id: "worker-a",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut g_del,
            )
            .unwrap(),
        AckOutcome::DuplicateNoOp
    );
    assert_eq!(
        s_del.events["ev-delay"].charged_units,
        DEFAULT_RESERVE_UNITS
    );
    assert_eq!(
        ReceiverStore::open(&p_del.receiver)
            .unwrap()
            .effects_applied,
        1
    );

    // 5. `has_duplicate_effect` stays exact when `dedup_key` contains `:`.
    let dir_col = IsolatedTempDir::new("colon-key");
    let mut r_col = ReceiverStore::open(&StorePaths::in_dir(dir_col.path()).receiver).unwrap();
    for (k, a) in [("ns:op-1", "att-1"), ("ns:op-2", "att-2")] {
        r_col
            .apply(&ReceiverCall {
                dedup_key: k,
                attempt_id: a,
                fencing_epoch: 1,
                now_ms,
                dedup_expires_at_ms: now_ms + 60_000,
                mode: DedupMode::NoDedupBlindRetry,
                enforce_epoch_barrier: true,
            })
            .unwrap();
    }
    assert!(!r_col.has_duplicate_effect());
    r_col
        .apply(&ReceiverCall {
            dedup_key: "ns:op-1",
            attempt_id: "att-3",
            fencing_epoch: 1,
            now_ms,
            dedup_expires_at_ms: now_ms + 60_000,
            mode: DedupMode::NoDedupBlindRetry,
            enforce_epoch_barrier: true,
        })
        .unwrap();
    assert!(r_col.has_duplicate_effect());
}

#[test]
fn rpc_reply_loss_receipt_recovery_conflict_authz_and_old_server() {
    let dir = IsolatedTempDir::new("rpc-loss");
    let paths = StorePaths::in_dir(dir.path());
    let mut prng = SplitMix64::new(MODEL_SEED ^ 0xB002);
    let now_ms = 1_766_500_000_000u64;

    let alice = sample_channel();
    let foreign = TrustedChannel {
        owner_user_id: "user-bob".to_owned(),
        profile_id: "prof-bob".to_owned(),
        revoked: false,
        permission_revision: 1,
        supports_rpc_replay_v1: true,
    };
    let old_server = TrustedChannel {
        supports_rpc_replay_v1: false,
        ..alice.clone()
    };

    // Duplicate JSON key and > MAX_SAFE_JS_INT rejected with -32700.
    assert_eq!(
        canonical_request_digest("task.append_journal", 1, &[("a", "1"), ("a", "2")], &[]),
        Err(ERR_PARSE_ERROR)
    );
    assert_eq!(
        canonical_request_digest("task.append_journal", 1, &[], &[("n", MAX_SAFE_JS_INT + 1)]),
        Err(ERR_PARSE_ERROR)
    );

    // Transport fields excluded from digest (different JSON-RPC `id` / `conn_id` -> identical digest).
    let d1 = canonical_request_digest(
        "task.append_journal",
        1,
        &[
            ("id", "1"),
            ("conn_id", "c1"),
            ("entry_id", "j-1"),
            ("task_id", "task-1"),
        ],
        &[("fencing_epoch", 1)],
    )
    .unwrap();
    let d2 = canonical_request_digest(
        "task.append_journal",
        1,
        &[
            ("id", "99"),
            ("conn_id", "c2"),
            ("entry_id", "j-1"),
            ("task_id", "task-1"),
        ],
        &[("fencing_epoch", 1)],
    )
    .unwrap();
    assert_eq!(d1, d2);

    // Precondition tampering (`fencing_epoch` 1 -> 2) or `task_id` tampering changes digest -> -32008 conflict.
    let d_tampered = canonical_request_digest(
        "task.append_journal",
        1,
        &[("entry_id", "j-1"), ("task_id", "task-1")],
        &[("fencing_epoch", 2)],
    )
    .unwrap();
    assert_ne!(d1, d_tampered);
    let d_other_task = canonical_request_digest(
        "task.append_journal",
        1,
        &[("entry_id", "j-1"), ("task_id", "task-other")],
        &[("fencing_epoch", 1)],
    )
    .unwrap();
    assert_ne!(d1, d_other_task);

    // 1. Non-delivery RPC (`task.append_journal`) -> 0 dummy Outbox events.
    let op_journal = prng.next_key_hex("op");
    let mut client = ClientIntentStore::open(&paths.client).unwrap();
    client
        .record_before_send(ClientIntentRecord {
            operation_key: op_journal.clone(),
            method: "task.append_journal".to_owned(),
            params_schema_version: 1,
            request_digest: d1.clone(),
            task_id: "task-1".to_owned(),
            run_id: "run-1".to_owned(),
            previous_run_id: "-".to_owned(),
            status: "maybe_sent".to_owned(),
            last_rpc_id: 1,
        })
        .unwrap();

    let mut guard = GuardWatermark::open(&paths.guard).unwrap();
    let mut sender = SenderStore::open(&paths.sender).unwrap();
    let journal_rpc = RpcInput {
        operation_key: &op_journal,
        method: "task.append_journal",
        params_schema_version: 1,
        request_digest: &d1,
        requires_delivery: false,
        event_id: "",
        task_id: "task-1",
        run_id: "run-1",
        previous_run_id: "-",
        ttl_ms: 60_000,
        dedup_expires_at_ms: 0,
        reserve_units: 0,
        has_receiver_barrier: false,
    };
    let first = sender
        .admit_rpc(&alice, &journal_rpc, now_ms, &mut guard)
        .unwrap();
    assert!(!first.replayed);
    assert_eq!(first.receipt_state, ReceiptState::Committed);
    assert!(
        sender.events.is_empty(),
        "non-delivery RPC must not create Outbox event"
    );
    assert_eq!(sender.journal_entries.len(), 1);

    // Simulate lost RPC reply, client restart, and handoff `run-1 -> run-2` (same task_id + op_key).
    let mut client2 = ClientIntentStore::open(&paths.client).unwrap();
    let handoff = client2.handoff_to_run(&op_journal, "run-2", 2).unwrap();
    assert_eq!(handoff.previous_run_id, "run-1");
    assert_eq!(handoff.run_id, "run-2");
    assert_eq!(handoff.task_id, "task-1");

    // Server fencing epoch grows AFTER commit -> handoff retry (`run-2`) still replays without conflict!
    let mut sender2 = SenderStore::open(&paths.sender).unwrap();
    sender2.fencing_epoch = 5;
    let replay_rpc = RpcInput {
        operation_key: &handoff.operation_key,
        run_id: &handoff.run_id,
        previous_run_id: &handoff.previous_run_id,
        ..journal_rpc
    };
    let replay = sender2
        .admit_rpc(&alice, &replay_rpc, now_ms + 100, &mut guard)
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.receipt_state, ReceiptState::Committed);
    assert_eq!(sender2.journal_entries.len(), 1);

    // Tampered precondition, schema version, OR task_id -> -32008 without second effect.
    let bad_params = RpcInput {
        request_digest: &d_tampered,
        ..journal_rpc
    };
    assert_eq!(
        sender2
            .admit_rpc(&alice, &bad_params, now_ms + 100, &mut guard)
            .unwrap_err()
            .code,
        ERR_IDEMPOTENCY_CONFLICT
    );
    let bad_task_digest = RpcInput {
        task_id: "task-other",
        request_digest: &d_other_task,
        ..journal_rpc
    };
    assert_eq!(
        sender2
            .admit_rpc(&alice, &bad_task_digest, now_ms + 100, &mut guard)
            .unwrap_err()
            .code,
        ERR_IDEMPOTENCY_CONFLICT
    );
    let bad_task_field = RpcInput {
        task_id: "task-other",
        ..journal_rpc
    };
    assert_eq!(
        sender2
            .admit_rpc(&alice, &bad_task_field, now_ms + 100, &mut guard)
            .unwrap_err()
            .code,
        ERR_IDEMPOTENCY_CONFLICT
    );
    let bad_ver = RpcInput {
        params_schema_version: 2,
        ..journal_rpc
    };
    assert_eq!(
        sender2
            .admit_rpc(&alice, &bad_ver, now_ms + 100, &mut guard)
            .unwrap_err()
            .code,
        ERR_IDEMPOTENCY_CONFLICT
    );
    assert_eq!(sender2.journal_entries.len(), 1);

    // Cross-profile caller -> -32006 with `receipt_state: absent` (zero oracle).
    let cross = sender2
        .get_receipt(
            &foreign,
            "task.append_journal",
            &op_journal,
            now_ms + 100,
            &guard,
        )
        .unwrap_err();
    assert_eq!(cross.code, ERR_NOT_FOUND);
    assert_eq!(cross.receipt_state, Some(ReceiptState::Absent));
    assert_eq!(
        client_query_receipt(
            &sender2,
            &foreign,
            "task.append_journal",
            &op_journal,
            now_ms + 100,
            &guard,
        ),
        ClientLookupOutcome::Absent
    );

    // Old server without `rpc_replay_v1` -> -32601 mapped to UnsupportedServer (no blind retry).
    assert_eq!(
        client_query_receipt(
            &sender2,
            &old_server,
            "task.append_journal",
            &op_journal,
            now_ms + 100,
            &guard,
        ),
        ClientLookupOutcome::UnsupportedServer
    );

    // Concurrent duplicate sees `in_progress` without second operation.
    let op_conc = prng.next_key_hex("op");
    let conc_rpc = RpcInput {
        operation_key: &op_conc,
        ..journal_rpc
    };
    sender2
        .insert_in_progress_receipt(&alice, &conc_rpc, now_ms, &mut guard)
        .unwrap();
    let seen = sender2
        .admit_rpc(&alice, &conc_rpc, now_ms + 1, &mut guard)
        .unwrap();
    assert_eq!(seen.receipt_state, ReceiptState::InProgress);
    assert!(seen.replayed);

    // Revoked caller in own profile -> -32001 BEFORE lookup, WITHOUT `receipt_state`
    // (indistinguishable across `absent`, `in_progress`, `committed`, `expired_ttl`).
    let revoked_alice = TrustedChannel {
        revoked: true,
        ..alice.clone()
    };
    for (probe_key, probe_ts) in [
        ("missing-key", now_ms + 100),
        (op_conc.as_str(), now_ms + 100),
        (op_journal.as_str(), now_ms + 100),
        (op_journal.as_str(), now_ms + 90_000),
    ] {
        let err = sender2
            .get_receipt(
                &revoked_alice,
                "task.append_journal",
                probe_key,
                probe_ts,
                &guard,
            )
            .unwrap_err();
        assert_eq!(err.code, ERR_POLICY_DENIED);
        assert_eq!(err.receipt_state, None);
        assert_eq!(err.reason, "revoked_before_lookup");
    }

    // Storage unavailable for authz metadata -> fail-closed -32001 without `receipt_state`.
    sender2.storage_unavailable = true;
    let err_unavail = sender2
        .get_receipt(
            &alice,
            "task.append_journal",
            &op_journal,
            now_ms + 100,
            &guard,
        )
        .unwrap_err();
    assert_eq!(err_unavail.code, ERR_POLICY_DENIED);
    assert_eq!(err_unavail.receipt_state, None);
    assert_eq!(err_unavail.reason, "authz_storage_unavailable_fail_closed");
    sender2.storage_unavailable = false;

    // Queue-full rejection before admission leaves 0 reserve and 0 events.
    sender2.queue_cap = 0;
    let op_full = prng.next_key_hex("op");
    let full_rpc = RpcInput {
        operation_key: &op_full,
        method: "external.deliver",
        requires_delivery: true,
        event_id: "ev-full",
        reserve_units: DEFAULT_RESERVE_UNITS,
        ..journal_rpc
    };
    let full_err = sender2
        .admit_rpc(&alice, &full_rpc, now_ms, &mut guard)
        .unwrap_err();
    assert_eq!(full_err.code, ERR_CAPACITY_LIMIT_EXCEEDED);
    assert_eq!(
        full_err.receipt_state,
        Some(ReceiptState::RejectedPreCommit)
    );
    assert_eq!(full_err.reason, "queue_full_rejected_pre_commit");
    assert!(sender2.events.is_empty());

    // Separate RPC reply loss vs external ACK loss on a delivery command; reopen sender.log.
    sender2.queue_cap = DEFAULT_QUEUE_CAP;
    let op_both = prng.next_key_hex("op");
    let both_rpc = RpcInput {
        operation_key: &op_both,
        method: "external.deliver",
        requires_delivery: true,
        event_id: "ev-both",
        dedup_expires_at_ms: now_ms + 60_000,
        reserve_units: DEFAULT_RESERVE_UNITS,
        has_receiver_barrier: true,
        ..journal_rpc
    };
    sender2
        .admit_rpc(&alice, &both_rpc, now_ms, &mut guard)
        .unwrap();
    let sender_reopened = SenderStore::open(&paths.sender).unwrap();
    let guard_reopened = GuardWatermark::open(&paths.guard).unwrap();
    let rec_lookup = sender_reopened
        .get_receipt(
            &alice,
            "external.deliver",
            &op_both,
            now_ms + 1,
            &guard_reopened,
        )
        .unwrap();
    assert_eq!(rec_lookup.receipt_state, ReceiptState::Committed);
    assert_eq!(rec_lookup.delivery_state, Some(DeliveryState::NotSent));
    assert_eq!(rec_lookup.result_summary, "queued_ev-both");
    assert_eq!(sender_reopened.events.len(), 1);
    assert_eq!(
        sender_reopened.events["ev-both"].reserve_state,
        ReserveState::Held
    );

    // Distinct operation_key reusing an existing event_id MUST fail without overwriting.
    let op_dup_ev = prng.next_key_hex("op");
    let dup_ev_rpc = RpcInput {
        operation_key: &op_dup_ev,
        ..both_rpc
    };
    let dup_ev_err = sender2
        .admit_rpc(&alice, &dup_ev_rpc, now_ms + 2, &mut guard)
        .unwrap_err();
    assert_eq!(dup_ev_err.code, ERR_IDEMPOTENCY_CONFLICT);
    assert_eq!(dup_ev_err.reason, "event_id_empty_or_already_exists");
    assert_eq!(
        SenderStore::open(&paths.sender).unwrap().events["ev-both"].operation_key,
        op_both
    );

    // `permission_revision` bump (1 -> 2) WITHOUT global revocation MUST deny stale channel
    // in `get_receipt` with -32001 and `receipt_state: None`, while fresh revision succeeds.
    assert_eq!(
        sender2
            .bump_profile_perm_revision(&alice.owner_user_id, &alice.profile_id, &mut guard)
            .unwrap(),
        2
    );
    assert!(!sender2.is_profile_revoked(&alice.owner_user_id, &alice.profile_id));
    let stale_rev_err = sender2
        .get_receipt(&alice, "external.deliver", &op_both, now_ms + 3, &guard)
        .unwrap_err();
    assert_eq!(stale_rev_err.code, ERR_POLICY_DENIED);
    assert_eq!(stale_rev_err.receipt_state, None);
    assert_eq!(stale_rev_err.reason, "stale_permission_revision");
    let alice_rev2 = TrustedChannel {
        permission_revision: 2,
        ..alice.clone()
    };
    let fresh_rev_ack = sender2
        .get_receipt(
            &alice_rev2,
            "external.deliver",
            &op_both,
            now_ms + 3,
            &guard,
        )
        .unwrap();
    assert_eq!(fresh_rev_ack.receipt_state, ReceiptState::Committed);
}

#[test]
fn no_wire_byte_without_durable_mark_cancel_revoke_and_late_ack() {
    let dir = IsolatedTempDir::new("auth-ack");
    let mut st = TestStores::open(dir.path());
    let now_ms = 1_766_500_000_000u64;
    let alice = sample_channel();
    let alice_pre = TrustedChannel {
        profile_id: "prof-pre".to_owned(),
        ..alice.clone()
    };
    let bob_pre = TrustedChannel {
        owner_user_id: "user-bob".to_owned(),
        profile_id: "prof-pre".to_owned(),
        ..alice.clone()
    };
    let digest = canonical_request_digest(
        "external.deliver",
        1,
        &[("dst", "sink"), ("task_id", "task-auth")],
        &[],
    )
    .unwrap();

    let mk_rpc = |op: &'static str, ev: &'static str| RpcInput {
        operation_key: op,
        method: "external.deliver",
        params_schema_version: 1,
        request_digest: &digest,
        requires_delivery: true,
        event_id: ev,
        task_id: "task-auth",
        run_id: "run-1",
        previous_run_id: "-",
        ttl_ms: 60_000,
        dedup_expires_at_ms: now_ms + 60_000,
        reserve_units: DEFAULT_RESERVE_UNITS,
        has_receiver_barrier: true,
    };

    // 1. Hard guard: 0 external bytes without durable `MaybeSent` mark on disk.
    st.sender
        .admit_rpc(
            &alice,
            &mk_rpc("op-guard", "ev-guard"),
            now_ms,
            &mut st.guard,
        )
        .unwrap();
    assert!(st
        .wire
        .emit_checked(
            &st.paths.sender,
            &st.paths.guard,
            WireFrame {
                event_id: "ev-guard".to_owned(),
                attempt_id: "att-forged".to_owned(),
                operation_key: "op-guard".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert!(st.wire.frames.is_empty());

    // Forged ACK rejected on `Pending` and `CancelledPreDispatch`.
    let forged_guard_ack = AckInput {
        event_id: "ev-guard",
        attempt_id: "att-forged",
        worker_id: "",
        fencing_epoch: 1,
        charged_units: DEFAULT_RESERVE_UNITS,
    };
    assert!(st
        .sender
        .apply_ack(&forged_guard_ack, &mut st.guard)
        .is_err());
    assert_eq!(st.sender.events["ev-guard"].state, EventState::Pending);

    // 2. Cancel before admission -> 0 bytes, reserve Released, ACK rejected.
    assert!(st
        .sender
        .cancel_before_dispatch("ev-guard", &mut st.guard)
        .unwrap());
    assert_eq!(
        st.sender.events["ev-guard"].state,
        EventState::CancelledPreDispatch
    );
    assert_eq!(
        st.sender.events["ev-guard"].reserve_state,
        ReserveState::Released
    );
    assert_eq!(
        st.sender
            .mark_maybe_sent("ev-guard", "w1", 1, 1, &mut st.guard),
        Err(ERR_POLICY_DENIED)
    );
    assert!(st
        .sender
        .apply_ack(&forged_guard_ack, &mut st.guard)
        .is_err());
    assert_eq!(
        st.sender.events["ev-guard"].reserve_state,
        ReserveState::Released
    );
    assert!(st
        .wire
        .emit_checked(
            &st.paths.sender,
            &st.paths.guard,
            WireFrame {
                event_id: "ev-guard".to_owned(),
                attempt_id: "att-forged".to_owned(),
                operation_key: "op-guard".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());

    // 3. Revoke before admission -> 0 bytes, reserve Released, owner-scoped isolation.
    st.sender
        .admit_rpc(
            &alice_pre,
            &mk_rpc("op-rev-pre", "ev-rev-pre"),
            now_ms,
            &mut st.guard,
        )
        .unwrap();
    st.sender
        .admit_rpc(
            &bob_pre,
            &mk_rpc("op-bob-pre", "ev-bob-pre"),
            now_ms,
            &mut st.guard,
        )
        .unwrap();
    assert!(st
        .sender
        .revoke_event_or_profile("user-alice", "prof-pre", "ev-bob-pre", &mut st.guard)
        .is_err());
    assert!(st
        .sender
        .revoke_event_or_profile("user-alice", "prof-pre", "ev-rev-pre", &mut st.guard)
        .unwrap());
    assert_eq!(
        st.sender.events["ev-rev-pre"].state,
        EventState::RevokedPreDispatch
    );
    assert_eq!(
        st.sender.events["ev-rev-pre"].reserve_state,
        ReserveState::Released
    );
    assert_eq!(
        st.sender
            .mark_maybe_sent("ev-rev-pre", "w1", 1, 1, &mut st.guard),
        Err(ERR_POLICY_DENIED)
    );
    assert!(st
        .sender
        .apply_ack(
            &AckInput {
                event_id: "ev-rev-pre",
                attempt_id: "att-forged",
                worker_id: "",
                fencing_epoch: 1,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut st.guard,
        )
        .is_err());
    assert_eq!(st.sender.profile_perm_rev("user-alice", "prof-pre"), 2);
    assert_eq!(st.sender.profile_perm_rev("user-bob", "prof-pre"), 1);
    assert_eq!(st.sender.profile_perm_rev("user-alice", "prof-main"), 1);
    assert!(st
        .sender
        .mark_maybe_sent("ev-bob-pre", "w1", 1, 1, &mut st.guard)
        .is_ok());
    assert!(st
        .wire
        .emit_checked(
            &st.paths.sender,
            &st.paths.guard,
            WireFrame {
                event_id: "ev-rev-pre".to_owned(),
                attempt_id: "att-forged".to_owned(),
                operation_key: "op-rev-pre".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert!(st.wire.frames.is_empty());

    // 4. Late ACK (and duplicate late ACK) after revocation -> 1 charge, NO permission restore.
    let dir_late = IsolatedTempDir::new("late-ack");
    let mut st_late = TestStores::open(dir_late.path());
    let late_rpc = mk_rpc("op-late", "ev-late");
    st_late
        .sender
        .admit_rpc(&alice, &late_rpc, now_ms, &mut st_late.guard)
        .unwrap();
    let att = st_late.send_one(&late_rpc, "w1", now_ms);

    // Wire guard rejects mismatched `operation_key` even when `(event_id, attempt_id, epoch)` match.
    assert!(st_late
        .wire
        .emit_checked(
            &st_late.paths.sender,
            &st_late.paths.guard,
            WireFrame {
                event_id: "ev-late".to_owned(),
                attempt_id: att.attempt_id.clone(),
                operation_key: "op-wrong".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert_eq!(st_late.wire.frames.len(), 1);
    // Forged ACK rejected on `MaybeSent`.
    assert!(st_late
        .sender
        .apply_ack(
            &AckInput {
                event_id: "ev-late",
                attempt_id: "att-forged",
                worker_id: "w1",
                fencing_epoch: 1,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut st_late.guard,
        )
        .is_err());

    // Revocation happens AFTER durable `MaybeSent` -> reserve MUST stay `Held`.
    assert!(!st_late
        .sender
        .revoke_event_or_profile("user-alice", "prof-main", "ev-late", &mut st_late.guard)
        .unwrap());
    assert_eq!(
        st_late.sender.events["ev-late"].reserve_state,
        ReserveState::Held
    );
    assert!(st_late.sender.is_profile_revoked("user-alice", "prof-main"));
    assert!(st_late
        .guard
        .revoked_profiles
        .contains(&("user-alice".to_owned(), "prof-main".to_owned())));
    // Wire guard MUST refuse new frame for a revoked `MaybeSent` event.
    assert!(st_late
        .wire
        .emit_checked(
            &st_late.paths.sender,
            &st_late.paths.guard,
            WireFrame {
                event_id: "ev-late".to_owned(),
                attempt_id: att.attempt_id.clone(),
                operation_key: "op-late".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert_eq!(st_late.wire.frames.len(), 1);

    let late_ack = AckInput {
        event_id: "ev-late",
        attempt_id: &att.attempt_id,
        worker_id: "w1",
        fencing_epoch: 1,
        charged_units: DEFAULT_RESERVE_UNITS,
    };
    assert_eq!(
        st_late
            .sender
            .apply_ack(&late_ack, &mut st_late.guard)
            .unwrap(),
        AckOutcome::LateSettledAfterRevoke
    );
    assert_eq!(
        st_late
            .sender
            .apply_ack(&late_ack, &mut st_late.guard)
            .unwrap(),
        AckOutcome::DuplicateNoOp
    );
    // Wire guard MUST refuse frame for an already-`Acked` event.
    assert!(st_late
        .wire
        .emit_checked(
            &st_late.paths.sender,
            &st_late.paths.guard,
            WireFrame {
                event_id: "ev-late".to_owned(),
                attempt_id: att.attempt_id.clone(),
                operation_key: "op-late".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert_eq!(st_late.wire.frames.len(), 1);
    assert_eq!(
        st_late.sender.events["ev-late"].reserve_state,
        ReserveState::Settled
    );
    assert_eq!(
        st_late.sender.events["ev-late"].charged_units,
        DEFAULT_RESERVE_UNITS
    );
    assert!(st_late.guard.settled_events.contains_key("ev-late"));
    assert!(
        st_late.sender.is_profile_revoked("user-alice", "prof-main"),
        "late ACK must not restore rights"
    );

    let denied = st_late
        .sender
        .get_receipt(
            &alice,
            "external.deliver",
            "op-late",
            now_ms + 5,
            &st_late.guard,
        )
        .unwrap_err();
    assert_eq!(denied.code, ERR_POLICY_DENIED);
    assert_eq!(denied.receipt_state, None);

    // Wire guard MUST refuse frame for an `Acked` unrevoked event as well.
    let dir_ack_wire = IsolatedTempDir::new("wire-after-ack");
    let mut st_aw = TestStores::open(dir_ack_wire.path());
    let aw_rpc = mk_rpc("op-aw", "ev-aw");
    st_aw
        .sender
        .admit_rpc(&alice, &aw_rpc, now_ms, &mut st_aw.guard)
        .unwrap();
    let aw_att = st_aw.send_one(&aw_rpc, "w1", now_ms);
    assert_eq!(
        st_aw
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-aw",
                    attempt_id: &aw_att.attempt_id,
                    worker_id: "w1",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_aw.guard,
            )
            .unwrap(),
        AckOutcome::SettledNow
    );
    assert!(st_aw
        .wire
        .emit_checked(
            &st_aw.paths.sender,
            &st_aw.paths.guard,
            WireFrame {
                event_id: "ev-aw".to_owned(),
                attempt_id: aw_att.attempt_id,
                operation_key: "op-aw".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert_eq!(st_aw.wire.frames.len(), 1);

    // 5. Permission revision bump after durable `MaybeSent` WITHOUT global revocation
    // MUST refuse external bytes at the last admission point while holding the reserve.
    let dir_perm = IsolatedTempDir::new("perm-rev-wire");
    let mut st_perm = TestStores::open(dir_perm.path());
    let perm_rpc = mk_rpc("op-perm-wire", "ev-perm-wire");
    st_perm
        .sender
        .admit_rpc(&alice, &perm_rpc, now_ms, &mut st_perm.guard)
        .unwrap();
    let perm_att = st_perm
        .sender
        .mark_maybe_sent("ev-perm-wire", "w1", 1, 1, &mut st_perm.guard)
        .unwrap();
    assert_eq!(
        st_perm
            .sender
            .bump_profile_perm_revision(&alice.owner_user_id, &alice.profile_id, &mut st_perm.guard)
            .unwrap(),
        2
    );
    assert!(!st_perm
        .sender
        .is_profile_revoked(&alice.owner_user_id, &alice.profile_id));
    assert!(!st_perm.sender.events["ev-perm-wire"].revoked);
    assert!(!st_perm.sender.events["ev-perm-wire"].cancelled);
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].state,
        EventState::MaybeSent
    );
    assert!(st_perm
        .wire
        .emit_checked(
            &st_perm.paths.sender,
            &st_perm.paths.guard,
            WireFrame {
                event_id: "ev-perm-wire".to_owned(),
                attempt_id: perm_att.attempt_id.clone(),
                operation_key: "op-perm-wire".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert!(st_perm.wire.frames.is_empty());
    assert!(WireLog::open(&st_perm.paths.wire)
        .unwrap()
        .frames
        .is_empty());
    assert_eq!(
        st_perm
            .sender
            .mark_maybe_sent("ev-perm-wire", "w1", 1, 1, &mut st_perm.guard),
        Err(ERR_POLICY_DENIED)
    );
    assert_eq!(
        st_perm
            .sender
            .mark_maybe_sent("ev-perm-wire", "w1", 1, 2, &mut st_perm.guard),
        Err(ERR_POLICY_DENIED)
    );
    assert_eq!(
        st_perm.sender.attempt_transfer_owner(
            "ev-perm-wire",
            "w2",
            2,
            Some(&mut st_perm.receiver),
            &mut st_perm.guard,
        ),
        Err("stale_permission_revision")
    );
    assert_eq!(st_perm.sender.fencing_epoch, 1);
    assert_eq!(st_perm.sender.events["ev-perm-wire"].fencing_epoch, 1);
    assert_eq!(st_perm.receiver.highest_epoch, 0);
    assert_eq!(st_perm.sender.events["ev-perm-wire"].active_worker_id, "w1");
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].active_attempt_id,
        perm_att.attempt_id
    );
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].state,
        EventState::MaybeSent
    );
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].reserve_state,
        ReserveState::Held
    );
    let stale_perm_get = st_perm
        .sender
        .get_receipt(
            &alice,
            "external.deliver",
            "op-perm-wire",
            now_ms + 5,
            &st_perm.guard,
        )
        .unwrap_err();
    assert_eq!(stale_perm_get.code, ERR_POLICY_DENIED);
    assert_eq!(stale_perm_get.receipt_state, None);
    assert_eq!(stale_perm_get.reason, "stale_permission_revision");
    let perm_late_ack = AckInput {
        event_id: "ev-perm-wire",
        attempt_id: &perm_att.attempt_id,
        worker_id: "w1",
        fencing_epoch: 1,
        charged_units: DEFAULT_RESERVE_UNITS,
    };
    assert_eq!(
        st_perm
            .sender
            .apply_ack(&perm_late_ack, &mut st_perm.guard)
            .unwrap(),
        AckOutcome::SettledNow
    );
    assert_eq!(
        st_perm
            .sender
            .apply_ack(&perm_late_ack, &mut st_perm.guard)
            .unwrap(),
        AckOutcome::DuplicateNoOp
    );
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].state,
        EventState::Acked
    );
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].reserve_state,
        ReserveState::Settled
    );
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].charged_units,
        DEFAULT_RESERVE_UNITS
    );
    assert_eq!(
        st_perm.sender.events["ev-perm-wire"].acked_attempt_id,
        perm_att.attempt_id
    );
    assert_eq!(
        st_perm
            .sender
            .profile_perm_rev(&alice.owner_user_id, &alice.profile_id),
        2
    );
    assert!(!st_perm
        .sender
        .is_profile_revoked(&alice.owner_user_id, &alice.profile_id));
    let alice_rev2 = TrustedChannel {
        permission_revision: 2,
        ..alice.clone()
    };
    let fresh_perm_ack = st_perm
        .sender
        .get_receipt(
            &alice_rev2,
            "external.deliver",
            "op-perm-wire",
            now_ms + 6,
            &st_perm.guard,
        )
        .unwrap();
    assert_eq!(fresh_perm_ack.receipt_state, ReceiptState::Committed);
    assert_eq!(fresh_perm_ack.delivery_state, Some(DeliveryState::Acked));
}

#[test]
fn worker_race_epoch_change_key_expiry_and_snapshot_rollback() {
    let now_ms = 1_766_500_000_000u64;
    let alice = sample_channel();
    let bob = TrustedChannel {
        owner_user_id: "user-bob".to_owned(),
        profile_id: "prof-bob".to_owned(),
        revoked: false,
        permission_revision: 1,
        supports_rpc_replay_v1: true,
    };
    let digest = canonical_request_digest(
        "external.deliver",
        1,
        &[("dst", "sink"), ("task_id", "task-race")],
        &[],
    )
    .unwrap();

    // 1. Worker race with receiver epoch barrier persisted BEFORE transfer confirmation:
    // stale worker arriving FIRST is still rejected.
    let dir_race = IsolatedTempDir::new("race");
    let mut st_race = TestStores::open(dir_race.path());
    let rpc_race = RpcInput {
        operation_key: "op-race",
        method: "external.deliver",
        params_schema_version: 1,
        request_digest: &digest,
        requires_delivery: true,
        event_id: "ev-race",
        task_id: "task-race",
        run_id: "run-1",
        previous_run_id: "-",
        ttl_ms: 60_000,
        dedup_expires_at_ms: now_ms + 60_000,
        reserve_units: DEFAULT_RESERVE_UNITS,
        has_receiver_barrier: true,
    };
    st_race
        .sender
        .admit_rpc(&alice, &rpc_race, now_ms, &mut st_race.guard)
        .unwrap();
    let att_old = st_race
        .sender
        .mark_maybe_sent("ev-race", "worker-old", 1, 1, &mut st_race.guard)
        .unwrap();
    // Transfer persists epoch=2 barrier at receiver BEFORE updating sender ownership.
    st_race
        .sender
        .attempt_transfer_owner(
            "ev-race",
            "worker-new",
            2,
            Some(&mut st_race.receiver),
            &mut st_race.guard,
        )
        .unwrap();
    assert_eq!(
        ReceiverStore::open(&st_race.paths.receiver)
            .unwrap()
            .highest_epoch,
        2
    );
    // Stale worker request arrives FIRST (before new worker) -> rejected by durable barrier!
    assert_eq!(
        st_race
            .receiver
            .apply(&ReceiverCall {
                dedup_key: "op-race",
                attempt_id: &att_old.attempt_id,
                fencing_epoch: 1,
                now_ms,
                dedup_expires_at_ms: now_ms + 60_000,
                mode: DedupMode::DedupSupported,
                enforce_epoch_barrier: true,
            })
            .unwrap(),
        ReceiverDecision::StaleEpochRejected
    );
    assert_eq!(st_race.receiver.effects_applied, 0);
    // Old epoch mark rejected with FENCING_CONFLICT.
    assert_eq!(
        st_race
            .sender
            .mark_maybe_sent("ev-race", "worker-old", 1, 1, &mut st_race.guard),
        Err(ERR_FENCING_CONFLICT)
    );
    let att_new = st_race
        .sender
        .mark_maybe_sent("ev-race", "worker-new", 2, 1, &mut st_race.guard)
        .unwrap();
    st_race
        .wire
        .emit_checked(
            &st_race.paths.sender,
            &st_race.paths.guard,
            WireFrame {
                event_id: "ev-race".to_owned(),
                attempt_id: att_new.attempt_id.clone(),
                operation_key: "op-race".to_owned(),
                fencing_epoch: 2,
            },
        )
        .unwrap();
    assert_eq!(
        st_race
            .receiver
            .apply(&ReceiverCall {
                dedup_key: "op-race",
                attempt_id: &att_new.attempt_id,
                fencing_epoch: 2,
                now_ms,
                dedup_expires_at_ms: now_ms + 60_000,
                mode: DedupMode::DedupSupported,
                enforce_epoch_barrier: true,
            })
            .unwrap(),
        ReceiverDecision::Applied
    );
    assert_eq!(st_race.receiver.effects_applied, 1);
    // Stale worker ACK rejected at sender; current worker ACK settles once.
    assert_eq!(
        st_race
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-race",
                    attempt_id: &att_old.attempt_id,
                    worker_id: "worker-old",
                    fencing_epoch: 1,
                    charged_units: 999,
                },
                &mut st_race.guard,
            )
            .unwrap(),
        AckOutcome::StaleRejected
    );
    assert_eq!(st_race.sender.events["ev-race"].charged_units, 0);
    assert_eq!(
        st_race
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-race",
                    attempt_id: &att_new.attempt_id,
                    worker_id: "worker-new",
                    fencing_epoch: 2,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_race.guard,
            )
            .unwrap(),
        AckOutcome::SettledNow
    );
    assert_eq!(
        st_race.sender.events["ev-race"].charged_units,
        DEFAULT_RESERVE_UNITS
    );

    // 1b. Recovery of `MaybeSent` hitting `StaleEpochRejected` MUST hold `NeedsReconciliation`.
    let dir_stale = IsolatedTempDir::new("maybe-stale");
    let mut st_stale = TestStores::open(dir_stale.path());
    let rpc_stale = RpcInput {
        operation_key: "op-stale",
        event_id: "ev-stale",
        ..rpc_race
    };
    st_stale
        .sender
        .admit_rpc(&alice, &rpc_stale, now_ms, &mut st_stale.guard)
        .unwrap();
    let _ = st_stale
        .sender
        .mark_maybe_sent("ev-stale", "w1", 1, 1, &mut st_stale.guard)
        .unwrap();
    st_stale.receiver.advance_epoch_barrier(2).unwrap();
    assert_eq!(
        recover_after_crash(
            &st_stale.paths,
            "ev-stale",
            DedupMode::DedupSupported,
            now_ms + 5,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::HeldNeedsReconciliation
    );
    let s_stale = SenderStore::open(&st_stale.paths.sender).unwrap();
    assert_eq!(
        s_stale.events["ev-stale"].state,
        EventState::NeedsReconciliation
    );
    assert_eq!(s_stale.events["ev-stale"].reserve_state, ReserveState::Held);
    assert_eq!(
        ReceiverStore::open(&st_stale.paths.receiver)
            .unwrap()
            .effects_applied,
        0
    );

    // 1c. Retry with SAME worker_id and fencing_epoch (`att-1` -> `att-2`):
    // stale frame and stale ACK from `att-1` are rejected; only `att-2` settles.
    let dir_same_w = IsolatedTempDir::new("same-worker-retry");
    let mut st_sw = TestStores::open(dir_same_w.path());
    let rpc_sw = RpcInput {
        operation_key: "op-sw",
        event_id: "ev-sw",
        ..rpc_race
    };
    st_sw
        .sender
        .admit_rpc(&alice, &rpc_sw, now_ms, &mut st_sw.guard)
        .unwrap();
    let att_sw1 = st_sw
        .sender
        .mark_maybe_sent("ev-sw", "w-same", 1, 1, &mut st_sw.guard)
        .unwrap();
    let att_sw2 = st_sw
        .sender
        .mark_maybe_sent("ev-sw", "w-same", 1, 1, &mut st_sw.guard)
        .unwrap();
    assert_ne!(att_sw1.attempt_id, att_sw2.attempt_id);
    assert_eq!(
        st_sw.sender.events["ev-sw"].active_attempt_id,
        att_sw2.attempt_id
    );
    assert!(st_sw
        .wire
        .emit_checked(
            &st_sw.paths.sender,
            &st_sw.paths.guard,
            WireFrame {
                event_id: "ev-sw".to_owned(),
                attempt_id: att_sw1.attempt_id.clone(),
                operation_key: "op-sw".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert_eq!(
        st_sw
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-sw",
                    attempt_id: &att_sw1.attempt_id,
                    worker_id: "w-same",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_sw.guard,
            )
            .unwrap(),
        AckOutcome::StaleRejected
    );
    assert_eq!(st_sw.sender.events["ev-sw"].state, EventState::MaybeSent);
    assert_eq!(
        st_sw.sender.events["ev-sw"].reserve_state,
        ReserveState::Held
    );
    assert_eq!(st_sw.sender.events["ev-sw"].charged_units, 0);
    assert_eq!(st_sw.sender.attempts[0].state, AttemptState::StaleRejected);
    assert_eq!(st_sw.sender.attempts[1].state, AttemptState::MaybeSent);
    assert_eq!(
        st_sw
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-sw",
                    attempt_id: &att_sw2.attempt_id,
                    worker_id: "w-same",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_sw.guard,
            )
            .unwrap(),
        AckOutcome::SettledNow
    );
    assert_eq!(
        st_sw.sender.events["ev-sw"].acked_attempt_id,
        att_sw2.attempt_id
    );
    assert_eq!(st_sw.sender.attempts[1].state, AttemptState::Acked);
    assert_eq!(
        st_sw.sender.attempt_transfer_owner(
            "ev-sw",
            "w-other",
            2,
            Some(&mut st_sw.receiver),
            &mut st_sw.guard,
        ),
        Err("reserve_not_held")
    );

    // 1d. Transfer of a revoked `MaybeSent` (or cancelled `Pending`) event is rejected
    // without bumping epoch, so the previous worker's legitimate late ACK settles once.
    let dir_rev_tr = IsolatedTempDir::new("revoked-transfer");
    let mut st_rt = TestStores::open(dir_rev_tr.path());
    let rpc_rt = RpcInput {
        operation_key: "op-rt",
        event_id: "ev-rt",
        ..rpc_race
    };
    st_rt
        .sender
        .admit_rpc(&alice, &rpc_rt, now_ms, &mut st_rt.guard)
        .unwrap();
    let att_rt = st_rt
        .sender
        .mark_maybe_sent("ev-rt", "w1", 1, 1, &mut st_rt.guard)
        .unwrap();
    assert!(!st_rt
        .sender
        .revoke_event_or_profile("user-alice", "prof-main", "ev-rt", &mut st_rt.guard)
        .unwrap());
    assert_eq!(
        st_rt.sender.attempt_transfer_owner(
            "ev-rt",
            "w2",
            2,
            Some(&mut st_rt.receiver),
            &mut st_rt.guard,
        ),
        Err("event_cancelled_or_revoked")
    );
    assert_eq!(st_rt.sender.fencing_epoch, 1);
    assert_eq!(st_rt.sender.events["ev-rt"].fencing_epoch, 1);
    assert_eq!(st_rt.receiver.highest_epoch, 0);
    assert_eq!(
        st_rt
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-rt",
                    attempt_id: &att_rt.attempt_id,
                    worker_id: "w1",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_rt.guard,
            )
            .unwrap(),
        AckOutcome::LateSettledAfterRevoke
    );
    assert_eq!(
        st_rt.sender.events["ev-rt"].reserve_state,
        ReserveState::Settled
    );
    assert!(st_rt.sender.is_profile_revoked("user-alice", "prof-main"));

    let rpc_cancel_tr = RpcInput {
        operation_key: "op-ct",
        event_id: "ev-ct",
        ..rpc_race
    };
    st_rt
        .sender
        .admit_rpc(&bob, &rpc_cancel_tr, now_ms, &mut st_rt.guard)
        .unwrap();
    assert!(st_rt
        .sender
        .cancel_before_dispatch("ev-ct", &mut st_rt.guard)
        .unwrap());
    assert_eq!(
        st_rt.sender.attempt_transfer_owner(
            "ev-ct",
            "w2",
            2,
            Some(&mut st_rt.receiver),
            &mut st_rt.guard,
        ),
        Err("event_cancelled_or_revoked")
    );

    // 1e. Parallel active events under the single global `fencing_epoch` model:
    // transfer is refused while another active (`Pending` | `MaybeSent`) event coexists,
    // preserving epoch 1 for both; once only one active event remains, transfer succeeds.
    let dir_par = IsolatedTempDir::new("parallel-events-epoch");
    let mut st_par = TestStores::open(dir_par.path());
    let rpc_p1 = RpcInput {
        operation_key: "op-p1",
        event_id: "ev-p1",
        ..rpc_race
    };
    let rpc_p2 = RpcInput {
        operation_key: "op-p2",
        event_id: "ev-p2",
        ..rpc_race
    };
    st_par
        .sender
        .admit_rpc(&alice, &rpc_p1, now_ms, &mut st_par.guard)
        .unwrap();
    st_par
        .sender
        .admit_rpc(&bob, &rpc_p2, now_ms, &mut st_par.guard)
        .unwrap();
    let att_p1_old = st_par
        .sender
        .mark_maybe_sent("ev-p1", "w1", 1, 1, &mut st_par.guard)
        .unwrap();
    assert_eq!(
        st_par.sender.attempt_transfer_owner(
            "ev-p1",
            "w2",
            2,
            Some(&mut st_par.receiver),
            &mut st_par.guard,
        ),
        Err("transfer_requires_single_active_event")
    );
    assert_eq!(st_par.sender.fencing_epoch, 1);
    assert_eq!(st_par.sender.events["ev-p1"].fencing_epoch, 1);
    assert_eq!(st_par.sender.events["ev-p2"].fencing_epoch, 1);
    assert_eq!(st_par.receiver.highest_epoch, 0);

    let att_p2 = st_par.send_one(&rpc_p2, "wb", now_ms);
    assert_eq!(
        st_par
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-p2",
                    attempt_id: &att_p2.attempt_id,
                    worker_id: "wb",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_par.guard,
            )
            .unwrap(),
        AckOutcome::SettledNow
    );

    st_par
        .sender
        .attempt_transfer_owner(
            "ev-p1",
            "w2",
            2,
            Some(&mut st_par.receiver),
            &mut st_par.guard,
        )
        .unwrap();
    assert_eq!(st_par.sender.fencing_epoch, 2);
    assert_eq!(st_par.sender.events["ev-p1"].fencing_epoch, 2);
    assert_eq!(st_par.sender.events["ev-p2"].fencing_epoch, 1);
    assert_eq!(st_par.receiver.highest_epoch, 2);
    let att_p1_new = st_par
        .sender
        .mark_maybe_sent("ev-p1", "w2", 2, 1, &mut st_par.guard)
        .unwrap();
    st_par
        .wire
        .emit_checked(
            &st_par.paths.sender,
            &st_par.paths.guard,
            WireFrame {
                event_id: "ev-p1".to_owned(),
                attempt_id: att_p1_new.attempt_id.clone(),
                operation_key: "op-p1".to_owned(),
                fencing_epoch: 2,
            },
        )
        .unwrap();
    assert_eq!(
        st_par
            .receiver
            .apply(&ReceiverCall {
                dedup_key: "op-p1",
                attempt_id: &att_p1_new.attempt_id,
                fencing_epoch: 2,
                now_ms,
                dedup_expires_at_ms: now_ms + 60_000,
                mode: DedupMode::DedupSupported,
                enforce_epoch_barrier: true,
            })
            .unwrap(),
        ReceiverDecision::Applied
    );
    assert_eq!(
        st_par
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-p1",
                    attempt_id: &att_p1_old.attempt_id,
                    worker_id: "w1",
                    fencing_epoch: 1,
                    charged_units: 999,
                },
                &mut st_par.guard,
            )
            .unwrap(),
        AckOutcome::StaleRejected
    );
    assert_eq!(
        st_par
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-p1",
                    attempt_id: &att_p1_new.attempt_id,
                    worker_id: "w2",
                    fencing_epoch: 2,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_par.guard,
            )
            .unwrap(),
        AckOutcome::SettledNow
    );
    assert_eq!(st_par.receiver.effects_applied, 2);
    assert_eq!(st_par.sender.events["ev-p2"].state, EventState::Acked);
    assert_eq!(
        st_par.sender.events["ev-p2"].reserve_state,
        ReserveState::Settled
    );
    assert_eq!(
        st_par.sender.events["ev-p1"].charged_units,
        DEFAULT_RESERVE_UNITS
    );

    // 2. Without receiver barrier on MaybeSent event, automatic transfer is blocked.
    let dir_nb = IsolatedTempDir::new("nobarrier");
    let mut st_nb = TestStores::open(dir_nb.path());
    let rpc_nb = RpcInput {
        operation_key: "op-nb",
        event_id: "ev-nb",
        has_receiver_barrier: false,
        ..rpc_race
    };
    st_nb
        .sender
        .admit_rpc(&alice, &rpc_nb, now_ms, &mut st_nb.guard)
        .unwrap();
    let _ = st_nb
        .sender
        .mark_maybe_sent("ev-nb", "w1", 1, 1, &mut st_nb.guard)
        .unwrap();
    assert_eq!(
        st_nb
            .sender
            .attempt_transfer_owner("ev-nb", "w2", 2, None, &mut st_nb.guard),
        Err("transfer_blocked_without_barrier")
    );
    assert_eq!(
        st_nb.sender.events["ev-nb"].state,
        EventState::NeedsReconciliation
    );
    assert_eq!(
        st_nb.sender.events["ev-nb"].reserve_state,
        ReserveState::Held
    );

    // 3. Key expiry: receipt TTL expired + receiver dedup window expired -> Held, no blind retry.
    let dir_exp = IsolatedTempDir::new("expiry");
    let mut st_exp = TestStores::open(dir_exp.path());
    let rpc_exp = RpcInput {
        operation_key: "op-exp",
        event_id: "ev-exp",
        ttl_ms: 100,
        dedup_expires_at_ms: now_ms + 100,
        ..rpc_race
    };
    st_exp
        .sender
        .admit_rpc(&alice, &rpc_exp, now_ms, &mut st_exp.guard)
        .unwrap();
    let _ = st_exp.send_one(&rpc_exp, "w1", now_ms);
    let after_ttl = now_ms + 500;
    assert_eq!(
        st_exp
            .sender
            .get_receipt(
                &alice,
                "external.deliver",
                "op-exp",
                after_ttl,
                &st_exp.guard
            )
            .unwrap()
            .receipt_state,
        ReceiptState::ExpiredTtl
    );
    st_exp.receiver.expire_keys(after_ttl).unwrap();
    assert_eq!(
        recover_after_crash(
            &st_exp.paths,
            "ev-exp",
            DedupMode::DedupSupported,
            after_ttl,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::HeldNeedsReconciliation
    );
    assert_eq!(
        SenderStore::open(&st_exp.paths.sender).unwrap().events["ev-exp"].reserve_state,
        ReserveState::Held
    );
    assert_eq!(
        ReceiverStore::open(&st_exp.paths.receiver)
            .unwrap()
            .effects_applied,
        1
    );

    // Negative control on a fresh pair: blind retry after dedup expiry causes 2 effects.
    let dir_exp_neg = IsolatedTempDir::new("expiry-neg");
    let mut st_en = TestStores::open(dir_exp_neg.path());
    let rpc_en = RpcInput {
        operation_key: "op-exp-neg",
        event_id: "ev-exp-neg",
        ttl_ms: 100,
        dedup_expires_at_ms: now_ms + 100,
        ..rpc_race
    };
    st_en
        .sender
        .admit_rpc(&alice, &rpc_en, now_ms, &mut st_en.guard)
        .unwrap();
    let _ = st_en.send_one(&rpc_en, "w1", now_ms);
    st_en.receiver.expire_keys(after_ttl).unwrap();
    assert_eq!(
        recover_after_crash(
            &st_en.paths,
            "ev-exp-neg",
            DedupMode::NoDedupBlindRetry,
            after_ttl,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::DuplicateEffectObserved
    );
    assert_eq!(
        ReceiverStore::open(&st_en.paths.receiver)
            .unwrap()
            .effects_applied,
        2
    );

    // 4. Snapshot rollback (`A -> B -> A` restores old `sender.log` bytes while guard stays ahead).
    let dir_snap = IsolatedTempDir::new("rollback");
    let mut st_snap = TestStores::open(dir_snap.path());
    let rpc_snap = RpcInput {
        operation_key: "op-snap",
        event_id: "ev-snap",
        ..rpc_race
    };
    let rpc_snap_pending = RpcInput {
        operation_key: "op-snap-pending",
        event_id: "ev-snap-pending",
        ..rpc_race
    };
    st_snap
        .sender
        .admit_rpc(&alice, &rpc_snap, now_ms, &mut st_snap.guard)
        .unwrap();
    st_snap
        .sender
        .admit_rpc(&alice, &rpc_snap_pending, now_ms, &mut st_snap.guard)
        .unwrap();
    // Take snapshot A (pre-revocation, pre-ACK, generation = 2).
    let snapshot_a = fs::read(&st_snap.paths.sender).unwrap();
    let att_snap = st_snap.send_one(&rpc_snap, "w1", now_ms);
    st_snap
        .sender
        .apply_ack(
            &AckInput {
                event_id: "ev-snap",
                attempt_id: &att_snap.attempt_id,
                worker_id: "w1",
                fencing_epoch: 1,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut st_snap.guard,
        )
        .unwrap();
    st_snap
        .sender
        .revoke_event_or_profile("user-alice", "prof-main", "ev-snap", &mut st_snap.guard)
        .unwrap();
    assert_eq!(st_snap.guard.high_water_gen, 5);

    // Overwrite `sender.log` with stale snapshot A bytes (`A -> B -> A`).
    fs::write(&st_snap.paths.sender, &snapshot_a).unwrap();
    let out_rb = recover_after_crash(
        &st_snap.paths,
        "ev-snap-pending",
        DedupMode::DedupSupported,
        now_ms + 5,
        "w2",
    )
    .unwrap();
    assert_eq!(out_rb, RecoveryOutcome::FrozenRollback);
    let mut frozen = SenderStore::open(&st_snap.paths.sender).unwrap();
    assert!(frozen.frozen_rollback);
    assert_eq!(frozen.generation, 2);
    assert_eq!(st_snap.guard.high_water_gen, 5);
    assert!(
        frozen.is_profile_revoked("user-alice", "prof-main"),
        "rollback must not un-revoke"
    );
    assert_eq!(frozen.profile_perm_rev("user-alice", "prof-main"), 2);
    assert!(frozen.events["ev-snap"].revoked);
    let snap_key = ReceiptKey {
        owner_user_id: alice.owner_user_id.clone(),
        profile_id: alice.profile_id.clone(),
        method: "external.deliver".to_owned(),
        operation_key: "op-snap".to_owned(),
    };
    assert_eq!(frozen.events["ev-snap"].state, EventState::Acked);
    assert_eq!(
        frozen.events["ev-snap"].reserve_state,
        ReserveState::Settled
    );
    assert_eq!(
        frozen.events["ev-snap"].charged_units,
        DEFAULT_RESERVE_UNITS
    );
    assert_eq!(
        frozen.events["ev-snap"].acked_attempt_id,
        att_snap.attempt_id
    );
    assert_eq!(
        frozen.receipts[&snap_key].delivery_state,
        Some(DeliveryState::Acked)
    );
    assert_eq!(
        frozen.events["ev-snap-pending"].state,
        EventState::SnapshotRollbackFrozen
    );
    assert_eq!(
        frozen.events["ev-snap-pending"].reserve_state,
        ReserveState::Held
    );
    assert_eq!(WireLog::open(&st_snap.paths.wire).unwrap().frames.len(), 1);
    assert_eq!(
        ReceiverStore::open(&st_snap.paths.receiver)
            .unwrap()
            .effects_applied,
        1
    );
    // Both revoked and unrevoked receipt lookups are blocked when frozen (no oracle).
    let frozen_bob_err = frozen
        .get_receipt(
            &bob,
            "external.deliver",
            "op-snap",
            now_ms + 5,
            &st_snap.guard,
        )
        .unwrap_err();
    assert_eq!(frozen_bob_err.code, ERR_POLICY_DENIED);
    assert_eq!(frozen_bob_err.receipt_state, None);
    assert_eq!(frozen_bob_err.reason, "snapshot_rollback_frozen");
    let frozen_alice_err = frozen
        .get_receipt(
            &alice,
            "external.deliver",
            "op-snap",
            now_ms + 5,
            &st_snap.guard,
        )
        .unwrap_err();
    assert_eq!(frozen_alice_err.code, ERR_POLICY_DENIED);
    assert_eq!(frozen_alice_err.receipt_state, None);
    assert_eq!(frozen_alice_err.reason, "revoked_before_lookup");
    assert!(frozen
        .apply_ack(
            &AckInput {
                event_id: "ev-snap",
                attempt_id: &att_snap.attempt_id,
                worker_id: "w1",
                fencing_epoch: 1,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut st_snap.guard,
        )
        .is_err());
    assert_eq!(
        frozen.mark_maybe_sent("ev-snap-pending", "w2", 1, 1, &mut st_snap.guard),
        Err(ERR_POLICY_DENIED)
    );

    // 4b. Rollback detection also catches `mark_maybe_sent` + `revoke` without another `admit_rpc`.
    let dir_snap2 = IsolatedTempDir::new("rollback-mark-revoke");
    let mut st2 = TestStores::open(dir_snap2.path());
    let rpc_s2 = RpcInput {
        operation_key: "op-s2",
        event_id: "ev-s2",
        ..rpc_race
    };
    st2.sender
        .admit_rpc(&alice, &rpc_s2, now_ms, &mut st2.guard)
        .unwrap();
    let snapshot_a2 = fs::read(&st2.paths.sender).unwrap();
    let _ = st2
        .sender
        .mark_maybe_sent("ev-s2", "w1", 1, 1, &mut st2.guard)
        .unwrap();
    assert!(!st2
        .sender
        .revoke_event_or_profile("user-alice", "prof-main", "ev-s2", &mut st2.guard)
        .unwrap());
    assert_eq!(st2.guard.high_water_gen, 3);
    fs::write(&st2.paths.sender, &snapshot_a2).unwrap();
    assert_eq!(
        recover_after_crash(
            &st2.paths,
            "ev-s2",
            DedupMode::DedupSupported,
            now_ms + 5,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::FrozenRollback
    );
    let s2_after = SenderStore::open(&st2.paths.sender).unwrap();
    assert!(s2_after.is_profile_revoked("user-alice", "prof-main"));
    assert!(s2_after.events["ev-s2"].revoked);
    assert_eq!(s2_after.profile_perm_rev("user-alice", "prof-main"), 2);

    // 4c. Direct `get_receipt` / `admit_rpc` / `wire.emit_checked` / `mark_maybe_sent` /
    // `attempt_transfer_owner` / `apply_ack` on a rolled-back snapshot (WITHOUT `recover_after_crash`)
    // MUST refuse and freeze, preserving guard facts including events absent from the snapshot.
    let dir_snap3 = IsolatedTempDir::new("rollback-direct");
    let mut st3 = TestStores::open(dir_snap3.path());
    let rpc_s3_live = RpcInput {
        operation_key: "op-s3-live",
        event_id: "ev-s3-live",
        ..rpc_race
    };
    st3.sender
        .admit_rpc(&alice, &rpc_s3_live, now_ms, &mut st3.guard)
        .unwrap();
    let att_s3_live = st3
        .sender
        .mark_maybe_sent("ev-s3-live", "w1", 1, 1, &mut st3.guard)
        .unwrap();
    let snapshot_a3 = fs::read(&st3.paths.sender).unwrap();
    let rpc_s3_after = RpcInput {
        operation_key: "op-s3-after",
        event_id: "ev-s3-after",
        ..rpc_race
    };
    st3.sender
        .admit_rpc(&alice, &rpc_s3_after, now_ms, &mut st3.guard)
        .unwrap();
    let att_s3_after = st3.send_one(&rpc_s3_after, "w1", now_ms);
    st3.sender
        .apply_ack(
            &AckInput {
                event_id: "ev-s3-after",
                attempt_id: &att_s3_after.attempt_id,
                worker_id: "w1",
                fencing_epoch: 1,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut st3.guard,
        )
        .unwrap();
    st3.sender
        .revoke_event_or_profile("user-alice", "prof-main", "ev-s3-after", &mut st3.guard)
        .unwrap();
    let hw_s3 = st3.guard.high_water_gen;
    assert_eq!(hw_s3, 6);

    fs::write(&st3.paths.sender, &snapshot_a3).unwrap();
    let mut g3_rb = GuardWatermark::open(&st3.paths.guard).unwrap();
    let mut s3_rb = SenderStore::open(&st3.paths.sender).unwrap();
    let mut w3_rb = WireLog::open(&st3.paths.wire).unwrap();
    // Read-only `get_receipt` refuses both revoked Alice and unrevoked Bob without oracle.
    let rb_alice_get = s3_rb
        .get_receipt(&alice, "external.deliver", "op-s3-live", now_ms + 5, &g3_rb)
        .unwrap_err();
    assert_eq!(rb_alice_get.code, ERR_POLICY_DENIED);
    assert_eq!(rb_alice_get.receipt_state, None);
    assert_eq!(rb_alice_get.reason, "revoked_before_lookup");
    let rb_bob_get = s3_rb
        .get_receipt(&bob, "external.deliver", "op-s3-live", now_ms + 5, &g3_rb)
        .unwrap_err();
    assert_eq!(rb_bob_get.code, ERR_POLICY_DENIED);
    assert_eq!(rb_bob_get.receipt_state, None);
    assert_eq!(rb_bob_get.reason, "snapshot_rollback_frozen");
    // Wire guard refuses live `MaybeSent` frame on rolled-back `sender.log`.
    assert!(w3_rb
        .emit_checked(
            &st3.paths.sender,
            &st3.paths.guard,
            WireFrame {
                event_id: "ev-s3-live".to_owned(),
                attempt_id: att_s3_live.attempt_id.clone(),
                operation_key: "op-s3-live".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    // Direct `admit_rpc` by unrevoked Bob freezes without advancing `generation`.
    let rpc_s3_new = RpcInput {
        operation_key: "op-s3-new",
        event_id: "ev-s3-after",
        ..rpc_race
    };
    let rb_admit_err = s3_rb
        .admit_rpc(&bob, &rpc_s3_new, now_ms + 5, &mut g3_rb)
        .unwrap_err();
    assert_eq!(rb_admit_err.code, ERR_POLICY_DENIED);
    assert_eq!(rb_admit_err.receipt_state, None);
    assert_eq!(rb_admit_err.reason, "snapshot_rollback_frozen");
    assert_eq!(s3_rb.generation, 2);
    assert_eq!(g3_rb.high_water_gen, hw_s3);
    assert_eq!(
        s3_rb.mark_maybe_sent("ev-s3-live", "w2", 1, 1, &mut g3_rb),
        Err(ERR_POLICY_DENIED)
    );
    assert_eq!(
        s3_rb.attempt_transfer_owner("ev-s3-live", "w2", 2, None, &mut g3_rb),
        Err("snapshot_rollback_frozen")
    );
    assert!(s3_rb
        .apply_ack(
            &AckInput {
                event_id: "ev-s3-live",
                attempt_id: &att_s3_live.attempt_id,
                worker_id: "w1",
                fencing_epoch: 1,
                charged_units: DEFAULT_RESERVE_UNITS,
            },
            &mut g3_rb,
        )
        .is_err());

    let s3_persisted = SenderStore::open(&st3.paths.sender).unwrap();
    assert!(s3_persisted.frozen_rollback);
    assert!(s3_persisted.is_profile_revoked("user-alice", "prof-main"));
    assert_eq!(s3_persisted.profile_perm_rev("user-alice", "prof-main"), 2);
    assert!(s3_persisted.missing_revoked_events.contains("ev-s3-after"));
    assert_eq!(
        s3_persisted.missing_settled_events.get("ev-s3-after"),
        Some(&(DEFAULT_RESERVE_UNITS, att_s3_after.attempt_id))
    );

    // 4d. Interruption between `guard.log` and `sender.log` writes:
    // (i) intent-first write leaves `sender.generation < guard.high_water_gen`.
    let dir_int = IsolatedTempDir::new("guard-intent-crash");
    let mut st_int = TestStores::open(dir_int.path());
    let rpc_int = RpcInput {
        operation_key: "op-int",
        event_id: "ev-int",
        ..rpc_race
    };
    st_int
        .sender
        .admit_rpc(&alice, &rpc_int, now_ms, &mut st_int.guard)
        .unwrap();
    let att_int = st_int.send_one(&rpc_int, "w1", now_ms);
    st_int
        .guard
        .commit_intent(
            st_int.guard.high_water_gen + 1,
            &GuardDelta {
                perm_rev: Some(("user-alice", "prof-main", 2)),
                revoked_profile: Some(("user-alice", "prof-main")),
                revoked_event: Some("ev-int"),
                cancelled_event: None,
                settled_event: Some(("ev-int", DEFAULT_RESERVE_UNITS, &att_int.attempt_id)),
            },
        )
        .unwrap();
    assert_eq!(
        recover_after_crash(
            &st_int.paths,
            "ev-int",
            DedupMode::DedupSupported,
            now_ms + 5,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::FrozenRollback
    );
    let s_int_after = SenderStore::open(&st_int.paths.sender).unwrap();
    assert!(s_int_after.frozen_rollback);
    assert!(s_int_after.events["ev-int"].revoked);
    assert!(s_int_after.is_profile_revoked("user-alice", "prof-main"));
    assert_eq!(s_int_after.profile_perm_rev("user-alice", "prof-main"), 2);
    assert_eq!(s_int_after.events["ev-int"].state, EventState::Acked);
    assert_eq!(
        s_int_after.events["ev-int"].reserve_state,
        ReserveState::Settled
    );
    assert_eq!(
        s_int_after.events["ev-int"].acked_attempt_id,
        att_int.attempt_id
    );
    assert_eq!(
        s_int_after
            .attempts
            .iter()
            .find(|a| a.attempt_id == att_int.attempt_id)
            .unwrap()
            .state,
        AttemptState::Acked
    );
    assert_eq!(
        ReceiverStore::open(&st_int.paths.receiver)
            .unwrap()
            .effects_applied,
        1
    );

    // (ii) Synthetic equal-generation divergence (`sender.generation == guard.high_water_gen`)
    // for revocation AND for settlement-only mismatch MUST still freeze and restore guard facts.
    let dir_eq = IsolatedTempDir::new("guard-equal-gen");
    let mut st_eq = TestStores::open(dir_eq.path());
    let rpc_eq = RpcInput {
        operation_key: "op-eq",
        event_id: "ev-eq",
        ..rpc_race
    };
    st_eq
        .sender
        .admit_rpc(&alice, &rpc_eq, now_ms, &mut st_eq.guard)
        .unwrap();
    let att_eq = st_eq
        .sender
        .mark_maybe_sent("ev-eq", "w1", 1, 1, &mut st_eq.guard)
        .unwrap();
    let eq_gen = st_eq.sender.generation;
    st_eq
        .guard
        .commit_intent(
            eq_gen,
            &GuardDelta {
                perm_rev: Some(("user-alice", "prof-main", 2)),
                revoked_profile: Some(("user-alice", "prof-main")),
                revoked_event: Some("ev-eq"),
                cancelled_event: None,
                settled_event: None,
            },
        )
        .unwrap();
    assert_eq!(st_eq.sender.generation, st_eq.guard.high_water_gen);
    assert!(st_eq
        .wire
        .emit_checked(
            &st_eq.paths.sender,
            &st_eq.paths.guard,
            WireFrame {
                event_id: "ev-eq".to_owned(),
                attempt_id: att_eq.attempt_id.clone(),
                operation_key: "op-eq".to_owned(),
                fencing_epoch: 1,
            },
        )
        .is_err());
    assert_eq!(
        st_eq
            .sender
            .get_receipt(&bob, "external.deliver", "op-eq", now_ms + 5, &st_eq.guard)
            .unwrap_err()
            .reason,
        "snapshot_rollback_frozen"
    );
    assert_eq!(
        st_eq
            .sender
            .admit_rpc(&bob, &rpc_eq, now_ms + 5, &mut st_eq.guard)
            .unwrap_err()
            .reason,
        "snapshot_rollback_frozen"
    );
    let s_eq_after = SenderStore::open(&st_eq.paths.sender).unwrap();
    assert!(s_eq_after.frozen_rollback);
    assert!(s_eq_after.events["ev-eq"].revoked);
    assert!(s_eq_after.is_profile_revoked("user-alice", "prof-main"));
    assert_eq!(s_eq_after.profile_perm_rev("user-alice", "prof-main"), 2);
    assert_eq!(
        s_eq_after.events["ev-eq"].state,
        EventState::SnapshotRollbackFrozen
    );
    assert_eq!(s_eq_after.events["ev-eq"].reserve_state, ReserveState::Held);

    let dir_eq2 = IsolatedTempDir::new("guard-equal-gen-settled");
    let mut st_eq2 = TestStores::open(dir_eq2.path());
    let rpc_eq2 = RpcInput {
        operation_key: "op-eq2",
        event_id: "ev-eq2",
        ..rpc_race
    };
    st_eq2
        .sender
        .admit_rpc(&alice, &rpc_eq2, now_ms, &mut st_eq2.guard)
        .unwrap();
    let att_eq2 = st_eq2.send_one(&rpc_eq2, "w1", now_ms);
    let eq2_gen = st_eq2.sender.generation;
    st_eq2
        .guard
        .commit_intent(
            eq2_gen,
            &GuardDelta {
                settled_event: Some(("ev-eq2", DEFAULT_RESERVE_UNITS, &att_eq2.attempt_id)),
                ..GuardDelta::default()
            },
        )
        .unwrap();
    assert_eq!(st_eq2.sender.generation, st_eq2.guard.high_water_gen);
    assert_eq!(
        recover_after_crash(
            &st_eq2.paths,
            "ev-eq2",
            DedupMode::DedupSupported,
            now_ms + 5,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::FrozenRollback
    );
    let s_eq2_after = SenderStore::open(&st_eq2.paths.sender).unwrap();
    assert!(s_eq2_after.frozen_rollback);
    assert_eq!(s_eq2_after.events["ev-eq2"].state, EventState::Acked);
    assert_eq!(
        s_eq2_after.events["ev-eq2"].reserve_state,
        ReserveState::Settled
    );
    assert_eq!(
        s_eq2_after.events["ev-eq2"].acked_attempt_id,
        att_eq2.attempt_id
    );
    assert_eq!(
        s_eq2_after
            .attempts
            .iter()
            .find(|a| a.attempt_id == att_eq2.attempt_id)
            .unwrap()
            .state,
        AttemptState::Acked
    );
    assert_eq!(
        ReceiverStore::open(&st_eq2.paths.receiver)
            .unwrap()
            .effects_applied,
        1
    );

    // 4e. Commit failure keeps in-memory state unmutated and locks `SenderStore` until reopen.
    // (i) `sender.log` write failure after `guard.log` intent commit.
    let dir_cf = IsolatedTempDir::new("commit-fail-sender");
    let mut st_cf = TestStores::open(dir_cf.path());
    let rpc_cf_ok = RpcInput {
        operation_key: "op-cf-ok",
        event_id: "ev-cf-ok",
        ..rpc_race
    };
    let rpc_cf_fail = RpcInput {
        operation_key: "op-cf-fail",
        event_id: "ev-cf-fail",
        ..rpc_race
    };
    st_cf
        .sender
        .admit_rpc(&alice, &rpc_cf_ok, now_ms, &mut st_cf.guard)
        .unwrap();
    let sender_stg_dir = staging_path(&st_cf.paths.sender);
    fs::create_dir(&sender_stg_dir).unwrap();
    let cf_err = st_cf
        .sender
        .admit_rpc(&alice, &rpc_cf_fail, now_ms + 1, &mut st_cf.guard)
        .unwrap_err();
    assert_eq!(cf_err.code, ERR_INTERNAL_ERROR);
    assert_eq!(cf_err.receipt_state, Some(ReceiptState::StorageUnavailable));
    assert_eq!(cf_err.reason, "commit_failed");
    assert!(st_cf.sender.poisoned_commit);
    assert_eq!(st_cf.sender.generation, 1);
    assert_eq!(st_cf.guard.high_water_gen, 2);
    assert_eq!(st_cf.sender.receipts.len(), 1);
    assert_eq!(st_cf.sender.events.len(), 1);
    assert!(st_cf.sender.events.contains_key("ev-cf-ok"));
    assert!(!st_cf.sender.events.contains_key("ev-cf-fail"));
    for probe_op in ["op-cf-ok", "op-cf-fail"] {
        let locked_get = st_cf
            .sender
            .get_receipt(
                &alice,
                "external.deliver",
                probe_op,
                now_ms + 2,
                &st_cf.guard,
            )
            .unwrap_err();
        assert_eq!(locked_get.code, ERR_POLICY_DENIED);
        assert_eq!(locked_get.receipt_state, None);
        assert_eq!(locked_get.reason, "commit_failed_reopen_required");
    }
    let locked_admit = st_cf
        .sender
        .admit_rpc(&alice, &rpc_cf_fail, now_ms + 2, &mut st_cf.guard)
        .unwrap_err();
    assert_eq!(locked_admit.code, ERR_POLICY_DENIED);
    assert_eq!(locked_admit.receipt_state, None);
    assert_eq!(locked_admit.reason, "commit_failed_reopen_required");
    assert_eq!(
        st_cf
            .sender
            .mark_maybe_sent("ev-cf-ok", "w1", 1, 1, &mut st_cf.guard),
        Err(ERR_POLICY_DENIED)
    );
    assert_eq!(
        st_cf
            .sender
            .attempt_transfer_owner("ev-cf-ok", "w2", 2, None, &mut st_cf.guard),
        Err("commit_failed_reopen_required")
    );
    assert_eq!(
        st_cf
            .sender
            .apply_ack(
                &AckInput {
                    event_id: "ev-cf-ok",
                    attempt_id: "att-1",
                    worker_id: "w1",
                    fencing_epoch: 1,
                    charged_units: DEFAULT_RESERVE_UNITS,
                },
                &mut st_cf.guard,
            )
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert_eq!(
        st_cf
            .sender
            .cancel_before_dispatch("ev-cf-ok", &mut st_cf.guard)
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert_eq!(
        st_cf
            .sender
            .revoke_event_or_profile("user-alice", "prof-main", "ev-cf-ok", &mut st_cf.guard)
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert_eq!(
        st_cf
            .sender
            .bump_profile_perm_revision(&alice.owner_user_id, &alice.profile_id, &mut st_cf.guard)
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert_eq!(
        st_cf
            .sender
            .mark_needs_reconciliation("ev-cf-ok", &mut st_cf.guard)
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert_eq!(
        st_cf
            .sender
            .insert_in_progress_receipt(&alice, &rpc_cf_fail, now_ms + 2, &mut st_cf.guard)
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert_eq!(
        st_cf
            .sender
            .stage_without_commit(&rpc_cf_fail, &alice, now_ms + 2)
            .unwrap_err(),
        "commit_failed_reopen_required"
    );
    assert!(!st_cf
        .sender
        .has_durable_maybe_sent("ev-cf-ok", "att-1", "op-cf-ok", 1, &st_cf.guard));
    fs::remove_dir(&sender_stg_dir).unwrap();
    let s_cf_re = SenderStore::open(&st_cf.paths.sender).unwrap();
    let g_cf_re = GuardWatermark::open(&st_cf.paths.guard).unwrap();
    assert!(!s_cf_re.poisoned_commit);
    assert_eq!(s_cf_re.generation, 1);
    assert_eq!(g_cf_re.high_water_gen, 2);
    assert_eq!(s_cf_re.events.len(), 1);
    assert!(!s_cf_re.events.contains_key("ev-cf-fail"));
    assert_eq!(
        recover_after_crash(
            &st_cf.paths,
            "ev-cf-ok",
            DedupMode::DedupSupported,
            now_ms + 5,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::FrozenRollback
    );
    let s_cf_frozen = SenderStore::open(&st_cf.paths.sender).unwrap();
    assert!(s_cf_frozen.frozen_rollback);
    assert_eq!(
        s_cf_frozen.events["ev-cf-ok"].state,
        EventState::SnapshotRollbackFrozen
    );
    assert_eq!(
        s_cf_frozen.events["ev-cf-ok"].reserve_state,
        ReserveState::Held
    );
    assert!(WireLog::open(&st_cf.paths.wire).unwrap().frames.is_empty());
    assert_eq!(
        ReceiverStore::open(&st_cf.paths.receiver)
            .unwrap()
            .effects_applied,
        0
    );

    // (ii) `guard.log` write failure during `mark_maybe_sent` leaves both logs and memory unchanged
    // and poisons the in-memory `SenderStore` until reopen.
    let dir_cfg = IsolatedTempDir::new("commit-fail-guard");
    let mut st_cfg = TestStores::open(dir_cfg.path());
    let rpc_cfg = RpcInput {
        operation_key: "op-cfg",
        event_id: "ev-cfg",
        ..rpc_race
    };
    st_cfg
        .sender
        .admit_rpc(&alice, &rpc_cfg, now_ms, &mut st_cfg.guard)
        .unwrap();
    let guard_stg_dir = staging_path(&st_cfg.paths.guard);
    fs::create_dir(&guard_stg_dir).unwrap();
    assert_eq!(
        st_cfg
            .sender
            .mark_maybe_sent("ev-cfg", "w1", 1, 1, &mut st_cfg.guard),
        Err(ERR_INTERNAL_ERROR)
    );
    assert!(st_cfg.sender.poisoned_commit);
    assert_eq!(st_cfg.sender.attempt_seq, 0);
    assert!(st_cfg.sender.attempts.is_empty());
    assert_eq!(st_cfg.sender.events["ev-cfg"].state, EventState::Pending);
    assert_eq!(st_cfg.sender.generation, 1);
    assert_eq!(st_cfg.guard.high_water_gen, 1);
    assert_eq!(
        st_cfg
            .sender
            .get_receipt(
                &alice,
                "external.deliver",
                "op-cfg",
                now_ms + 1,
                &st_cfg.guard
            )
            .unwrap_err()
            .reason,
        "commit_failed_reopen_required"
    );
    fs::remove_dir(&guard_stg_dir).unwrap();
    let mut s_cfg_re = SenderStore::open(&st_cfg.paths.sender).unwrap();
    let mut g_cfg_re = GuardWatermark::open(&st_cfg.paths.guard).unwrap();
    assert!(!s_cfg_re.poisoned_commit);
    assert_eq!(s_cfg_re.generation, 1);
    assert_eq!(g_cfg_re.high_water_gen, 1);
    assert!(s_cfg_re.attempts.is_empty());
    assert_eq!(s_cfg_re.events["ev-cfg"].state, EventState::Pending);

    // (iii) Poison blocks `has_durable_maybe_sent` even on a `MaybeSent` event;
    // `WireLog`, `ReceiverStore`, and `ClientIntentStore` keep memory unmutated on write failure.
    let att_cfg = s_cfg_re
        .mark_maybe_sent("ev-cfg", "w1", 1, 1, &mut g_cfg_re)
        .unwrap();
    fs::create_dir(&guard_stg_dir).unwrap();
    assert!(s_cfg_re
        .bump_profile_perm_revision(&alice.owner_user_id, &alice.profile_id, &mut g_cfg_re)
        .is_err());
    assert!(s_cfg_re.poisoned_commit);
    assert_eq!(s_cfg_re.profile_perm_rev("user-alice", "prof-main"), 1);
    assert!(!s_cfg_re.has_durable_maybe_sent(
        "ev-cfg",
        &att_cfg.attempt_id,
        "op-cfg",
        1,
        &g_cfg_re
    ));
    fs::remove_dir(&guard_stg_dir).unwrap();

    let wire_stg_dir = staging_path(&st_cfg.paths.wire);
    fs::create_dir(&wire_stg_dir).unwrap();
    let wire_err = st_cfg
        .wire
        .emit_checked(
            &st_cfg.paths.sender,
            &st_cfg.paths.guard,
            WireFrame {
                event_id: "ev-cfg".to_owned(),
                attempt_id: att_cfg.attempt_id.clone(),
                operation_key: "op-cfg".to_owned(),
                fencing_epoch: 1,
            },
        )
        .unwrap_err();
    assert!(wire_err.starts_with("write wire.log:"));
    assert!(st_cfg.wire.frames.is_empty());
    fs::remove_dir(&wire_stg_dir).unwrap();

    let recv_stg_dir = staging_path(&st_cfg.paths.receiver);
    fs::create_dir(&recv_stg_dir).unwrap();
    assert!(st_cfg
        .receiver
        .apply(&ReceiverCall {
            dedup_key: "op-cfg",
            attempt_id: &att_cfg.attempt_id,
            fencing_epoch: 1,
            now_ms,
            dedup_expires_at_ms: now_ms + 60_000,
            mode: DedupMode::DedupSupported,
            enforce_epoch_barrier: true,
        })
        .is_err());
    assert_eq!(st_cfg.receiver.attempts_received, 0);
    assert_eq!(st_cfg.receiver.effects_applied, 0);
    assert_eq!(st_cfg.receiver.highest_epoch, 0);
    assert!(st_cfg.receiver.keys.is_empty());
    assert!(st_cfg.receiver.applied_log.is_empty());
    fs::remove_dir(&recv_stg_dir).unwrap();

    let mut client_cf = ClientIntentStore::open(&st_cfg.paths.client).unwrap();
    let client_stg_dir = staging_path(&st_cfg.paths.client);
    fs::create_dir(&client_stg_dir).unwrap();
    assert!(client_cf
        .record_before_send(ClientIntentRecord {
            operation_key: "op-cfg".to_owned(),
            method: "external.deliver".to_owned(),
            params_schema_version: 1,
            request_digest: digest.clone(),
            task_id: "task-race".to_owned(),
            run_id: "run-1".to_owned(),
            previous_run_id: "-".to_owned(),
            status: "intent_persisted".to_owned(),
            last_rpc_id: 1,
        })
        .is_err());
    assert!(client_cf.intents.is_empty());
    fs::remove_dir(&client_stg_dir).unwrap();

    // 4f. Rollback after `cancel_before_dispatch` preserves `ev.cancelled`, restores `Released`
    // for pre-dispatch cancel, keeps `Held` for post-`MaybeSent` cancel, and tracks missing events.
    let dir_cancel_rb = IsolatedTempDir::new("rollback-cancel");
    let mut st_cr = TestStores::open(dir_cancel_rb.path());
    let rpc_cr_pre = RpcInput {
        operation_key: "op-cr-pre",
        event_id: "ev-cr-pre",
        ..rpc_race
    };
    let rpc_cr_ms = RpcInput {
        operation_key: "op-cr-ms",
        event_id: "ev-cr-ms",
        ..rpc_race
    };
    let rpc_cr_miss = RpcInput {
        operation_key: "op-cr-miss",
        event_id: "ev-cr-miss",
        ..rpc_race
    };
    st_cr
        .sender
        .admit_rpc(&alice, &rpc_cr_pre, now_ms, &mut st_cr.guard)
        .unwrap();
    st_cr
        .sender
        .admit_rpc(&alice, &rpc_cr_ms, now_ms, &mut st_cr.guard)
        .unwrap();
    let snapshot_c = fs::read(&st_cr.paths.sender).unwrap();
    assert!(st_cr
        .sender
        .cancel_before_dispatch("ev-cr-pre", &mut st_cr.guard)
        .unwrap());
    let _ = st_cr
        .sender
        .mark_maybe_sent("ev-cr-ms", "w1", 1, 1, &mut st_cr.guard)
        .unwrap();
    assert!(!st_cr
        .sender
        .cancel_before_dispatch("ev-cr-ms", &mut st_cr.guard)
        .unwrap());
    st_cr
        .sender
        .admit_rpc(&alice, &rpc_cr_miss, now_ms, &mut st_cr.guard)
        .unwrap();
    assert!(st_cr
        .sender
        .cancel_before_dispatch("ev-cr-miss", &mut st_cr.guard)
        .unwrap());
    assert_eq!(st_cr.guard.cancelled_events.get("ev-cr-pre"), Some(&true));
    assert_eq!(st_cr.guard.cancelled_events.get("ev-cr-ms"), Some(&false));
    assert_eq!(st_cr.guard.cancelled_events.get("ev-cr-miss"), Some(&true));
    fs::write(&st_cr.paths.sender, &snapshot_c).unwrap();
    assert_eq!(
        recover_after_crash(
            &st_cr.paths,
            "ev-cr-pre",
            DedupMode::DedupSupported,
            now_ms + 5,
            "w2",
        )
        .unwrap(),
        RecoveryOutcome::FrozenRollback
    );
    let s_cr_after = SenderStore::open(&st_cr.paths.sender).unwrap();
    assert!(s_cr_after.frozen_rollback);
    assert!(s_cr_after.events["ev-cr-pre"].cancelled);
    assert_eq!(
        s_cr_after.events["ev-cr-pre"].state,
        EventState::SnapshotRollbackFrozen
    );
    assert_eq!(
        s_cr_after.events["ev-cr-pre"].reserve_state,
        ReserveState::Released
    );
    assert!(s_cr_after.events["ev-cr-ms"].cancelled);
    assert_eq!(
        s_cr_after.events["ev-cr-ms"].state,
        EventState::SnapshotRollbackFrozen
    );
    assert_eq!(
        s_cr_after.events["ev-cr-ms"].reserve_state,
        ReserveState::Held
    );
    assert_eq!(
        s_cr_after.missing_cancelled_events.get("ev-cr-miss"),
        Some(&true)
    );
    assert!(WireLog::open(&st_cr.paths.wire).unwrap().frames.is_empty());
    assert_eq!(
        ReceiverStore::open(&st_cr.paths.receiver)
            .unwrap()
            .effects_applied,
        0
    );
}

#[derive(Debug, PartialEq, Eq)]
struct SuiteSummary {
    seed: u64,
    samples: usize,
    fault_points_visited: usize,
    dup_control_detected: bool,
    digest: String,
    steps: Vec<String>,
}

fn run_seeded_suite(seed: u64) -> SuiteSummary {
    let mut prng = SplitMix64::new(seed);
    let now_ms = 1_766_500_000_000u64;
    let alice = sample_channel();
    let mut trace = Vec::new();
    let mut visited = BTreeSet::new();
    let mut dup_detected = false;

    for (idx, fault) in FaultPoint::ALL.iter().enumerate() {
        visited.insert(*fault);
        let dir = IsolatedTempDir::new(&format!("suite-{idx}"));
        let paths = StorePaths::in_dir(dir.path());
        let op_key = prng.next_key_hex("sop");
        let event_id = format!("sev-{idx}");
        let mode = match idx % 3 {
            0 => DedupMode::DedupSupported,
            1 => DedupMode::NoDedupSafe,
            _ => DedupMode::NoDedupBlindRetry,
        };
        let target_mode = if *fault == FaultPoint::AfterEffectBeforeAck {
            DedupMode::NoDedupBlindRetry
        } else {
            mode
        };
        spawn_and_kill_at_fault(dir.path(), *fault, target_mode, &op_key, &event_id, seed);
        let out = recover_after_crash(&paths, &event_id, target_mode, now_ms + idx as u64, "sw-b")
            .expect("suite recover");
        let sender = SenderStore::open(&paths.sender).unwrap();
        let recv = ReceiverStore::open(&paths.receiver).unwrap();
        if *fault == FaultPoint::AfterEffectBeforeAck && recv.has_duplicate_effect() {
            dup_detected = true;
        }
        let ev_state = sender
            .events
            .get(&event_id)
            .map_or("none", |ev| ev.state.as_str());
        let reserve_state = sender
            .events
            .get(&event_id)
            .map_or("none", |ev| ev.reserve_state.as_str());
        trace.push(format!(
            "{}:{}:{}:{}:{}:{}:{}:{}",
            fault.as_str(),
            target_mode.as_str(),
            format_outcome(out),
            ev_state,
            reserve_state,
            sender.attempts.len(),
            recv.attempts_received,
            recv.effects_applied
        ));
    }

    // Add deterministic RPC-only replay sample to prove non-empty mixed cohort.
    let dir_rpc = IsolatedTempDir::new("suite-rpc");
    let p_rpc = StorePaths::in_dir(dir_rpc.path());
    let mut g_rpc = GuardWatermark::open(&p_rpc.guard).unwrap();
    let mut s_rpc = SenderStore::open(&p_rpc.sender).unwrap();
    let rpc_op = prng.next_key_hex("sop");
    let digest = canonical_request_digest(
        "task.append_journal",
        1,
        &[("entry", "e1"), ("task_id", "t-suite")],
        &[],
    )
    .unwrap();
    let rpc = RpcInput {
        operation_key: &rpc_op,
        method: "task.append_journal",
        params_schema_version: 1,
        request_digest: &digest,
        requires_delivery: false,
        event_id: "",
        task_id: "t-suite",
        run_id: "r-1",
        previous_run_id: "-",
        ttl_ms: 60_000,
        dedup_expires_at_ms: 0,
        reserve_units: 0,
        has_receiver_barrier: false,
    };
    let a1 = s_rpc.admit_rpc(&alice, &rpc, now_ms, &mut g_rpc).unwrap();
    let a2 = s_rpc
        .admit_rpc(&alice, &rpc, now_ms + 1, &mut g_rpc)
        .unwrap();
    trace.push(format!(
        "rpc_only:{}:{}:{}",
        a1.replayed,
        a2.replayed,
        s_rpc.events.len()
    ));

    let joined = trace.join(";");
    SuiteSummary {
        seed,
        samples: trace.len(),
        fault_points_visited: visited.len(),
        dup_control_detected: dup_detected,
        digest: format!("fnv1a64-{:016x}", fnv1a_64(joined.as_bytes())),
        steps: trace,
    }
}

fn format_outcome(out: RecoveryOutcome) -> &'static str {
    match out {
        RecoveryOutcome::NoOp => "no_op",
        RecoveryOutcome::RetriedAndAcked => "retried_and_acked",
        RecoveryOutcome::HeldNeedsReconciliation => "held_needs_reconciliation",
        RecoveryOutcome::DuplicateEffectObserved => "duplicate_effect_observed",
        RecoveryOutcome::FrozenRollback => "frozen_rollback",
    }
}

#[test]
fn seeded_scenario_suite_is_deterministic_and_non_empty() {
    let run1 = run_seeded_suite(MODEL_SEED);
    let run2 = run_seeded_suite(MODEL_SEED);

    assert!(run1.samples > 0, "sample count must be non-zero");
    assert_eq!(run1.fault_points_visited, FaultPoint::ALL.len());
    assert!(
        run1.dup_control_detected,
        "negative control duplicate MUST be observed inside seeded suite"
    );
    assert_eq!(
        run1, run2,
        "same seed must produce identical transition trace"
    );

    let steps_json = run1
        .steps
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(",");
    eprintln!(
        "{{\"model\":\"{}\",\"seed\":{},\"samples\":{},\"fault_points\":{},\"dup_control_detected\":{},\"digest\":\"{}\",\"steps\":[{}]}}",
        MODEL_VERSION,
        run1.seed,
        run1.samples,
        run1.fault_points_visited,
        run1.dup_control_detected,
        run1.digest,
        steps_json
    );
}
