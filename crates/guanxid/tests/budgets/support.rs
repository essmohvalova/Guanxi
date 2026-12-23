//! Shared fixtures for `#105` stage-1 budget accounting integration tests.

use std::collections::VecDeque;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guanxi_contract::policy::BudgetEnvelope;
use guanxid::storage::budgets::{
    account_balance, binding_usage_excluding_self, cancel_reservation, check_coverage,
    confirm_usage, ensure_budget_schema, mark_possible_send, reservation_status, reserve_budget,
    AccountKind, BudgetAccountBalance, BudgetAccountRef, BudgetCoverage, BudgetUsage, CancelProof,
    CancelReservationRequest, ConfirmUsageRequest, MarkPossibleSendRequest, OperationLookup,
    ReservationStatus, ReserveBudgetRequest, ReserveOutcome, TrustedActorBinding,
    TrustedAdmittedAction, TrustedBinding, TrustedBudgetContext, TrustedGrant, TrustedSource,
    TrustedTariff,
};
use guanxid::storage::{
    OpenMode, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile, StorageConfig,
    StorageError, StorageKey, StorageTx,
};

pub const NOW: u64 = 1_000_000;
pub const WINDOW_MS: u64 = 120_000;
pub const REQUEST_WALL_MS: u64 = 60_000;
pub const CRASH_HELPER_ENV: &str = "GUANXI_BUDGET_CRASH_HELPER";
const HELPER_DB_ENV: &str = "GUANXI_BUDGET_HELPER_DB";
const HELPER_RECEIVER_ENV: &str = "GUANXI_BUDGET_HELPER_RECEIVER";
const HELPER_PROFILE_ENV: &str = "GUANXI_BUDGET_HELPER_PROFILE";
const HELPER_OPERATION_ENV: &str = "GUANXI_BUDGET_HELPER_OPERATION";
const HELPER_TIMEOUT: Duration = Duration::from_secs(10);
const KEY_BYTES: [u8; 32] = [0x5a; 32];

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn for_tag(tag: &str) -> Self {
        let pid = std::process::id();
        let base = env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-budget-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temp dir {}: {err}", dir.display()),
            }
        }
        panic!("exhausted temp dir attempts for {tag}");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StaticResolver {
    path: PathBuf,
    key_bytes: [u8; 32],
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes(self.key_bytes)?,
        })
    }
}

pub struct TestProfile {
    store: Option<ProfileStorage>,
    path: PathBuf,
    profile_id: String,
    _temp: TempDirGuard,
}

impl TestProfile {
    pub fn create(profile_id: &str) -> Self {
        let temp = TempDirGuard::for_tag("budget");
        let path = temp.path().join("profile.db");
        let resolver = StaticResolver {
            path: path.clone(),
            key_bytes: KEY_BYTES,
        };
        let store = ProfileStorage::open(
            &resolver,
            ProfileId::new(profile_id).expect("valid profile id"),
            OpenMode::CreateNew,
            StorageConfig::default(),
        )
        .expect("create SQLCipher profile");
        assert!(!store.build_info().sqlcipher_version.trim().is_empty());
        Self {
            store: Some(store),
            path,
            profile_id: profile_id.to_owned(),
            _temp: temp,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn second_open_error(&self) -> StorageError {
        let resolver = StaticResolver {
            path: self.path.clone(),
            key_bytes: KEY_BYTES,
        };
        match ProfileStorage::open(
            &resolver,
            ProfileId::new(self.profile_id.clone()).expect("valid profile id"),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        ) {
            Ok(store) => {
                let _ = store.close();
                panic!("second profile handle must be rejected as already owned");
            }
            Err(err) => err,
        }
    }

    pub fn receiver(&self) -> SyntheticReceiver {
        SyntheticReceiver::for_dir(self._temp.path())
    }

    pub fn take_store(&mut self) -> ProfileStorage {
        self.store.take().expect("profile storage is open")
    }

    pub fn put_store(&mut self, store: ProfileStorage) {
        assert!(self.store.is_none(), "profile storage slot must be empty");
        self.store = Some(store);
    }

    pub fn close(&mut self) {
        if let Some(store) = self.store.take() {
            store.close().expect("close profile storage");
        }
    }

    pub fn reopen_existing(&mut self) {
        self.close();
        let resolver = StaticResolver {
            path: self.path.clone(),
            key_bytes: KEY_BYTES,
        };
        let store = ProfileStorage::open(
            &resolver,
            ProfileId::new(self.profile_id.clone()).expect("valid profile id"),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen SQLCipher profile");
        assert_eq!(store.build_info().actual_journal_mode, "wal");
        self.store = Some(store);
    }

    fn store_mut(&mut self) -> &mut ProfileStorage {
        self.store.as_mut().expect("profile storage is open")
    }

    pub fn tx<T, F>(&mut self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut StorageTx<'_>) -> Result<T, StorageError>,
    {
        self.store_mut().with_transaction(f)
    }

    pub fn ensure_schema(&mut self) -> Result<(), StorageError> {
        let profile_id = self.profile_id.clone();
        self.tx(|tx| ensure_budget_schema(tx, &profile_id))
    }

    pub fn reserve(
        &mut self,
        request: &ReserveBudgetRequest,
    ) -> Result<ReserveOutcome, StorageError> {
        self.tx(|tx| reserve_budget(tx, request))
    }

    pub fn mark_send(
        &mut self,
        request: &MarkPossibleSendRequest,
    ) -> Result<guanxid::storage::budgets::SendOutcome, StorageError> {
        self.tx(|tx| mark_possible_send(tx, request))
    }

    pub fn confirm(
        &mut self,
        request: &ConfirmUsageRequest,
    ) -> Result<guanxid::storage::budgets::ConfirmOutcome, StorageError> {
        self.tx(|tx| confirm_usage(tx, request))
    }

    pub fn cancel(
        &mut self,
        request: &CancelReservationRequest,
    ) -> Result<guanxid::storage::budgets::CancelOutcome, StorageError> {
        self.tx(|tx| cancel_reservation(tx, request))
    }

    pub fn status(&mut self, lookup: &OperationLookup) -> Option<ReservationStatus> {
        self.tx(|tx| reservation_status(tx, lookup))
            .expect("read reservation status")
    }

    pub fn binding_usage_excluding_self(
        &mut self,
        lookup: &OperationLookup,
        binding_id: &str,
    ) -> Result<BudgetUsage, StorageError> {
        self.tx(|tx| binding_usage_excluding_self(tx, lookup, binding_id))
    }

    pub fn check_coverage(
        &mut self,
        request: &MarkPossibleSendRequest,
    ) -> Result<BudgetCoverage, StorageError> {
        self.tx(|tx| check_coverage(tx, request))
    }

    pub fn balance(&mut self, kind: AccountKind, account_id: &str) -> Option<BudgetAccountBalance> {
        let profile_id = self.profile_id.clone();
        let account = BudgetAccountRef {
            kind,
            account_id: account_id.to_owned(),
        };
        self.tx(|tx| account_balance(tx, &profile_id, &account))
            .expect("read account balance")
    }
}

pub struct SyntheticReceiver {
    path: PathBuf,
}

impl SyntheticReceiver {
    pub fn for_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("synthetic-receiver-effects.log"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn apply(&self, effect_key: &str, amount_usd_micros: u64) -> bool {
        let existing = fs::read_to_string(&self.path).unwrap_or_default();
        let prefix = format!("{effect_key}=");
        if existing.lines().any(|line| line.starts_with(&prefix)) {
            return false;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .expect("open synthetic receiver log");
        writeln!(file, "{effect_key}={amount_usd_micros}").expect("write synthetic effect");
        true
    }

    pub fn effect_count(&self) -> usize {
        fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count()
    }

    pub fn amount_for(&self, effect_key: &str) -> Option<u64> {
        let prefix = format!("{effect_key}=");
        fs::read_to_string(&self.path)
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .and_then(|value| value.parse::<u64>().ok())
    }
}

pub fn hex_digest(tag: &str) -> String {
    let bytes = if tag.is_empty() { b"x" } else { tag.as_bytes() };
    let mut out = String::with_capacity(64);
    for index in 0..32 {
        let value = bytes[index % bytes.len()].wrapping_add(index as u8);
        out.push_str(&format!("{value:02x}"));
    }
    out
}

pub fn envelope(usd_micros: u64, tokens: u64, wall_time_ms: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd_micros,
        max_tokens: tokens,
        max_wall_time_ms: wall_time_ms,
        max_steps: steps,
    }
}

pub fn limit_envelope(usd_micros: u64, tokens: u64, steps: u32) -> BudgetEnvelope {
    envelope(usd_micros, tokens, WINDOW_MS, steps)
}

pub fn request_envelope(usd_micros: u64) -> BudgetEnvelope {
    envelope(usd_micros, 1_000, REQUEST_WALL_MS, 5)
}

pub fn usage(usd_micros: u64, tokens: u64, wall_time_ms: u64, steps: u64) -> BudgetUsage {
    BudgetUsage {
        usd_micros,
        tokens,
        wall_time_ms,
        steps,
    }
}

pub fn default_limit() -> BudgetEnvelope {
    limit_envelope(100_000, 10_000, 100)
}

pub fn source(
    source_id: &str,
    limit: BudgetEnvelope,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> TrustedSource {
    TrustedSource {
        source_id: source_id.to_owned(),
        limit,
        started_at_ms,
        expires_at_ms,
    }
}

pub fn default_source() -> TrustedSource {
    source("source-main", default_limit(), NOW, Some(NOW + WINDOW_MS))
}

pub fn grant(
    grant_id: &str,
    grant_version: u64,
    limit: BudgetEnvelope,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> TrustedGrant {
    TrustedGrant {
        grant_id: grant_id.to_owned(),
        grant_version,
        limit,
        started_at_ms,
        expires_at_ms,
    }
}

pub fn default_grant(grant_id: &str) -> TrustedGrant {
    grant(grant_id, 1, default_limit(), NOW, Some(NOW + WINDOW_MS))
}

pub fn binding(
    binding_id: &str,
    binding_version: u64,
    limit: BudgetEnvelope,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> TrustedBinding {
    TrustedBinding {
        binding_id: binding_id.to_owned(),
        binding_version,
        limit,
        verified_at_ms: started_at_ms,
        expires_at_ms,
        revoked: false,
    }
}

pub fn context_with(
    profile_id: &str,
    operation_key: &str,
    task_id: &str,
    source: TrustedSource,
    grants: Vec<TrustedGrant>,
    binding: Option<TrustedBinding>,
    max_price: BudgetEnvelope,
) -> TrustedBudgetContext {
    let tail = grants.last().expect("non-empty grant chain");
    TrustedBudgetContext {
        owner_id: "owner-1".to_owned(),
        profile_id: profile_id.to_owned(),
        authority_revision: 7,
        method: "tool.call".to_owned(),
        operation_key: operation_key.to_owned(),
        params_schema_version: 3,
        canonical_payload_sha256: hex_digest(&format!("payload:{operation_key}")),
        action: TrustedAdmittedAction {
            grant_id: tail.grant_id.clone(),
            grant_version: tail.grant_version,
            action_id: "action-main".to_owned(),
            action_sha256: hex_digest("action-main"),
            target_digest: hex_digest("target-main"),
            policy: "policy-allow-v1".to_owned(),
            chain_sha256: [0x41; 32],
            actor: TrustedActorBinding {
                owner_user_id: "owner-1".to_owned(),
                profile_id: profile_id.to_owned(),
                task_id: task_id.to_owned(),
                session_id: format!("session-{task_id}"),
                executor_id: "executor-main".to_owned(),
                executor_version: "1".to_owned(),
                artifact_sha256: hex_digest("artifact-main"),
            },
        },
        source,
        grants,
        binding,
        tariff: TrustedTariff {
            tariff_id: "tariff-main".to_owned(),
            tariff_version: 1,
            max_price,
        },
        revoked: false,
    }
}

pub fn simple_context(profile_id: &str, operation_key: &str) -> TrustedBudgetContext {
    context_with(
        profile_id,
        operation_key,
        "task-main",
        default_source(),
        vec![default_grant("grant-main")],
        None,
        request_envelope(100_000),
    )
}

pub fn child_context(
    profile_id: &str,
    operation_key: &str,
    child_id: &str,
    task_id: &str,
) -> TrustedBudgetContext {
    context_with(
        profile_id,
        operation_key,
        task_id,
        default_source(),
        vec![default_grant("grant-parent"), default_grant(child_id)],
        None,
        request_envelope(100_000),
    )
}

pub fn reserve_request(context: &TrustedBudgetContext, now_ms: u64) -> ReserveBudgetRequest {
    ReserveBudgetRequest {
        context: context.clone(),
        now_ms,
    }
}

pub fn send_request(context: &TrustedBudgetContext, now_ms: u64) -> MarkPossibleSendRequest {
    MarkPossibleSendRequest {
        context: context.clone(),
        now_ms,
    }
}

pub fn lookup(context: &TrustedBudgetContext) -> OperationLookup {
    OperationLookup {
        owner_id: context.owner_id.clone(),
        profile_id: context.profile_id.clone(),
        method: context.method.clone(),
        operation_key: context.operation_key.clone(),
    }
}

pub fn confirm_request(
    context: &TrustedBudgetContext,
    confirmation_id: &str,
    actual: BudgetUsage,
    now_ms: u64,
) -> ConfirmUsageRequest {
    ConfirmUsageRequest {
        owner_id: context.owner_id.clone(),
        profile_id: context.profile_id.clone(),
        method: context.method.clone(),
        operation_key: context.operation_key.clone(),
        confirmation_id: confirmation_id.to_owned(),
        actual,
        now_ms,
    }
}

pub fn cancel_request(
    context: &TrustedBudgetContext,
    proof: CancelProof,
    now_ms: u64,
) -> CancelReservationRequest {
    CancelReservationRequest {
        owner_id: context.owner_id.clone(),
        profile_id: context.profile_id.clone(),
        method: context.method.clone(),
        operation_key: context.operation_key.clone(),
        proof,
        now_ms,
    }
}

pub fn expect_reserved(outcome: ReserveOutcome) -> ReservationStatus {
    match outcome {
        ReserveOutcome::Reserved(status) => status,
        other => panic!("expected Reserved, got {other:?}"),
    }
}

pub fn expect_replay(outcome: ReserveOutcome) -> ReservationStatus {
    match outcome {
        ReserveOutcome::Replay(status) => status,
        other => panic!("expected Replay, got {other:?}"),
    }
}

pub fn reserve_and_send(profile: &mut TestProfile, context: &TrustedBudgetContext, now_ms: u64) {
    expect_reserved(
        profile
            .reserve(&reserve_request(context, now_ms))
            .expect("reserve"),
    );
    assert_eq!(
        profile
            .mark_send(&send_request(context, now_ms))
            .expect("mark possible send"),
        guanxid::storage::budgets::SendOutcome::Marked
    );
}

pub fn update_scope(context: &mut TrustedBudgetContext, operation_key: &str) {
    context.operation_key = operation_key.to_owned();
    context.canonical_payload_sha256 = hex_digest(&format!("payload:{operation_key}"));
}

pub fn race_reserve(
    profile: &mut TestProfile,
    contexts: &[TrustedBudgetContext],
    now_ms: u64,
) -> Vec<(usize, Result<ReserveOutcome, StorageError>)> {
    assert!(!contexts.is_empty(), "race requires at least one context");
    let shared = Arc::new(Mutex::new(profile.take_store()));
    let barrier = Arc::new(Barrier::new(contexts.len() + 1));
    let (tx, rx) = mpsc::channel::<(usize, Result<ReserveOutcome, StorageError>)>();
    let mut handles = Vec::with_capacity(contexts.len());
    for (index, context) in contexts.iter().cloned().enumerate() {
        let shared = Arc::clone(&shared);
        let barrier = Arc::clone(&barrier);
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let request = reserve_request(&context, now_ms);
            let result = {
                let mut storage = shared.lock().expect("single owner storage mutex");
                storage.with_transaction(|tx| reserve_budget(tx, &request))
            };
            let _ = tx.send((index, result));
        }));
    }
    barrier.wait();
    let mut results = Vec::with_capacity(contexts.len());
    for _ in 0..contexts.len() {
        results.push(
            rx.recv_timeout(Duration::from_secs(10))
                .expect("reservation worker timed out"),
        );
    }
    for handle in handles {
        handle.join().expect("reservation worker join");
    }
    drop(tx);
    let storage = Arc::try_unwrap(shared)
        .unwrap_or_else(|_| panic!("single shared storage owner"))
        .into_inner()
        .expect("storage mutex");
    profile.put_store(storage);
    results.sort_by_key(|(index, _)| *index);
    results
}

fn block_until_killed() -> Result<(), StorageError> {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    Err(StorageError::TransactionFailed(
        "helper terminated before commit".to_owned(),
    ))
}

pub fn run_crash_helper_if_requested() {
    let Ok(mode) = env::var(CRASH_HELPER_ENV) else {
        return;
    };
    let db_path = PathBuf::from(env::var(HELPER_DB_ENV).expect("helper db path"));
    let receiver_path = PathBuf::from(env::var(HELPER_RECEIVER_ENV).expect("helper receiver"));
    let profile_id = env::var(HELPER_PROFILE_ENV).expect("helper profile id");
    let operation_key = env::var(HELPER_OPERATION_ENV).expect("helper operation key");
    let resolver = StaticResolver {
        path: db_path,
        key_bytes: KEY_BYTES,
    };
    let mut store = ProfileStorage::open(
        &resolver,
        ProfileId::new(profile_id.clone()).expect("helper profile id"),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("helper open existing profile");
    let context = simple_context(&profile_id, &operation_key);
    let receiver = SyntheticReceiver {
        path: receiver_path,
    };

    match mode.as_str() {
        "abort_before_commit" => {
            let result = store.with_transaction(|tx| {
                let outcome = reserve_budget(tx, &reserve_request(&context, NOW))?;
                let _ = expect_reserved(outcome);
                println!("RESERVE_TX_READY");
                let _ = std::io::stdout().flush();
                block_until_killed()
            });
            assert!(result.is_err());
        }
        "abort_settlement_before_commit" => {
            assert!(receiver.apply(&operation_key, 60_000));
            let actual = usage(60_000, 1_000, 30_000, 5);
            let request = confirm_request(&context, "ack-crash-1", actual, NOW + 1_000);
            let result = store.with_transaction(|tx| {
                let outcome = confirm_usage(tx, &request)?;
                assert!(matches!(
                    outcome,
                    guanxid::storage::budgets::ConfirmOutcome::Settled(_)
                ));
                println!("SETTLE_TX_READY");
                let _ = std::io::stdout().flush();
                block_until_killed()
            });
            assert!(result.is_err());
        }
        other => panic!("unknown helper mode {other}"),
    }
    drop(store);
}

pub fn run_crash_helper(
    mode: &str,
    profile_path: &Path,
    receiver_path: &Path,
    profile_id: &str,
    operation_key: &str,
    expected_line: &str,
) {
    let exe = env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .args(["--exact", "crash_helper_entry", "--nocapture"])
        .env(CRASH_HELPER_ENV, mode)
        .env(HELPER_DB_ENV, profile_path)
        .env(HELPER_RECEIVER_ENV, receiver_path)
        .env(HELPER_PROFILE_ENV, profile_id)
        .env(HELPER_OPERATION_ENV, operation_key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn crash helper");
    let stdin_guard = child.stdin.take();
    let stdout = child.stdout.take().expect("child stdout piped");
    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(Err("helper stdout closed before readiness".to_owned()));
                    return;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        let _ = tx.send(Ok(trimmed.to_owned()));
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(format!("helper stdout read error: {err}")));
                    return;
                }
            }
        }
    });

    let deadline = Instant::now() + HELPER_TIMEOUT;
    let mut seen = VecDeque::new();
    let mut ready = false;
    while !ready {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(Ok(line)) if line.split_whitespace().any(|token| token == expected_line) => {
                ready = true;
            }
            Ok(Ok(line)) => {
                if seen.len() < 8 {
                    seen.push_back(line);
                }
            }
            Ok(Err(err)) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("crash helper failed before readiness: {err}; seen={seen:?}");
            }
            Err(_) => break,
        }
    }
    child.kill().expect("kill crash helper");
    let status = child.wait().expect("wait for killed crash helper");
    drop(stdin_guard);
    assert!(
        !status.success(),
        "crash helper must be killed while hung, not exit successfully"
    );
    assert!(
        ready,
        "crash helper timed out waiting for {expected_line:?}; seen={seen:?}"
    );
}
