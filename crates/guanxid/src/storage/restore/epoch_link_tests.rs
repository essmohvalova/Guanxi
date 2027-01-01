use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guanxi_contract::capability::InstallScope;
use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};

use crate::authorization::{
    sha256_bytes, stage_and_validate, standard_policy_bundle_candidate,
    standard_trusted_policy_config, to_lower_hex, CedarAuthorizer, FileRevocationPersistence,
    InMemoryAuditSink, OwnerContext, PolicyClock, PolicyStore, RevocationTarget, SecretKey,
};
use crate::storage::atomic::{
    begin_command, commit_command_usage, migrate as migrate_atomic, plan_command_usage,
    plan_outbox_event, set_authority_tx, write_command_receipt, write_outbox_event, AtomicLimits,
    CommandRequest, CommandStart, TrustedContext, ATOMIC_METHOD_APPEND_JOURNAL,
};
use crate::storage::budgets::{
    self, AccountKind, BudgetAccountRef, BudgetUsage, CancelOutcome, CancelProof,
    CancelReservationRequest, ConfirmOutcome, ConfirmUsageRequest, OperationLookup,
    ReservationState, TrustedSource, TrustedTariff,
};
use crate::storage::dispatch::integration::{
    budget_reservation_id, decode_action_sha256_hex, OwnedEventSpec, OwnedMarkRequest,
    OwnedOutcomeReport, RealDeliveryOutcome, RealDispatchService,
};
use crate::storage::dispatch::{
    action_fingerprint, advance_generation_tx, deliver_marked_attempt, inspect_attempt_state_tx,
    mark_attempt_tx, migrate_dispatch_tx, reconcile_no_effect_tx, record_outcome_tx,
    register_event_tx, settle_ack_tx, AbortDecision, AckDecision, AttemptDecision, AttemptFacts,
    AttemptView, CancelReservation, ConfirmedAck, CoverageOutcome, DispatchGuard, EpochDecision,
    EventSpec, FirstByteBarrier, FirstByteDelivery, MarkPossibleSend, MarkPossibleSendOutcome,
    MarkRequest, NoEffectReconciliation, OutcomeDecision, OutcomeReport, ReconcileDecision,
    RegistrationOutcome, RetryCoverageRequest, SendObservation, UsageConfirmation, Verification,
};
use crate::storage::finalgate::{
    self, validate_request_facts, DispatchTargetKind, ExpectedOperationFacts,
    FinalAdmissionRequest, OutboxRetryFacts, PreparedExecutorRequest, TrustedChannelFacts,
};
use crate::storage::grants::{
    self, GrantConstraints, PolicyBinding, RevocationKind, RevokeGrantRequest, RootGrantRequest,
    TrustedActorBinding, TrustedAuthority,
};
use crate::storage::trust::{
    self, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver, GrantDomainTrustBindingRequest,
    IndependentTrustFreshness, L4GrantConsent, TrustCommandEnvelope, TrustFreshness,
    TRUST_METHOD_GRANT, TRUST_METHOD_REVOKE, TRUST_METHOD_USE,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OpenMode, OperationKey, ProfileId, ProfileResolver,
    ProfileStorage, ProfileTxHandler, ProfileWriter, QueueError, ResolvedProfile, SourceId,
    SqlValue, StorageConfig, StorageError, StorageKey, StorageTx, SubmitOutcome, SynchronousMode,
    WorkClass, WorkSpec, WriterCommand, WriterConfig, WriterHandle,
};

use super::super::boot::{boot_begin_tx, confirm_boot_tx};
use super::super::lifecycle::{init_tx, prepare_tx, state_tx, switch_tx, switch_tx_with_build};
use super::super::schema::{self, JournalRow};
use super::super::service::{migrate_journal_tx, RESTORE_METHOD_SWITCH, RESTORE_OUTBOX_TOPIC};
use super::super::types::{
    ArtifactPart, BootPhase, BuildEnvelope, BuildKind, BuildManifest, DeclaredPermissions,
    DependencyVersion, PluginManifest, PreparedBuild, RestoreMode, SwitchRequest, TrustedBuildPin,
    TrustedChannel, TrustedRecoveryAuthority,
};
use super::super::verify::{canonical_artifact_bytes, canonical_envelope_sha256};
use super::{
    admit_with_epoch_in_tx, advance_dispatch_generation_checked_tx,
    sync_dispatch_generation_if_present_tx, verify_admission_epoch_tx, EpochCheckedDispatchGuard,
    ExpectedGeneration,
};

const T0: u64 = 1_766_500_000_000;
const HOUR_MS: u64 = 3_600_000;
const SCHEMA_VERSION: u32 = 3;
const INDEX_VERSION: u64 = 15;
const SAFE_ID: &str = "gen-builtin-safe";
const A_ID: &str = "gen-alpha-a";
const B_ID: &str = "gen-alpha-b";
const OWNER: &str = "owner-epoch-link";
const NODE_ID: &str = "node-local-1";
const ISSUER: &str = "epoch-link-issuer";
const KEY_ID: &str = "epoch-link-key-1";
const BINDING_V1: &str = "tofu-shop-v1";
const BINDING_V2: &str = "tofu-shop-v2";
const ROOT_GRANT_V1: &str = "grant-root-v1";
const ROOT_GRANT_V2: &str = "grant-root-v2";
const REVOKED_GRANT: &str = "grant-revoked-1";
const POST_ROLLBACK_METHOD: &str = "task.post_rollback_test";
const SQLCIPHER_KEY_BYTE: u8 = 0x4B;
const HMAC_KEY_BYTE: u8 = 0x6D;
const LIMIT_NS: u64 = 1_000_000_000;
const LIMIT: Duration = Duration::from_secs(1);
const PROBE_WAIT: Duration = Duration::from_millis(200);
const QMEAS_SAMPLES: usize = 20;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let path = base.join(format!("gx-ep-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Self { path },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temp dir: {err}"),
            }
        }
        panic!("exhausted temp dir names for {tag}");
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StaticResolver {
    path: PathBuf,
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes([SQLCIPHER_KEY_BYTE; 32])?,
        })
    }
}

struct MutableClock {
    now_ms: AtomicU64,
}

impl MutableClock {
    fn new(initial: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial),
        }
    }

    fn tick(&self, delta_ms: u64) -> u64 {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}

impl PolicyClock for MutableClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct HostTiming {
    tx_start: Instant,
    committed_at: Instant,
}

type HostTimingSlot = Arc<Mutex<Option<HostTiming>>>;

struct PendingHostCommit {
    op_key: OperationKey,
    slot: HostTimingSlot,
    tx_start: Instant,
}

type HostBoxFn = Box<
    dyn FnOnce(&mut StorageTx<'_>) -> Result<Box<dyn std::any::Any + Send>, StorageError> + Send,
>;

struct HostCmd {
    op_key: OperationKey,
    declared_bytes: usize,
    timing_slot: Option<HostTimingSlot>,
    func: HostBoxFn,
}

impl WriterCommand for HostCmd {
    fn payload_bytes(&self) -> usize {
        self.declared_bytes
    }
}

struct HostHandler {
    pending: Option<PendingHostCommit>,
}

impl ProfileTxHandler for HostHandler {
    type Command = HostCmd;
    type Output = Box<dyn std::any::Any + Send>;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: HostCmd,
    ) -> Result<Self::Output, StorageError> {
        let tx_start = Instant::now();
        let out = (cmd.func)(tx)?;
        if let Some(slot) = cmd.timing_slot {
            self.pending = Some(PendingHostCommit {
                op_key: cmd.op_key,
                slot,
                tx_start,
            });
        }
        Ok(out)
    }

    fn on_committed(&mut self, key: &OperationKey, _work_class: WorkClass) {
        let committed_at = Instant::now();
        if let Some(pending) = self.pending.take() {
            if &pending.op_key == key {
                *pending.slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(HostTiming {
                    tx_start: pending.tx_start,
                    committed_at,
                });
            } else {
                self.pending = Some(pending);
            }
        }
    }
}

struct SingleWriterHost {
    writer: ProfileWriter<HostCmd, Box<dyn std::any::Any + Send>>,
    handle: WriterHandle<HostCmd, Box<dyn std::any::Any + Send>>,
    profile_id: ProfileId,
}

impl SingleWriterHost {
    fn start(storage: ProfileStorage, gate: AdmissionGate) -> Self {
        let profile_id = storage.profile_id().clone();
        let writer = ProfileWriter::spawn(
            storage,
            HostHandler { pending: None },
            gate,
            WriterConfig::default(),
        )
        .expect("spawn single writer");
        let handle = writer.handle();
        Self {
            writer,
            handle,
            profile_id,
        }
    }

    fn run<T: Send + 'static, F>(
        &self,
        class: WorkClass,
        key: &str,
        func: F,
    ) -> Result<T, StorageError>
    where
        F: FnOnce(&mut StorageTx<'_>) -> Result<T, StorageError> + Send + 'static,
    {
        let (res, _) = submit_on_handle(
            &self.handle,
            &self.profile_id,
            class,
            key,
            WaitMode::Immediate,
            func,
        )
        .expect("single writer submit");
        res
    }

    fn shutdown(self) {
        self.writer
            .shutdown_drain()
            .expect("shutdown single writer");
    }
}

#[derive(Clone, Copy)]
struct TxDurations {
    queue: Duration,
    commit: Duration,
    full: Duration,
}

enum WaitMode<'a> {
    Immediate,
    Probe(&'a AtomicU64),
    Rollback,
}

fn submit_on_handle<T: Send + 'static, F>(
    handle: &WriterHandle<HostCmd, Box<dyn std::any::Any + Send>>,
    profile_id: &ProfileId,
    class: WorkClass,
    key: &str,
    mode: WaitMode<'_>,
    func: F,
) -> Result<(Result<T, StorageError>, Option<TxDurations>), QueueError>
where
    F: FnOnce(&mut StorageTx<'_>) -> Result<T, StorageError> + Send + 'static,
{
    let operation_key = op_key(key);
    let source_id = if class == WorkClass::Control {
        SourceId::trusted_core("epoch-link-core").expect("control source")
    } else {
        SourceId::peer("epoch-link-peer").expect("peer source")
    };
    let spec = WorkSpec {
        profile_id: profile_id.clone(),
        source_id,
        work_class: class,
        operation_key: operation_key.clone(),
        ordering_key: None,
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    };
    let t0 = Instant::now();
    let slot = Arc::new(Mutex::new(None));
    let cmd = HostCmd {
        op_key: operation_key,
        declared_bytes: 128,
        timing_slot: matches!(mode, WaitMode::Rollback).then(|| Arc::clone(&slot)),
        func: Box::new(move |tx| {
            let val = func(tx)?;
            Ok(Box::new(val) as Box<dyn std::any::Any + Send>)
        }),
    };
    let permit = match mode {
        WaitMode::Immediate => handle.try_reserve(spec, cmd.declared_bytes)?,
        WaitMode::Probe(_) => handle.reserve_wait(spec, cmd.declared_bytes, PROBE_WAIT)?,
        WaitMode::Rollback => handle.reserve_wait(spec, cmd.declared_bytes, LIMIT)?,
    };
    let t1 = Instant::now();
    let submitted = handle.submit_reserved(permit, cmd)?;
    let outcome = match mode {
        WaitMode::Rollback => submitted.wait_timeout(LIMIT.saturating_sub(t0.elapsed())),
        // A probe can queue behind the entire series. This watchdog bounds failure
        // cleanup only. A timeout is a test failure, never an epoch refusal.
        WaitMode::Probe(admitted) => {
            admitted.fetch_add(1, Ordering::SeqCst);
            submitted.wait_timeout(LIMIT * (QMEAS_SAMPLES as u32 + 1))
        }
        WaitMode::Immediate => submitted.wait(),
    };
    let t_done = Instant::now();
    let timings = slot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .map(|tt| TxDurations {
            queue: tt.tx_start.saturating_duration_since(t1),
            commit: tt.committed_at.saturating_duration_since(tt.tx_start),
            full: t_done.saturating_duration_since(t0),
        });
    match outcome {
        SubmitOutcome::Committed { value, .. } => {
            let typed = *value.downcast::<T>().expect("exact output type");
            Ok((Ok(typed), timings))
        }
        SubmitOutcome::RolledBackBeforeCommit { error, .. } => Ok((Err(error), timings)),
        SubmitOutcome::RejectedPreAdmission(err) => Err(err),
        SubmitOutcome::CancelledBeforeStart { reason, .. } => {
            eprintln!("{class:?} cancelled before start ({reason:?})");
            Ok((
                Err(StorageError::TransactionFailed(format!(
                    "cancelled:{reason:?}"
                ))),
                timings,
            ))
        }
        SubmitOutcome::UncertainOutcome { reason, .. } => {
            eprintln!("{class:?} uncertain outcome ({reason:?})");
            Ok((
                Err(StorageError::TransactionFailed(format!(
                    "uncertain:{reason:?}"
                ))),
                timings,
            ))
        }
    }
}

fn op_key(raw: &str) -> OperationKey {
    OperationKey::new(raw).expect("valid operation key")
}

fn sha_tag(tag: &str) -> String {
    to_lower_hex(&sha256_bytes(tag.as_bytes()))
}

fn hex_64(prefix: &str) -> String {
    let mut out = String::with_capacity(64);
    out.push_str(prefix);
    out.extend(std::iter::repeat_n('0', 64 - prefix.len()));
    out
}

fn budget(usd: u64, tokens: u64, wall_ms: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd,
        max_tokens: tokens,
        max_wall_time_ms: wall_ms,
        max_steps: steps,
    }
}

fn owner_ctx(profile: &str) -> OwnerContext {
    OwnerContext {
        user_id: OWNER.to_owned(),
        profile_id: profile.to_owned(),
        project_id: None,
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
    }
}

fn actor_binding(profile: &str) -> TrustedActorBinding {
    TrustedActorBinding {
        owner_user_id: OWNER.to_owned(),
        profile_id: profile.to_owned(),
        project_id: None,
        session_id: "sess-1".to_owned(),
        task_id: "task-1".to_owned(),
        node_id: NODE_ID.to_owned(),
        area_id: "area-1".to_owned(),
        recipient_id: "exec-local".to_owned(),
        executor_id: "exec-local".to_owned(),
        executor_version: "1.0.0".to_owned(),
        artifact_sha256: sha_tag("artifact-1"),
    }
}

fn make_deps(extra: Option<(&str, &str, &str)>) -> BTreeMap<String, DependencyVersion> {
    let mut deps = BTreeMap::new();
    deps.insert(
        "contract_ts".to_owned(),
        DependencyVersion {
            version: "0.9.0".to_owned(),
            lock_sha256: hex_64("33"),
        },
    );
    if let Some((k, v, p)) = extra {
        deps.insert(
            k.to_owned(),
            DependencyVersion {
                version: v.to_owned(),
                lock_sha256: hex_64(p),
            },
        );
    }
    deps
}

fn build_prepared(
    generation_id: &str,
    build_kind: BuildKind,
    digest_prefix: &str,
    built_at_ms: i64,
    build_metadata_version: u64,
    manifest: BuildManifest,
) -> PreparedBuild {
    let envelope = BuildEnvelope {
        generation_id: generation_id.to_owned(),
        build_kind,
        built_at_ms,
        contract_version: guanxi_contract::CONTRACT_VERSION.to_owned(),
        db_schema_min: 1,
        db_schema_max: SCHEMA_VERSION,
        build_metadata_version,
        manifest,
    };
    let mut artifacts = BTreeMap::new();
    for part in ArtifactPart::ALL {
        artifacts.insert(
            part,
            canonical_artifact_bytes(part, &envelope.manifest).expect("canonical artifact"),
        );
    }
    PreparedBuild {
        digest_sha256: hex_64(digest_prefix),
        envelope,
        artifacts,
    }
}

fn safe_build() -> PreparedBuild {
    build_prepared(
        SAFE_ID,
        BuildKind::BuiltinSafe,
        "c3",
        1_766_313_600_000,
        1,
        BuildManifest {
            theme: serde_json::json!({"id": "safe"}),
            layout: serde_json::json!({"panels": ["recovery"]}),
            ui_components: vec!["structured_panel.key_value".to_owned()],
            features: vec!["offline_verify".to_owned()],
            plugins: Vec::new(),
            dependency_versions: make_deps(None),
            settings: serde_json::json!({"density": "compact"}),
        },
    )
}

fn build_a() -> PreparedBuild {
    build_prepared(
        A_ID,
        BuildKind::UserBuild,
        "a1",
        1_766_400_000_000,
        11,
        BuildManifest {
            theme: serde_json::json!({"id": "paper-a"}),
            layout: serde_json::json!({"panels": ["tasks", "journal"]}),
            ui_components: vec!["structured_panel.card".to_owned()],
            features: vec!["timeline".to_owned()],
            plugins: vec![PluginManifest {
                plugin_id: "plug.notes".to_owned(),
                version: "1.0.0".to_owned(),
                sha256: hex_64("11"),
                declared_permissions: DeclaredPermissions {
                    permissions: vec!["notes.read".to_owned()],
                    egress_zone: EgressZone::ZeroEgress,
                },
                scope: InstallScope::UserPlugin,
            }],
            dependency_versions: make_deps(None),
            settings: serde_json::json!({"density": "compact"}),
        },
    )
}

fn build_b() -> PreparedBuild {
    build_prepared(
        B_ID,
        BuildKind::UserBuild,
        "b2",
        1_766_486_400_000,
        12,
        BuildManifest {
            theme: serde_json::json!({"id": "contrast-b"}),
            layout: serde_json::json!({"panels": ["canvas", "tasks"]}),
            ui_components: vec!["structured_panel.form".to_owned()],
            features: vec!["canvas".to_owned()],
            plugins: vec![PluginManifest {
                plugin_id: "plug.canvas".to_owned(),
                version: "2.0.0".to_owned(),
                sha256: hex_64("22"),
                declared_permissions: DeclaredPermissions {
                    permissions: vec!["canvas.render".to_owned()],
                    egress_zone: EgressZone::ZeroEgress,
                },
                scope: InstallScope::UserPlugin,
            }],
            dependency_versions: make_deps(Some(("canvas_runtime", "2.1.0", "55"))),
            settings: serde_json::json!({"density": "comfortable"}),
        },
    )
}

fn make_authority(
    profile_id: &str,
    builds: &[&PreparedBuild],
    index_version: u64,
) -> TrustedRecoveryAuthority {
    let pins = builds
        .iter()
        .map(|b| {
            TrustedBuildPin::new(
                profile_id,
                b.envelope.generation_id.as_str(),
                b.digest_sha256.as_str(),
                canonical_envelope_sha256(&b.envelope).expect("envelope sha"),
                b.envelope.build_metadata_version,
            )
            .expect("pin")
        })
        .collect();
    TrustedRecoveryAuthority::new(
        index_version,
        pins,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .expect("authority")
}

fn open_db(path: &Path, profile_id: &ProfileId, mode: OpenMode) -> ProfileStorage {
    ProfileStorage::open(
        &StaticResolver {
            path: path.to_path_buf(),
        },
        profile_id.clone(),
        mode,
        StorageConfig {
            synchronous: SynchronousMode::Full,
            schema_version: SCHEMA_VERSION,
            ..StorageConfig::default()
        },
    )
    .expect("open sqlcipher db")
}

fn publish_policy(
    store: &PolicyStore,
    secret: &SecretKey,
    version: &str,
    seq: u64,
    now_ms: u64,
) -> PolicyBinding {
    let cfg = standard_trusted_policy_config(ISSUER, KEY_ID, secret.clone(), now_ms, 24 * HOUR_MS);
    let candidate = standard_policy_bundle_candidate(
        version,
        seq,
        ISSUER,
        KEY_ID,
        secret,
        now_ms.saturating_sub(1_000),
        now_ms.saturating_add(2 * HOUR_MS),
    );
    let validated = stage_and_validate(&cfg, candidate).expect("stage bundle");
    let gen = store.publish(validated, now_ms).expect("publish bundle");
    PolicyBinding {
        generation: gen.generation,
        bundle_sha256: gen.bundle_sha256.clone(),
    }
}

fn open_policy_store(path: PathBuf) -> (Arc<PolicyStore>, SecretKey, PolicyBinding) {
    let secret = SecretKey::new(vec![0x39; 32]).expect("secret");
    let persistence = FileRevocationPersistence::new(path, false);
    let (store, err) = PolicyStore::open(Arc::new(persistence));
    assert!(err.is_ok(), "open policy store: {err:?}");
    let policy = publish_policy(&store, &secret, "v1", 1, T0);
    (Arc::new(store), secret, policy)
}

struct SeedBindingSpec<'a> {
    binding_id: &'a str,
    grant_op_key: &'a str,
    approval_id: &'a str,
    policy: &'a PolicyBinding,
    now_ms: u64,
}

fn seed_binding(
    tx: &mut StorageTx<'_>,
    profile_id: &ProfileId,
    hmac_key: &DestinationTrustHmacKey,
    spec: SeedBindingSpec<'_>,
) -> (u64, u64) {
    let owner = owner_ctx(profile_id.as_str());
    let trust_ctx = TrustedContext::new(OWNER, profile_id.clone(), 1).expect("ctx");
    let binding = DomainTrustBinding {
        binding_id: spec.binding_id.to_owned(),
        origin: "https://shop.example.com".to_owned(),
        peer_scope: PeerTrustScope::OwnerLocalOnly,
        allowed_classes: vec![DataSensitivityClass::PersonalPii],
        allowed_methods: vec!["GET".to_owned()],
        path_prefixes: vec!["/reports".to_owned()],
        max_budget: Some(budget(50, 500, 60_000, 50)),
        approved_by: "touch_id".to_owned(),
        verified_at_ms: spec.now_ms,
        expires_at_ms: Some(spec.now_ms + HOUR_MS),
        policy_sha256: Some(spec.policy.bundle_sha256.clone()),
        revoked: false,
    };
    let consent = L4GrantConsent::synthetic_for_test(
        OWNER,
        profile_id.as_str(),
        1,
        &binding,
        spec.approval_id,
        spec.now_ms,
    )
    .expect("consent");
    let key = op_key(spec.grant_op_key);
    let env = TrustCommandEnvelope {
        ctx: &trust_ctx,
        owner: &owner,
        profile_id,
        operation_key: &key,
        params_schema_version: 1,
    };
    let granted = trust::grant_domain_binding(
        tx,
        &env,
        hmac_key,
        &GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding,
        },
        &consent,
        spec.now_ms,
    )
    .expect("grant domain binding");
    (granted.version, granted.row_sequence)
}

fn seed_root_grant(
    tx: &mut StorageTx<'_>,
    profile_id: &ProfileId,
    authorizer: &Arc<CedarAuthorizer>,
    grant_id: &str,
    policy: &PolicyBinding,
    now_ms: u64,
) {
    let authority = TrustedAuthority::bind(profile_id.as_str()).expect("authority");
    grants::mint_root_grant(
        tx,
        authorizer,
        &authority,
        &RootGrantRequest {
            grant_id: grant_id.to_owned(),
            binding: actor_binding(profile_id.as_str()),
            max_trust: TrustLevel::L4,
            allowed_paths: Vec::new(),
            budget: budget(500, 5_000, 120_000, 500),
            expires_at_ms: Some(now_ms + HOUR_MS),
            constraints: GrantConstraints {
                allowed_actions: vec![ActionClass::ExternalWrite],
                allowed_egress: vec![EgressZone::AllowlistedExternal],
                inherited_taint: TaintLevel::CleanUserIntent,
                owner_local_only: true,
                allow_sensitive_transfer: false,
                can_delegate: true,
            },
        },
        policy,
        now_ms,
    )
    .expect("mint root grant");
}

fn freshness_for(
    profile_id: &ProfileId,
    binding_id: &str,
    version: u64,
    row_seq: u64,
) -> TrustFreshness {
    TrustFreshness::Independent(
        IndependentTrustFreshness::from_independent_source(
            OWNER,
            profile_id.as_str(),
            binding_id,
            version,
            row_seq,
            false,
            None,
        )
        .expect("freshness"),
    )
}

fn admission_request(
    profile_id: &ProfileId,
    grant_id: &str,
    binding_id: &str,
    binding_version: u64,
    policy: &PolicyBinding,
    request_op_key: &str,
) -> FinalAdmissionRequest {
    let req_budget = budget(2, 10, 1_000, 1);
    let intent = "read:Reports".to_owned();
    let body_sha = sha_tag("body-1");
    FinalAdmissionRequest {
        channel: TrustedChannelFacts {
            owner: owner_ctx(profile_id.as_str()),
            profile_id: profile_id.clone(),
            node_id: NODE_ID.to_owned(),
            actor: actor_binding(profile_id.as_str()),
        },
        prepared: PreparedExecutorRequest {
            origin: "https://shop.example.com".to_owned(),
            method: "GET".to_owned(),
            path: "/reports".to_owned(),
            operation_intent: intent.clone(),
            body_sha256: body_sha.clone(),
            target_kind: DispatchTargetKind::DomainHttp,
            vault_refs: Vec::new(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            input_field_hint: None,
            input_text_preview: None,
        },
        expected: ExpectedOperationFacts {
            origin: "https://shop.example.com".to_owned(),
            method: "GET".to_owned(),
            path: "/reports".to_owned(),
            operation_intent: intent,
            body_sha256: body_sha,
            sensitivity_class: Some(DataSensitivityClass::PersonalPii),
            taint_level: Some(TaintLevel::CleanUserIntent),
            taint_fact_present: true,
            web_tainted: false,
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            target_kind: DispatchTargetKind::DomainHttp,
            required_trust: TrustLevel::L3,
            egress_zone: EgressZone::AllowlistedExternal,
        },
        action_id: "act-reports-1".to_owned(),
        grant_id: grant_id.to_owned(),
        expected_grant_version: 1,
        binding_id: binding_id.to_owned(),
        expected_binding_version: binding_version,
        expected_policy: policy.clone(),
        authority_revision: 1,
        operation_key: op_key(request_op_key),
        source: TrustedSource {
            source_id: "src-main".to_owned(),
            limit: budget(500, 5_000, 120_000, 500),
            started_at_ms: T0,
            expires_at_ms: Some(T0 + HOUR_MS),
        },
        tariff: TrustedTariff {
            tariff_id: "tariff-1".to_owned(),
            tariff_version: 1,
            max_price: req_budget,
        },
        request_budget: req_budget,
        retry: None,
        preflight: None,
        deadline_ms: T0 + 30_000,
    }
}

fn expect_restore_code<T: std::fmt::Debug>(res: Result<T, StorageError>, code: &str) {
    let expected = format!("restore:{code}");
    match res {
        Err(StorageError::TransactionFailed(msg)) if msg == expected => {}
        other => panic!("expected {expected}, got {other:?}"),
    }
}

struct SwitchSpec<'a> {
    switch_op_key: &'a str,
    expected_gen: &'a str,
    expected_epoch: u64,
    target_gen: &'a str,
    now_ms: u64,
}

fn do_switch_with_journal_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
    spec: SwitchSpec<'_>,
) -> Result<(String, u64), StorageError> {
    let ctx = TrustedContext::new(channel.actor_user_id(), channel.profile_id().clone(), 1)
        .expect("trusted ctx");
    let canonical_payload = serde_json::json!({
        "expected_epoch": spec.expected_epoch,
        "expected_generation_id": spec.expected_gen,
        "target_generation_id": spec.target_gen,
    })
    .to_string();
    let op = op_key(spec.switch_op_key);
    let req = CommandRequest {
        ctx: &ctx,
        method: RESTORE_METHOD_SWITCH,
        operation_key: &op,
        params_schema_version: 1,
        canonical_payload: canonical_payload.as_bytes(),
    };
    let meta = match begin_command(tx, &req)? {
        CommandStart::Fresh(meta) => meta,
        CommandStart::Replay(_) => panic!("unexpected switch replay for {}", spec.switch_op_key),
    };
    let (switched, digest, env_digest) = switch_tx_with_build(
        tx,
        channel,
        root,
        &SwitchRequest {
            expected_generation_id: spec.expected_gen.to_owned(),
            expected_epoch: spec.expected_epoch,
            target_generation_id: spec.target_gen.to_owned(),
        },
        authority,
    )?;
    sync_dispatch_generation_if_present_tx(tx, &ctx, spec.now_ms)?;
    let journal_seq = schema::next_journal_seq(tx)?;
    let payload = serde_json::json!({
        "profile_id": switched.profile_id,
        "previous_generation_id": spec.expected_gen,
        "previous_epoch": spec.expected_epoch,
        "active_generation_id": switched.active_generation_id,
        "generation_epoch": switched.generation_epoch,
        "journal_seq": journal_seq,
    })
    .to_string();
    let event = plan_outbox_event(&meta, RESTORE_OUTBOX_TOPIC, &payload)?;
    let result_json = serde_json::json!({
        "active_generation_id": switched.active_generation_id,
        "generation_epoch": switched.generation_epoch,
        "outbox_event_id": event.event_id,
    })
    .to_string();
    let cost = canonical_payload.len() + result_json.len() + event.payload_json.len();
    let usage = plan_command_usage(&meta, cost)?;
    schema::insert_journal_row(
        tx,
        &JournalRow {
            journal_seq,
            profile_id: &switched.profile_id,
            owner_user_id: &switched.owner_user_id,
            operation_key: op.as_str(),
            previous_generation_id: spec.expected_gen,
            previous_epoch: spec.expected_epoch,
            target_generation_id: &switched.active_generation_id,
            new_epoch: switched.generation_epoch,
            target_digest_sha256: &digest,
            target_envelope_sha256: &env_digest,
            index_metadata_version: switched.index_metadata_version,
            authority_revision: 1,
            outbox_event_id: &event.event_id,
        },
    )?;
    write_command_receipt(tx, &req, &result_json, Some(&event.event_id))?;
    write_outbox_event(tx, &ctx, &event)?;
    commit_command_usage(tx, &meta, &usage, Some(&event))?;
    Ok((switched.active_generation_id, switched.generation_epoch))
}

fn do_boot_and_confirm_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> (String, u64) {
    let decision = boot_begin_tx(tx, channel, root, authority).expect("boot begin");
    assert!(!decision.admission_open);
    let gen_id = decision
        .generation
        .as_ref()
        .expect("boot generation")
        .generation_id()
        .to_owned();
    let confirmed = confirm_boot_tx(
        tx,
        channel,
        root,
        &gen_id,
        decision.attempt_epoch,
        decision.attempt_sequence,
        authority,
    )
    .expect("confirm boot");
    assert!(confirmed.admission_open);
    assert_eq!(confirmed.boot_phase, BootPhase::Confirmed);
    (confirmed.active_generation_id, confirmed.generation_epoch)
}

fn seed_atomic_outbox_event_tx(
    tx: &mut StorageTx<'_>,
    profile_id: &ProfileId,
    method: &str,
    operation_key: &str,
    topic: &str,
) -> String {
    let ctx = TrustedContext::new(OWNER, profile_id.clone(), 1).expect("ctx");
    let op = op_key(operation_key);
    let payload = serde_json::json!({ "op": operation_key }).to_string();
    let req = CommandRequest {
        ctx: &ctx,
        method,
        operation_key: &op,
        params_schema_version: 1,
        canonical_payload: payload.as_bytes(),
    };
    let meta = match begin_command(tx, &req).expect("begin atomic event") {
        CommandStart::Fresh(meta) => meta,
        CommandStart::Replay(_) => panic!("unexpected replay for {operation_key}"),
    };
    let event = plan_outbox_event(&meta, topic, &payload).expect("plan outbox event");
    let result_json = serde_json::json!({ "ok": true, "event_id": event.event_id }).to_string();
    let usage = plan_command_usage(
        &meta,
        payload.len() + result_json.len() + event.payload_json.len(),
    )
    .expect("plan usage");
    let spent = tx
        .execute(
            "UPDATE atomic_budget SET remaining_units = remaining_units - 1
             WHERE singleton_id = 1 AND remaining_units >= 1;",
            &[],
        )
        .expect("spend atomic budget");
    assert_eq!(spent, 1);
    write_command_receipt(tx, &req, &result_json, Some(&event.event_id)).expect("write receipt");
    write_outbox_event(tx, &ctx, &event).expect("write outbox");
    commit_command_usage(tx, &meta, &usage, Some(&event)).expect("commit usage");
    event.event_id
}

struct SetupBundle {
    dir: TempDir,
    db_path: PathBuf,
    profile_id: ProfileId,
    channel: TrustedChannel,
    safe: PreparedBuild,
    a: PreparedBuild,
    b: PreparedBuild,
    authority: TrustedRecoveryAuthority,
    hmac_key: Arc<DestinationTrustHmacKey>,
    policy_path: PathBuf,
    policy_store: Arc<PolicyStore>,
    policy_secret: SecretKey,
    policy_v1: PolicyBinding,
    authorizer: Arc<CedarAuthorizer>,
    clock: Arc<MutableClock>,
    gate: AdmissionGate,
}

fn setup_full_profile(tag: &str, with_dispatch: bool) -> (SetupBundle, SingleWriterHost, u64, u64) {
    let dir = TempDir::new(tag);
    let db_path = dir.join("profile.db");
    let profile_id = ProfileId::new(format!("prof-{tag}-{}", std::process::id())).expect("pid");
    let channel = TrustedChannel::new(profile_id.clone(), OWNER).expect("channel");
    let safe = safe_build();
    let a = build_a();
    let b = build_b();
    let authority = make_authority(profile_id.as_str(), &[&safe, &a, &b], INDEX_VERSION);
    let hmac_key =
        Arc::new(DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).expect("hmac key"));
    let policy_path = dir.join("cedar-revocations.json");
    let (policy_store, policy_secret, policy_v1) = open_policy_store(policy_path.clone());
    let authorizer = Arc::new(CedarAuthorizer::new(
        Arc::clone(&policy_store),
        Arc::new(InMemoryAuditSink::new(64)),
    ));
    let clock = Arc::new(MutableClock::new(T0));
    let gate = AdmissionGate::new();

    let mut storage = open_db(&db_path, &profile_id, OpenMode::CreateNew);
    migrate_atomic(&mut storage, AtomicLimits::default()).expect("migrate atomic");
    let (b_ver, b_seq) = storage
        .with_transaction(|tx| {
            init_tx(tx, &channel, dir.path(), &safe, &authority)?;
            migrate_journal_tx(tx, &channel)?;
            prepare_tx(tx, &channel, dir.path(), &a, &authority)?;
            prepare_tx(tx, &channel, dir.path(), &b, &authority)?;
            for method in [
                RESTORE_METHOD_SWITCH,
                TRUST_METHOD_GRANT,
                TRUST_METHOD_REVOKE,
                TRUST_METHOD_USE,
                ATOMIC_METHOD_APPEND_JOURNAL,
                POST_ROLLBACK_METHOD,
            ] {
                set_authority_tx(tx, OWNER, &profile_id, method, 1, false)?;
            }
            trust::migrate_domain_trust_bindings(tx)?;
            grants::ensure_grant_schema(tx)?;
            budgets::ensure_budget_schema(tx, profile_id.as_str())?;
            if with_dispatch {
                migrate_dispatch_tx(tx)?;
            }
            tx.execute(
                "CREATE TABLE synthetic_emergency_block (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
                    blocked INTEGER NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_emergency_block (singleton_id, blocked) VALUES (1, 0);",
                &[],
            )?;
            let (b_ver, b_seq) = seed_binding(
                tx,
                &profile_id,
                &hmac_key,
                SeedBindingSpec {
                    binding_id: BINDING_V1,
                    grant_op_key: "opk-grant-bind-v1-0001",
                    approval_id: "l4-appr-v1",
                    policy: &policy_v1,
                    now_ms: T0,
                },
            );
            seed_root_grant(tx, &profile_id, &authorizer, ROOT_GRANT_V1, &policy_v1, T0);
            Ok((b_ver, b_seq))
        })
        .expect("seed profile");

    let host = SingleWriterHost::start(storage, gate.clone());
    let bundle = SetupBundle {
        dir,
        db_path,
        profile_id,
        channel,
        safe,
        a,
        b,
        authority,
        hmac_key,
        policy_path,
        policy_store,
        policy_secret,
        policy_v1,
        authorizer,
        clock,
        gate,
    };
    (bundle, host, b_ver, b_seq)
}

type PendingAdmissionMap = Arc<Mutex<HashMap<String, (FinalAdmissionRequest, u64, u64)>>>;

#[derive(Clone)]
struct FinalGateDispatchInner {
    requests: PendingAdmissionMap,
    policy_store: Arc<PolicyStore>,
    authorizer: Arc<CedarAuthorizer>,
    gate: AdmissionGate,
    clock: Arc<MutableClock>,
    hmac_key: Arc<DestinationTrustHmacKey>,
    mark_calls: Arc<AtomicUsize>,
}

impl DispatchGuard for FinalGateDispatchInner {
    fn verify_attempt(
        &mut self,
        _tx: &mut StorageTx<'_>,
        _facts: &AttemptFacts<'_>,
    ) -> Result<Verification, StorageError> {
        Ok(Verification::Verified)
    }

    fn mark_possible_send(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &MarkPossibleSend<'_>,
    ) -> Result<MarkPossibleSendOutcome, StorageError> {
        let Some((admission_req, b_ver, b_seq)) = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(request.operation_key)
            .cloned()
        else {
            return Ok(MarkPossibleSendOutcome::Denied("missing_admission_req"));
        };
        let freshness = freshness_for(
            &admission_req.channel.profile_id,
            &admission_req.binding_id,
            b_ver,
            b_seq,
        );
        let _committed = finalgate::admit_in_tx(
            tx,
            &self.policy_store,
            &self.authorizer,
            &self.gate,
            self.clock.as_ref(),
            &self.hmac_key,
            &admission_req,
            freshness,
            None,
            None,
        )?;
        self.mark_calls.fetch_add(1, Ordering::SeqCst);
        Ok(MarkPossibleSendOutcome::Marked {
            reservation_id: format!("rsv:{}", request.event_id),
            reservation_units: request.reserve_units,
        })
    }

    fn check_coverage(
        &mut self,
        _tx: &mut StorageTx<'_>,
        _request: &RetryCoverageRequest<'_>,
    ) -> Result<CoverageOutcome, StorageError> {
        Ok(CoverageOutcome::NotCovered("coverage_missing"))
    }

    fn confirm_usage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &UsageConfirmation<'_>,
    ) -> Result<(), StorageError> {
        let actual_usd = u64::try_from(request.actual_units).expect("non-negative actual");
        match budgets::confirm_usage(
            tx,
            &ConfirmUsageRequest {
                owner_id: request.owner_id.to_owned(),
                profile_id: request.profile_id.to_owned(),
                method: TRUST_METHOD_USE.to_owned(),
                operation_key: request.operation_key.to_owned(),
                confirmation_id: request.confirmation_id.to_owned(),
                actual: BudgetUsage {
                    usd_micros: actual_usd,
                    tokens: 10,
                    wall_time_ms: 100,
                    steps: 1,
                },
                now_ms: request.now_ms,
            },
        )? {
            ConfirmOutcome::Settled(_) | ConfirmOutcome::AlreadySettled(_) => Ok(()),
            ConfirmOutcome::Disputed(_) => Err(StorageError::TransactionFailed(
                "unexpected_budget_dispute".to_owned(),
            )),
        }
    }

    fn cancel_reservation(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &CancelReservation<'_>,
    ) -> Result<(), StorageError> {
        let evidence_id = format!("reconcile-{}", request.reservation_id.replace(':', "-"));
        match budgets::cancel_reservation(
            tx,
            &CancelReservationRequest {
                owner_id: request.owner_id.to_owned(),
                profile_id: request.profile_id.to_owned(),
                method: TRUST_METHOD_USE.to_owned(),
                operation_key: request.operation_key.to_owned(),
                proof: CancelProof::ReconciledNoEffect { evidence_id },
                now_ms: request.now_ms,
            },
        )? {
            CancelOutcome::Released(_) | CancelOutcome::AlreadyReleased(_) => Ok(()),
            other => Err(StorageError::TransactionFailed(format!(
                "unexpected_cancel:{other:?}"
            ))),
        }
    }
}

struct AllowBarrier;

impl FirstByteBarrier for AllowBarrier {
    fn allow_first_byte(&mut self, _view: &AttemptView<'_>) -> Result<(), &'static str> {
        Ok(())
    }
}

#[test]
fn abba_rejects_old_epoch_consent_preserves_revocation_block_and_cedar_across_reopen() {
    let (bundle, host, b1_ver, b1_seq) = setup_full_profile("h1-abba", false);
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();

    // Switch SAFE(1) -> A(2) and confirm boot on first A.
    let now = bundle.clock.tick(10);
    let (gen_a1, ep_a1) = host
        .run(WorkClass::Control, "opk-h1-sw-a1-00001", move |tx| {
            let switched = do_switch_with_journal_tx(
                tx,
                &ch,
                &root,
                &auth,
                SwitchSpec {
                    switch_op_key: "opk-h1-sw-a1-00001",
                    expected_gen: SAFE_ID,
                    expected_epoch: 1,
                    target_gen: A_ID,
                    now_ms: now,
                },
            )?;
            Ok((switched, do_boot_and_confirm_tx(tx, &ch, &root, &auth)))
        })
        .expect("SAFE -> A(2)")
        .1;
    assert_eq!((gen_a1.as_str(), ep_a1), (A_ID, 2));

    // Baseline admission on first A(2) succeeds once.
    let req_first = admission_request(
        &bundle.profile_id,
        ROOT_GRANT_V1,
        BINDING_V1,
        b1_ver,
        &bundle.policy_v1,
        "opk-h1-allow-a2-001",
    );
    let f1 = freshness_for(&bundle.profile_id, BINDING_V1, b1_ver, b1_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let pid_chk = bundle.profile_id.clone();
    host.run(WorkClass::NewCommand, "opk-h1-allow-a2-001", move |tx| {
        let _ = admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &req_first,
            f1,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 2,
            },
        )?;
        let status = budgets::reservation_status(
            tx,
            &OperationLookup {
                owner_id: OWNER.to_owned(),
                profile_id: pid_chk.as_str().to_owned(),
                method: TRUST_METHOD_USE.to_owned(),
                operation_key: "opk-h1-allow-a2-001".to_owned(),
            },
        )?;
        assert_eq!(
            status.expect("a2 reserve").state,
            ReservationState::PossibleSend
        );
        Ok(())
    })
    .expect("first A(2) admitted");

    // Advance live Cedar policy to v2 and issue active grants before revoking them.
    let policy_v2_now = bundle.clock.tick(10);
    let policy_v2 = publish_policy(
        &bundle.policy_store,
        &bundle.policy_secret,
        "v2",
        2,
        policy_v2_now,
    );
    let pid = bundle.profile_id.clone();
    let az = Arc::clone(&bundle.authorizer);
    let hk = Arc::clone(&bundle.hmac_key);
    let pv2 = policy_v2.clone();
    let (b2_ver, b2_seq) = host
        .run(WorkClass::Control, "opk-h1-seed-v2-0001", move |tx| {
            seed_root_grant(tx, &pid, &az, ROOT_GRANT_V2, &pv2, policy_v2_now);
            seed_root_grant(tx, &pid, &az, REVOKED_GRANT, &pv2, policy_v2_now);
            Ok(seed_binding(
                tx,
                &pid,
                &hk,
                SeedBindingSpec {
                    binding_id: BINDING_V2,
                    grant_op_key: "opk-grant-bind-v2-0001",
                    approval_id: "l4-appr-v2",
                    policy: &pv2,
                    now_ms: policy_v2_now,
                },
            ))
        })
        .expect("seed active v2 grants and binding before revocation");

    // Verify the freshly issued grant is admitted before revocation takes effect.
    let pre_revoke_req = admission_request(
        &bundle.profile_id,
        REVOKED_GRANT,
        BINDING_V2,
        b2_ver,
        &policy_v2,
        "opk-h1-prerev-a2-1",
    );
    let f_prerev = freshness_for(&bundle.profile_id, BINDING_V2, b2_ver, b2_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    host.run(WorkClass::NewCommand, "opk-h1-prerev-a2-1", move |tx| {
        admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &pre_revoke_req,
            f_prerev,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 2,
            },
        )
    })
    .expect("active grant admitted before revocation");

    // Revoke on both PolicyStore (Cedar) and SQLCipher, plus authority revoke & emergency block.
    bundle
        .policy_store
        .revoke(RevocationTarget::Grant(REVOKED_GRANT.to_owned()))
        .expect("revoke grant in Cedar");
    bundle
        .policy_store
        .revoke(RevocationTarget::Action("legacy.blocked".to_owned()))
        .expect("revoke action in Cedar");

    let revoke_now = bundle.clock.tick(10);
    let pid = bundle.profile_id.clone();
    let pv2 = policy_v2.clone();
    host.run(WorkClass::Control, "opk-h1-revoke-v2-01", move |tx| {
        grants::revoke_grant(
            tx,
            &TrustedAuthority::bind(pid.as_str())?,
            &RevokeGrantRequest {
                grant_id: REVOKED_GRANT.to_owned(),
                expected_version: 1,
                kind: RevocationKind::Revoked,
                reason_code: "POLICY_REVOKE".to_owned(),
            },
            &pv2,
            revoke_now,
        )?;
        set_authority_tx(tx, OWNER, &pid, ATOMIC_METHOD_APPEND_JOURNAL, 2, true)?;
        tx.execute(
            "UPDATE synthetic_emergency_block SET blocked = 1 WHERE singleton_id = 1;",
            &[],
        )?;
        Ok(())
    })
    .expect("revoke grant in SQLCipher and set emergency block");

    // Switch A(2) -> B(3); closed admission immediately blocks direct finalgate::admit_in_tx.
    let now = bundle.clock.tick(10);
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    host.run(WorkClass::Control, "opk-h1-sw-b3-00001", move |tx| {
        do_switch_with_journal_tx(
            tx,
            &ch,
            &root,
            &auth,
            SwitchSpec {
                switch_op_key: "opk-h1-sw-b3-00001",
                expected_gen: A_ID,
                expected_epoch: 2,
                target_gen: B_ID,
                now_ms: now,
            },
        )
    })
    .expect("A(2) -> B(3)");

    let closed_req = admission_request(
        &bundle.profile_id,
        ROOT_GRANT_V2,
        BINDING_V2,
        b2_ver,
        &policy_v2,
        "opk-h1-closed-b3-01",
    );
    let f_closed = freshness_for(&bundle.profile_id, BINDING_V2, b2_ver, b2_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let closed_res = host.run(WorkClass::NewCommand, "opk-h1-closed-b3-01", move |tx| {
        finalgate::admit_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &closed_req,
            f_closed,
            None,
            None,
        )
    });
    expect_restore_code(closed_res, "admission_closed");

    // Boot+confirm B(3), then switch B(3) -> A(4) (same digest A) and boot+confirm A(4).
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let now = bundle.clock.tick(10);
    let (gen_a2, ep_a2) = host
        .run(WorkClass::Control, "opk-h1-sw-a4-00001", move |tx| {
            let b_ok = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
            assert_eq!(b_ok, (B_ID.to_owned(), 3));
            let sw = do_switch_with_journal_tx(
                tx,
                &ch,
                &root,
                &auth,
                SwitchSpec {
                    switch_op_key: "opk-h1-sw-a4-00001",
                    expected_gen: B_ID,
                    expected_epoch: 3,
                    target_gen: A_ID,
                    now_ms: now,
                },
            )?;
            assert_eq!(sw, (A_ID.to_owned(), 4));
            Ok(do_boot_and_confirm_tx(tx, &ch, &root, &auth))
        })
        .expect("B(3) -> A(4)");
    assert_eq!((gen_a2.as_str(), ep_a2), (A_ID, 4));
    assert_eq!(bundle.a.digest_sha256, build_a().digest_sha256);

    // Counterexample: deferred consent / request with epoch of first A(2) rejected even though hash A matches.
    let stale_a2_req = admission_request(
        &bundle.profile_id,
        ROOT_GRANT_V2,
        BINDING_V2,
        b2_ver,
        &policy_v2,
        "opk-h1-stale-a2-001",
    );
    let f_stale = freshness_for(&bundle.profile_id, BINDING_V2, b2_ver, b2_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let stale_res = host.run(WorkClass::NewCommand, "opk-h1-stale-a2-001", move |tx| {
        admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &stale_a2_req,
            f_stale,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 2,
            },
        )
    });
    expect_restore_code(stale_res, "fencing_conflict");

    // Revoked grant rejected on new epoch A(4).
    let revoked_req = admission_request(
        &bundle.profile_id,
        REVOKED_GRANT,
        BINDING_V2,
        b2_ver,
        &policy_v2,
        "opk-h1-revoked-a4-1",
    );
    let f_rev = freshness_for(&bundle.profile_id, BINDING_V2, b2_ver, b2_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let revoked_res = host.run(WorkClass::NewCommand, "opk-h1-revoked-a4-1", move |tx| {
        admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &revoked_req,
            f_rev,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 4,
            },
        )
    });
    assert!(revoked_res.is_err());

    // Stale Cedar policy v1 binding rejected on new epoch A(4).
    let stale_pol_req = admission_request(
        &bundle.profile_id,
        ROOT_GRANT_V1,
        BINDING_V1,
        b1_ver,
        &bundle.policy_v1,
        "opk-h1-oldpol-a4-01",
    );
    let f_oldpol = freshness_for(&bundle.profile_id, BINDING_V1, b1_ver, b1_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let oldpol_res = host.run(WorkClass::NewCommand, "opk-h1-oldpol-a4-01", move |tx| {
        admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &stale_pol_req,
            f_oldpol,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 4,
            },
        )
    });
    assert!(oldpol_res.is_err());

    // Fresh request with new epoch A(4) and live permissive Cedar v2 policy succeeds.
    bundle.clock.tick(10);
    let fresh_req = admission_request(
        &bundle.profile_id,
        ROOT_GRANT_V2,
        BINDING_V2,
        b2_ver,
        &policy_v2,
        "opk-h1-allow-a4-001",
    );
    let f_fresh = freshness_for(&bundle.profile_id, BINDING_V2, b2_ver, b2_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    host.run(WorkClass::NewCommand, "opk-h1-allow-a4-001", move |tx| {
        admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &fresh_req,
            f_fresh,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 4,
            },
        )
    })
    .expect("new A(4) with live v2 policy passes");

    host.shutdown();

    // Reopen SQLCipher DB and PolicyStore from disk; verify revocations, block, Cedar, and epoch fencing persist.
    let mut reopened = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    reopened.verify_integrity().expect("integrity after reopen");
    let (reopened_policy, open_err) = PolicyStore::open(Arc::new(FileRevocationPersistence::new(
        bundle.policy_path,
        true,
    )));
    assert!(open_err.is_ok(), "reopen policy store: {open_err:?}");
    let reloaded_v2 = publish_policy(
        &reopened_policy,
        &bundle.policy_secret,
        "v2",
        2,
        policy_v2_now,
    );
    assert_eq!(reloaded_v2.bundle_sha256, policy_v2.bundle_sha256);
    let snap = reopened_policy
        .active_snapshot(bundle.clock.now_ms())
        .expect("reopened cedar snapshot");
    assert_eq!(snap.generation.bundle_version, "v2");
    assert_eq!(snap.generation.bundle_sequence, 2);
    assert_eq!(snap.revocations.revocation_epoch, 2);
    assert!(snap.revocations.revoked_grants.contains(REVOKED_GRANT));
    assert!(snap.revocations.revoked_actions.contains("legacy.blocked"));

    reopened
        .with_transaction(|tx| {
            let st = state_tx(tx, &bundle.channel)?;
            assert_eq!(
                (st.active_generation_id.as_str(), st.generation_epoch),
                (A_ID, 4)
            );
            let blocked = tx
                .query_row(
                    "SELECT blocked FROM synthetic_emergency_block WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(blocked, 1);
            let auth_row = tx.query_row(
                "SELECT revision, revoked FROM atomic_authority
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
                &[
                    SqlValue::Text(OWNER.to_owned()),
                    SqlValue::Text(bundle.profile_id.as_str().to_owned()),
                    SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                ],
            )?;
            assert_eq!((auth_row.get_i64(0)?, auth_row.get_i64(1)?), (2, 1));
            let rev_count = tx
                .query_row(
                    "SELECT COUNT(*) FROM guanxi_grant_revocations
                     WHERE profile_id = ?1 AND grant_id = ?2;",
                    &[
                        SqlValue::Text(bundle.profile_id.as_str().to_owned()),
                        SqlValue::Text(REVOKED_GRANT.to_owned()),
                    ],
                )?
                .get_i64(0)?;
            assert_eq!(rev_count, 1);
            let old_res = budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER.to_owned(),
                    profile_id: bundle.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "opk-h1-allow-a2-001".to_owned(),
                },
            )?;
            assert_eq!(
                old_res.expect("first A reserve").state,
                ReservationState::PossibleSend
            );
            let pre_revoke_res = budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER.to_owned(),
                    profile_id: bundle.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "opk-h1-prerev-a2-1".to_owned(),
                },
            )?;
            assert_eq!(
                pre_revoke_res.expect("pre-revoke reserve").state,
                ReservationState::PossibleSend
            );
            let new_res = budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER.to_owned(),
                    profile_id: bundle.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "opk-h1-allow-a4-001".to_owned(),
                },
            )?;
            assert_eq!(
                new_res.expect("second A reserve").state,
                ReservationState::PossibleSend
            );
            for rejected_key in [
                "opk-h1-closed-b3-01",
                "opk-h1-stale-a2-001",
                "opk-h1-revoked-a4-1",
                "opk-h1-oldpol-a4-01",
            ] {
                assert!(
                    budgets::reservation_status(
                        tx,
                        &OperationLookup {
                            owner_id: OWNER.to_owned(),
                            profile_id: bundle.profile_id.as_str().to_owned(),
                            method: TRUST_METHOD_USE.to_owned(),
                            operation_key: rejected_key.to_owned(),
                        },
                    )?
                    .is_none(),
                    "rejected key {rejected_key} must leave no reservation"
                );
            }
            let journal_rows = tx
                .query_row("SELECT COUNT(*) FROM restore_journal;", &[])?
                .get_i64(0)?;
            assert_eq!(journal_rows, 3);
            let _ =
                do_boot_and_confirm_tx(tx, &bundle.channel, bundle.dir.path(), &bundle.authority);
            let trust_ctx = TrustedContext::new(OWNER, bundle.profile_id.clone(), 1).expect("ctx");
            expect_restore_code(
                verify_admission_epoch_tx(
                    tx,
                    &trust_ctx,
                    Some(ExpectedGeneration {
                        generation_id: A_ID,
                        generation_epoch: 2,
                    }),
                ),
                "fencing_conflict",
            );
            Ok(())
        })
        .expect("verify reopened state");
    reopened.close().expect("close reopened");
}

#[test]
fn dispatch_blocks_old_epoch_preserves_unknown_reconcile_and_accounting_across_reopen() {
    let (bundle, host, b_ver, b_seq) = setup_full_profile("h2-disp", true);
    let requests = Arc::new(Mutex::new(HashMap::new()));
    let mark_calls = Arc::new(AtomicUsize::new(0));
    let inner_guard = FinalGateDispatchInner {
        requests: Arc::clone(&requests),
        policy_store: Arc::clone(&bundle.policy_store),
        authorizer: Arc::clone(&bundle.authorizer),
        gate: bundle.gate.clone(),
        clock: Arc::clone(&bundle.clock),
        hmac_key: Arc::clone(&bundle.hmac_key),
        mark_calls: Arc::clone(&mark_calls),
    };

    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let pid = bundle.profile_id.clone();
    let now = bundle.clock.tick(10);
    let (evt_unstarted, evt_unknown, evt_acked, atomic_budget_before) = host
        .run(WorkClass::Control, "opk-h2-init-a2-0001", move |tx| {
            let sw = do_switch_with_journal_tx(
                tx,
                &ch,
                &root,
                &auth,
                SwitchSpec {
                    switch_op_key: "opk-h2-init-a2-0001",
                    expected_gen: SAFE_ID,
                    expected_epoch: 1,
                    target_gen: A_ID,
                    now_ms: now,
                },
            )?;
            assert_eq!(sw, (A_ID.to_owned(), 2));
            let confirmed = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
            assert_eq!(confirmed, (A_ID.to_owned(), 2));
            let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
            let e1 = seed_atomic_outbox_event_tx(
                tx,
                &pid,
                ATOMIC_METHOD_APPEND_JOURNAL,
                "opk-h2-ev-unstart-1",
                "task.journal.appended",
            );
            let e2 = seed_atomic_outbox_event_tx(
                tx,
                &pid,
                ATOMIC_METHOD_APPEND_JOURNAL,
                "opk-h2-ev-unknown-2",
                "task.journal.appended",
            );
            let e3 = seed_atomic_outbox_event_tx(
                tx,
                &pid,
                ATOMIC_METHOD_APPEND_JOURNAL,
                "opk-h2-ev-acked-003",
                "task.journal.appended",
            );
            for (op, ev, chain, effect) in [
                ("opk-h2-ev-unstart-1", e1.as_str(), "chain-1", "eff-1"),
                ("opk-h2-ev-unknown-2", e2.as_str(), "chain-2", "eff-2"),
                ("opk-h2-ev-acked-003", e3.as_str(), "chain-3", "eff-3"),
            ] {
                let reg = register_event_tx(
                    tx,
                    &ctx,
                    &EventSpec {
                        method: ATOMIC_METHOD_APPEND_JOURNAL,
                        operation_key: op,
                        event_id: ev,
                        chain_id: chain,
                        chain_seq: 1,
                        recipient: "local-rcpt",
                        action_sha256: action_fingerprint("local-rcpt", effect.as_bytes()),
                        effect_key: effect,
                        billing_key: "bill-1",
                        dedup_window_ms: 10_000,
                        deadline_ms: T0 + 30_000,
                        max_attempts: 3,
                        base_backoff_ms: 100,
                        max_backoff_ms: 1_000,
                        reserve_units: 2,
                        fencing_epoch: 1,
                        authority_revision: 1,
                        policy_revision: 1,
                        expected_generation: 2,
                        now_ms: now,
                    },
                )?;
                assert_eq!(reg, RegistrationOutcome::Registered);
            }
            let budget_rem = tx
                .query_row(
                    "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            Ok((e1, e2, e3, budget_rem))
        })
        .expect("init A(2) and register events");

    for key in [
        "opk-h2-ev-unstart-1",
        "opk-h2-ev-unknown-2",
        "opk-h2-ev-acked-003",
        "opk-h2-ev-new-a4-04",
    ] {
        requests.lock().unwrap_or_else(|e| e.into_inner()).insert(
            key.to_owned(),
            (
                admission_request(
                    &bundle.profile_id,
                    ROOT_GRANT_V1,
                    BINDING_V1,
                    b_ver,
                    &bundle.policy_v1,
                    key,
                ),
                b_ver,
                b_seq,
            ),
        );
    }

    // Start Event 2 (ambiguous/unknown outcome) and Event 3 (confirmed ACK + dedup) at epoch 2.
    let now = bundle.clock.tick(10);
    let ch = bundle.channel.clone();
    let pid = bundle.profile_id.clone();
    let e2_clone = evt_unknown.clone();
    let ig = inner_guard.clone();
    let att2_id = host
        .run(WorkClass::NewCommand, "opk-h2-mark-ev2-001", move |tx| {
            let ctx = TrustedContext::new(OWNER, pid, 1).expect("ctx");
            let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
            match mark_attempt_tx(
                tx,
                &ctx,
                &mut guard,
                &MarkRequest {
                    method: ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key: "opk-h2-ev-unknown-2",
                    event_id: &e2_clone,
                    executor_id: "exec-1",
                    fencing_epoch: 1,
                    authority_revision: 1,
                    policy_revision: 1,
                    expected_generation: 2,
                    expected_attempt: 0,
                    expected_deadline_ms: T0 + 30_000,
                    recipient: "local-rcpt",
                    action_sha256: action_fingerprint("local-rcpt", b"eff-2"),
                    effect_key: "eff-2",
                    billing_key: "bill-1",
                    lease_ms: 5_000,
                    now_ms: now,
                },
            )? {
                AttemptDecision::Marked(marked) => {
                    let mut barrier = AllowBarrier;
                    let obs = deliver_marked_attempt(marked, &mut barrier, |view| {
                        let _ = view.event_id;
                        SendObservation::Ambiguous { code: "ack_lost" }
                    });
                    let FirstByteDelivery::Observed(observation) = obs else {
                        panic!("expected observed ambiguous outcome");
                    };
                    let att_id = format!("att:{e2_clone}:1");
                    let dec = record_outcome_tx(
                        tx,
                        &ctx,
                        &mut guard,
                        &OutcomeReport {
                            method: ATOMIC_METHOD_APPEND_JOURNAL,
                            operation_key: "opk-h2-ev-unknown-2",
                            event_id: &e2_clone,
                            attempt_id: &att_id,
                            attempt_no: 1,
                            executor_id: "exec-1",
                            fencing_epoch: 1,
                            observation,
                        },
                        now + 1,
                    )?;
                    assert_eq!(dec, OutcomeDecision::Recorded);
                    Ok(att_id)
                }
                AttemptDecision::Refused(code) => panic!("unexpected refusal for ev2: {code}"),
            }
        })
        .expect("mark ev2 unknown");

    let now = bundle.clock.tick(10);
    let ch = bundle.channel.clone();
    let pid = bundle.profile_id.clone();
    let e3_clone = evt_acked.clone();
    let ig = inner_guard.clone();
    let att3_id = host
        .run(WorkClass::NewCommand, "opk-h2-mark-ev3-001", move |tx| {
            let ctx = TrustedContext::new(OWNER, pid, 1).expect("ctx");
            let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
            match mark_attempt_tx(
                tx,
                &ctx,
                &mut guard,
                &MarkRequest {
                    method: ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key: "opk-h2-ev-acked-003",
                    event_id: &e3_clone,
                    executor_id: "exec-1",
                    fencing_epoch: 1,
                    authority_revision: 1,
                    policy_revision: 1,
                    expected_generation: 2,
                    expected_attempt: 0,
                    expected_deadline_ms: T0 + 30_000,
                    recipient: "local-rcpt",
                    action_sha256: action_fingerprint("local-rcpt", b"eff-3"),
                    effect_key: "eff-3",
                    billing_key: "bill-1",
                    lease_ms: 5_000,
                    now_ms: now,
                },
            )? {
                AttemptDecision::Marked(marked) => {
                    drop(marked);
                    let att_id = format!("att:{e3_clone}:1");
                    let ack = ConfirmedAck {
                        method: ATOMIC_METHOD_APPEND_JOURNAL,
                        operation_key: "opk-h2-ev-acked-003",
                        event_id: &e3_clone,
                        attempt_id: &att_id,
                        attempt_no: 1,
                        executor_id: "exec-1",
                        fencing_epoch: 1,
                        reservation_id: &format!("rsv:{e3_clone}"),
                        recipient: "local-rcpt",
                        action_sha256: action_fingerprint("local-rcpt", b"eff-3"),
                        effect_key: "eff-3",
                        billing_key: "bill-1",
                        confirmation_id: "conf-ev3-1",
                        result_sha256: [7u8; 32],
                        actual_units: 2,
                    };
                    assert_eq!(
                        settle_ack_tx(tx, &ctx, &mut guard, &ack, now + 1)?,
                        AckDecision::Settled
                    );
                    assert_eq!(
                        settle_ack_tx(tx, &ctx, &mut guard, &ack, now + 2)?,
                        AckDecision::DuplicateSettled
                    );
                    Ok(att_id)
                }
                AttemptDecision::Refused(code) => panic!("unexpected refusal for ev3: {code}"),
            }
        })
        .expect("mark and settle ev3");
    assert_eq!(mark_calls.load(Ordering::SeqCst), 2);

    // Mint active grant before revoking it on both PolicyStore (Cedar) and SQLCipher.
    let pid = bundle.profile_id.clone();
    let az = Arc::clone(&bundle.authorizer);
    let pol = bundle.policy_v1.clone();
    let mint_now = bundle.clock.tick(10);
    host.run(WorkClass::Control, "opk-h2-mint-rev-0001", move |tx| {
        seed_root_grant(tx, &pid, &az, REVOKED_GRANT, &pol, mint_now);
        let grant_count = tx
            .query_row(
                "SELECT COUNT(*) FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = ?2 AND version = 1;",
                &[
                    SqlValue::Text(pid.as_str().to_owned()),
                    SqlValue::Text(REVOKED_GRANT.to_owned()),
                ],
            )?
            .get_i64(0)?;
        assert_eq!(grant_count, 1);
        let rev_count = tx
            .query_row(
                "SELECT COUNT(*) FROM guanxi_grant_revocations
                 WHERE profile_id = ?1 AND grant_id = ?2;",
                &[
                    SqlValue::Text(pid.as_str().to_owned()),
                    SqlValue::Text(REVOKED_GRANT.to_owned()),
                ],
            )?
            .get_i64(0)?;
        assert_eq!(rev_count, 0);
        Ok(())
    })
    .expect("mint active grant before revocation");
    assert!(
        !bundle
            .policy_store
            .revocation_state()
            .expect("revocation state before revoke")
            .revoked_grants
            .contains(REVOKED_GRANT),
        "grant must not be revoked in PolicyStore before revoke"
    );

    // Apply revocation on both PolicyStore and SQLCipher plus emergency block before rollback.
    let pid = bundle.profile_id.clone();
    let pol = bundle.policy_v1.clone();
    let revoke_now = bundle.clock.tick(10);
    bundle
        .policy_store
        .revoke(RevocationTarget::Grant(REVOKED_GRANT.to_owned()))
        .expect("revoke grant in Cedar");
    host.run(WorkClass::Control, "opk-h2-revoke-00001", move |tx| {
        grants::revoke_grant(
            tx,
            &TrustedAuthority::bind(pid.as_str())?,
            &RevokeGrantRequest {
                grant_id: REVOKED_GRANT.to_owned(),
                expected_version: 1,
                kind: RevocationKind::Revoked,
                reason_code: "REVOKED_BEFORE_ROLLBACK".to_owned(),
            },
            &pol,
            revoke_now,
        )?;
        set_authority_tx(tx, OWNER, &pid, ATOMIC_METHOD_APPEND_JOURNAL, 2, true)?;
        tx.execute(
            "UPDATE synthetic_emergency_block SET blocked = 1 WHERE singleton_id = 1;",
            &[],
        )?;
        Ok(())
    })
    .expect("apply revocation and block");

    // Rollback A(2) -> B(3) -> A(4) (same digest A) with dispatch generation synced atomically.
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let now = bundle.clock.tick(10);
    host.run(WorkClass::Control, "opk-h2-abba-0000001", move |tx| {
        let s1 = do_switch_with_journal_tx(
            tx,
            &ch,
            &root,
            &auth,
            SwitchSpec {
                switch_op_key: "opk-h2-sw-b3-00001",
                expected_gen: A_ID,
                expected_epoch: 2,
                target_gen: B_ID,
                now_ms: now,
            },
        )?;
        assert_eq!(s1, (B_ID.to_owned(), 3));
        let b_ok = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
        assert_eq!(b_ok, (B_ID.to_owned(), 3));
        let s2 = do_switch_with_journal_tx(
            tx,
            &ch,
            &root,
            &auth,
            SwitchSpec {
                switch_op_key: "opk-h2-sw-a4-00001",
                expected_gen: B_ID,
                expected_epoch: 3,
                target_gen: A_ID,
                now_ms: now + 1,
            },
        )?;
        assert_eq!(s2, (A_ID.to_owned(), 4));
        let a_ok = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
        assert_eq!(a_ok, (A_ID.to_owned(), 4));
        Ok(())
    })
    .expect("A(2) -> B(3) -> A(4)");

    // Counterexample 1: unstarted event from epoch 2 cannot start (with gen 2 OR hijacked gen 4).
    let now = bundle.clock.tick(10);
    let ch = bundle.channel.clone();
    let pid = bundle.profile_id.clone();
    let e1_clone = evt_unstarted.clone();
    let ig = inner_guard.clone();
    host.run(WorkClass::NewCommand, "opk-h2-try-ev1-0001", move |tx| {
        let ctx = TrustedContext::new(OWNER, pid, 1).expect("ctx");
        let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
        for attempted_gen in [2u64, 4u64] {
            let expected_refusal = if attempted_gen == 2 {
                "stale_generation"
            } else {
                "fencing_conflict"
            };
            match mark_attempt_tx(
                tx,
                &ctx,
                &mut guard,
                &MarkRequest {
                    method: ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key: "opk-h2-ev-unstart-1",
                    event_id: &e1_clone,
                    executor_id: "exec-2",
                    fencing_epoch: 1,
                    authority_revision: 1,
                    policy_revision: 1,
                    expected_generation: attempted_gen,
                    expected_attempt: 0,
                    expected_deadline_ms: T0 + 30_000,
                    recipient: "local-rcpt",
                    action_sha256: action_fingerprint("local-rcpt", b"eff-1"),
                    effect_key: "eff-1",
                    billing_key: "bill-1",
                    lease_ms: 5_000,
                    now_ms: now,
                },
            )? {
                AttemptDecision::Refused(code) => assert_eq!(code, expected_refusal),
                AttemptDecision::Marked(_) => {
                    panic!("old unstarted event started at gen {attempted_gen}")
                }
            }
        }
        // Direct guard call cannot bypass either.
        match guard.mark_possible_send(
            tx,
            &MarkPossibleSend {
                owner_id: OWNER,
                profile_id: ctx.profile_id().as_str(),
                method: ATOMIC_METHOD_APPEND_JOURNAL,
                operation_key: "opk-h2-ev-unstart-1",
                event_id: &e1_clone,
                attempt_no: 1,
                recipient: "local-rcpt",
                action_sha256: action_fingerprint("local-rcpt", b"eff-1"),
                effect_key: "eff-1",
                billing_key: "bill-1",
                reserve_units: 2,
                now_ms: now,
                deadline_ms: T0 + 30_000,
            },
        )? {
            MarkPossibleSendOutcome::Denied(code) => assert_eq!(code, "fencing_conflict"),
            MarkPossibleSendOutcome::Marked { .. } => {
                panic!("direct mark_possible_send bypassed epoch")
            }
        }
        Ok(())
    })
    .expect("old unstarted event blocked");
    assert_eq!(mark_calls.load(Ordering::SeqCst), 2);

    // Counterexample 2: started event with unknown outcome moves to manual_reconcile without retry.
    let now = bundle.clock.tick(10);
    let ch = bundle.channel.clone();
    let pid = bundle.profile_id.clone();
    let e2_clone = evt_unknown.clone();
    let ig = inner_guard.clone();
    host.run(
        WorkClass::DeliveryAssign,
        "opk-h2-try-ev2-0001",
        move |tx| {
            let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
            let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
            match mark_attempt_tx(
                tx,
                &ctx,
                &mut guard,
                &MarkRequest {
                    method: ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key: "opk-h2-ev-unknown-2",
                    event_id: &e2_clone,
                    executor_id: "exec-2",
                    fencing_epoch: 1,
                    authority_revision: 1,
                    policy_revision: 1,
                    expected_generation: 4,
                    expected_attempt: 1,
                    expected_deadline_ms: T0 + 30_000,
                    recipient: "local-rcpt",
                    action_sha256: action_fingerprint("local-rcpt", b"eff-2"),
                    effect_key: "eff-2",
                    billing_key: "bill-1",
                    lease_ms: 5_000,
                    now_ms: now,
                },
            )? {
                AttemptDecision::Refused(code) => assert_eq!(code, "fencing_conflict"),
                AttemptDecision::Marked(_) => panic!("unknown event retried across epoch"),
            }
            let cancel_before = budgets::cancel_reservation(
                tx,
                &CancelReservationRequest {
                    owner_id: OWNER.to_owned(),
                    profile_id: pid.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "opk-h2-ev-unknown-2".to_owned(),
                    proof: CancelProof::BeforeSend,
                    now_ms: now + 1,
                },
            )?;
            assert!(matches!(cancel_before, CancelOutcome::HeldUnknown(_)));
            Ok(())
        },
    )
    .expect("unknown event requires reconcile without retry");
    assert_eq!(mark_calls.load(Ordering::SeqCst), 2);

    // Positive control: new event registered at epoch 4 starts cleanly.
    let now = bundle.clock.tick(10);
    let ch = bundle.channel.clone();
    let pid = bundle.profile_id.clone();
    let ig = inner_guard.clone();
    host.run(WorkClass::NewCommand, "opk-h2-new-ev4-0001", move |tx| {
        let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
        let e4 = seed_atomic_outbox_event_tx(
            tx,
            &pid,
            POST_ROLLBACK_METHOD,
            "opk-h2-ev-new-a4-04",
            "task.post_rollback.event",
        );
        let reg = register_event_tx(
            tx,
            &ctx,
            &EventSpec {
                method: POST_ROLLBACK_METHOD,
                operation_key: "opk-h2-ev-new-a4-04",
                event_id: &e4,
                chain_id: "chain-4",
                chain_seq: 1,
                recipient: "local-rcpt",
                action_sha256: action_fingerprint("local-rcpt", b"eff-4"),
                effect_key: "eff-4",
                billing_key: "bill-1",
                dedup_window_ms: 10_000,
                deadline_ms: T0 + 30_000,
                max_attempts: 3,
                base_backoff_ms: 100,
                max_backoff_ms: 1_000,
                reserve_units: 2,
                fencing_epoch: 1,
                authority_revision: 1,
                policy_revision: 1,
                expected_generation: 4,
                now_ms: now,
            },
        )?;
        assert_eq!(reg, RegistrationOutcome::Registered);
        let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
        match mark_attempt_tx(
            tx,
            &ctx,
            &mut guard,
            &MarkRequest {
                method: POST_ROLLBACK_METHOD,
                operation_key: "opk-h2-ev-new-a4-04",
                event_id: &e4,
                executor_id: "exec-4",
                fencing_epoch: 1,
                authority_revision: 1,
                policy_revision: 1,
                expected_generation: 4,
                expected_attempt: 0,
                expected_deadline_ms: T0 + 30_000,
                recipient: "local-rcpt",
                action_sha256: action_fingerprint("local-rcpt", b"eff-4"),
                effect_key: "eff-4",
                billing_key: "bill-1",
                lease_ms: 5_000,
                now_ms: now + 1,
            },
        )? {
            AttemptDecision::Marked(_) => Ok(()),
            AttemptDecision::Refused(code) => panic!("new epoch 4 event refused: {code}"),
        }
    })
    .expect("new epoch 4 event starts");
    assert_eq!(mark_calls.load(Ordering::SeqCst), 3);

    // Revoked grant stays rejected on new epoch A(4) without reserving budget.
    let revoked_req = admission_request(
        &bundle.profile_id,
        REVOKED_GRANT,
        BINDING_V1,
        b_ver,
        &bundle.policy_v1,
        "opk-h2-revoked-a4-1",
    );
    let f_rev = freshness_for(&bundle.profile_id, BINDING_V1, b_ver, b_seq);
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let revoked_res = host.run(WorkClass::NewCommand, "opk-h2-revoked-a4-1", move |tx| {
        admit_with_epoch_in_tx(
            tx,
            &ps,
            &az,
            &gt,
            ck.as_ref(),
            &hk,
            &revoked_req,
            f_rev,
            None,
            ExpectedGeneration {
                generation_id: A_ID,
                generation_epoch: 4,
            },
        )
    });
    assert!(revoked_res.is_err());

    host.shutdown();

    // Counterexample 3: reopen and verify PolicyStore and SQLCipher revocations separately,
    // along with accounting, block, dedup, journal, and reconciliation.
    let (reopened_policy, open_err) = PolicyStore::open(Arc::new(FileRevocationPersistence::new(
        bundle.policy_path,
        true,
    )));
    assert!(open_err.is_ok(), "reopen policy store: {open_err:?}");
    let reloaded_v1 = publish_policy(&reopened_policy, &bundle.policy_secret, "v1", 1, T0);
    assert_eq!(reloaded_v1.bundle_sha256, bundle.policy_v1.bundle_sha256);
    let snap = reopened_policy
        .active_snapshot(bundle.clock.now_ms())
        .expect("reopened cedar snapshot");
    assert_eq!(snap.revocations.revocation_epoch, 1);
    assert!(snap.revocations.revoked_grants.contains(REVOKED_GRANT));

    let mut reopened = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    reopened.verify_integrity().expect("integrity after reopen");
    let now = bundle.clock.tick(10);
    reopened
        .with_transaction(|tx| {
            let ctx = TrustedContext::new(OWNER, bundle.profile_id.clone(), 1).expect("ctx");
            let st = state_tx(tx, &bundle.channel)?;
            assert_eq!(
                (st.active_generation_id.as_str(), st.generation_epoch),
                (A_ID, 4)
            );
            let dgen = tx
                .query_row(
                    "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(dgen, 4);

            // Event 1 stayed unstarted without any reservation.
            let e1_state = tx.query_row(
                "SELECT state, current_attempt, reservation_state FROM dispatch_events
                     WHERE event_id = ?1;",
                &[SqlValue::Text(evt_unstarted.clone())],
            )?;
            assert_eq!(e1_state.get_text(0)?, "pending");
            assert_eq!(e1_state.get_i64(1)?, 0);
            assert_eq!(e1_state.get_text(2)?, "none");
            assert!(budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER.to_owned(),
                    profile_id: bundle.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "opk-h2-ev-unstart-1".to_owned(),
                },
            )?
            .is_none());

            // Event 2 preserved manual_reconcile + held reserve after reopen.
            let e2_row = tx.query_row(
                "SELECT state, reservation_state FROM dispatch_events WHERE event_id = ?1;",
                &[SqlValue::Text(evt_unknown.clone())],
            )?;
            assert_eq!(e2_row.get_text(0)?, "manual_reconcile");
            assert_eq!(e2_row.get_text(1)?, "held");
            assert_eq!(
                budgets::reservation_status(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER.to_owned(),
                        profile_id: bundle.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: "opk-h2-ev-unknown-2".to_owned(),
                    },
                )?
                .expect("ev2 reserve")
                .state,
                ReservationState::PossibleSend
            );

            // Event 3 preserved settlement, spent budget, and duplicate ACK idempotency.
            let mut guard =
                EpochCheckedDispatchGuard::new(bundle.channel.clone(), inner_guard.clone());
            let dup_ack = ConfirmedAck {
                method: ATOMIC_METHOD_APPEND_JOURNAL,
                operation_key: "opk-h2-ev-acked-003",
                event_id: &evt_acked,
                attempt_id: &att3_id,
                attempt_no: 1,
                executor_id: "exec-1",
                fencing_epoch: 1,
                reservation_id: &format!("rsv:{evt_acked}"),
                recipient: "local-rcpt",
                action_sha256: action_fingerprint("local-rcpt", b"eff-3"),
                effect_key: "eff-3",
                billing_key: "bill-1",
                confirmation_id: "conf-ev3-1",
                result_sha256: [7u8; 32],
                actual_units: 2,
            };
            assert_eq!(
                settle_ack_tx(tx, &ctx, &mut guard, &dup_ack, now)?,
                AckDecision::DuplicateSettled
            );
            let bal_before_rec = budgets::account_balance(
                tx,
                bundle.profile_id.as_str(),
                &BudgetAccountRef {
                    kind: AccountKind::Binding,
                    account_id: BINDING_V1.to_owned(),
                },
            )?
            .expect("binding balance");
            assert_eq!(bal_before_rec.spent.usd_micros, 2);
            assert_eq!(bal_before_rec.reserved.usd_micros, 4);

            // Authorized reconciliation releases Event 2 even before boot_begin opens admission.
            let rec = NoEffectReconciliation {
                method: ATOMIC_METHOD_APPEND_JOURNAL,
                operation_key: "opk-h2-ev-unknown-2",
                event_id: &evt_unknown,
                attempt_id: &att2_id,
                attempt_no: 1,
                executor_id: "exec-1",
                fencing_epoch: 1,
                reservation_id: &format!("rsv:{evt_unknown}"),
                recipient: "local-rcpt",
                action_sha256: action_fingerprint("local-rcpt", b"eff-2"),
                effect_key: "eff-2",
                billing_key: "bill-1",
                reconciliation_id: "recon-ev2-01",
            };
            assert_eq!(
                reconcile_no_effect_tx(tx, &ctx, &mut guard, &rec, now + 1)?,
                ReconcileDecision::Reconciled
            );
            assert_eq!(
                reconcile_no_effect_tx(tx, &ctx, &mut guard, &rec, now + 2)?,
                ReconcileDecision::AlreadyReconciled
            );
            assert_eq!(
                inspect_attempt_state_tx(tx, &ctx, &evt_unknown, 1)?,
                Some("reconciled_no_effect".to_owned())
            );
            let bal_after_rec = budgets::account_balance(
                tx,
                bundle.profile_id.as_str(),
                &BudgetAccountRef {
                    kind: AccountKind::Binding,
                    account_id: BINDING_V1.to_owned(),
                },
            )?
            .expect("binding balance after reconcile");
            assert_eq!(bal_after_rec.spent.usd_micros, 2);
            assert_eq!(bal_after_rec.reserved.usd_micros, 2);

            // Revocation, emergency block, atomic budget, receipts, outbox, and restore_journal intact.
            let blocked = tx
                .query_row(
                    "SELECT blocked FROM synthetic_emergency_block WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(blocked, 1);
            let auth_row = tx.query_row(
                "SELECT revision, revoked FROM atomic_authority
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
                &[
                    SqlValue::Text(OWNER.to_owned()),
                    SqlValue::Text(bundle.profile_id.as_str().to_owned()),
                    SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                ],
            )?;
            assert_eq!((auth_row.get_i64(0)?, auth_row.get_i64(1)?), (2, 1));
            let atomic_budget_after = tx
                .query_row(
                    "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(atomic_budget_after, atomic_budget_before - 1);
            let outbox_acked = tx
                .query_row(
                    "SELECT delivery_state FROM atomic_outbox WHERE event_id = ?1;",
                    &[SqlValue::Text(evt_acked)],
                )?
                .get_text(0)?
                .to_owned();
            assert_eq!(outbox_acked, "acked");
            let rev_count = tx
                .query_row(
                    "SELECT COUNT(*) FROM guanxi_grant_revocations
                     WHERE profile_id = ?1 AND grant_id = ?2;",
                    &[
                        SqlValue::Text(bundle.profile_id.as_str().to_owned()),
                        SqlValue::Text(REVOKED_GRANT.to_owned()),
                    ],
                )?
                .get_i64(0)?;
            assert_eq!(rev_count, 1);
            assert!(budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER.to_owned(),
                    profile_id: bundle.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "opk-h2-revoked-a4-1".to_owned(),
                },
            )?
            .is_none());
            let rj = tx
                .query_row("SELECT COUNT(*) FROM restore_journal;", &[])?
                .get_i64(0)?;
            assert_eq!(rj, 3);
            Ok(())
        })
        .expect("verify reopened dispatch invariants");
    reopened.close().expect("close reopened");
}

#[test]
fn missing_or_partial_restore_migration_cannot_bypass_epoch_gate() {
    // A/B/C: completely uninitialized legacy profile.
    let dir = TempDir::new("legacy-uninit");
    let pid = ProfileId::new(format!("prof-legacy-{}", std::process::id())).expect("pid");
    let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
    let mut store = open_db(&dir.join("profile.db"), &pid, OpenMode::CreateNew);
    migrate_atomic(&mut store, AtomicLimits::default()).expect("migrate atomic");
    store
        .with_transaction(|tx| {
            // No expected generation, no restore_* tables, no history -> legacy Ok(None).
            assert_eq!(verify_admission_epoch_tx(tx, &ctx, None)?, None);
            // Claimed expected generation without restore migration -> fail closed.
            expect_restore_code(
                verify_admission_epoch_tx(
                    tx,
                    &ctx,
                    Some(ExpectedGeneration {
                        generation_id: A_ID,
                        generation_epoch: 1,
                    }),
                ),
                "not_initialized",
            );
            Ok(())
        })
        .expect("legacy check");
    store.close().expect("close legacy");

    // D: dropped restore_* tables while profile.restore.switch authority remains.
    let dir_d = TempDir::new("dropped-with-auth");
    let pid_d = ProfileId::new(format!("prof-drop-a-{}", std::process::id())).expect("pid");
    let ctx_d = TrustedContext::new(OWNER, pid_d.clone(), 1).expect("ctx");
    let mut store_d = open_db(&dir_d.join("profile.db"), &pid_d, OpenMode::CreateNew);
    migrate_atomic(&mut store_d, AtomicLimits::default()).expect("migrate atomic");
    store_d
        .with_transaction(|tx| {
            set_authority_tx(tx, OWNER, &pid_d, RESTORE_METHOD_SWITCH, 1, false)?;
            expect_restore_code(
                verify_admission_epoch_tx(tx, &ctx_d, None),
                "not_initialized",
            );
            Ok(())
        })
        .expect("dropped auth check");
    store_d.close().expect("close d");

    // E: dropped restore_* tables while dispatch generation > 1 remains.
    let dir_e = TempDir::new("dropped-with-disp");
    let pid_e = ProfileId::new(format!("prof-drop-d-{}", std::process::id())).expect("pid");
    let ctx_e = TrustedContext::new(OWNER, pid_e.clone(), 1).expect("ctx");
    let mut store_e = open_db(&dir_e.join("profile.db"), &pid_e, OpenMode::CreateNew);
    migrate_atomic(&mut store_e, AtomicLimits::default()).expect("migrate atomic");
    store_e
        .with_transaction(|tx| {
            migrate_dispatch_tx(tx)?;
            assert_eq!(
                advance_generation_tx(tx, &ctx_e, 1, 2, T0)?,
                EpochDecision::Advanced
            );
            expect_restore_code(
                verify_admission_epoch_tx(tx, &ctx_e, None),
                "not_initialized",
            );
            Ok(())
        })
        .expect("dropped disp check");
    store_e.close().expect("close e");

    // F1 & F2: partial restore migrations.
    let dir_f1 = TempDir::new("partial-meta");
    let pid_f1 = ProfileId::new(format!("prof-part-m-{}", std::process::id())).expect("pid");
    let ctx_f1 = TrustedContext::new(OWNER, pid_f1.clone(), 1).expect("ctx");
    let mut store_f1 = open_db(&dir_f1.join("profile.db"), &pid_f1, OpenMode::CreateNew);
    store_f1
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE restore_meta (singleton_id INTEGER PRIMARY KEY) STRICT;",
                &[],
            )?;
            expect_restore_code(
                verify_admission_epoch_tx(tx, &ctx_f1, None),
                "state_corrupt",
            );
            Ok(())
        })
        .expect("partial meta check");
    store_f1.close().expect("close f1");

    let dir_f2 = TempDir::new("partial-journal");
    let pid_f2 = ProfileId::new(format!("prof-part-j-{}", std::process::id())).expect("pid");
    let ctx_f2 = TrustedContext::new(OWNER, pid_f2.clone(), 1).expect("ctx");
    let mut store_f2 = open_db(&dir_f2.join("profile.db"), &pid_f2, OpenMode::CreateNew);
    store_f2
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE restore_journal (journal_seq INTEGER PRIMARY KEY) STRICT;",
                &[],
            )?;
            expect_restore_code(
                verify_admission_epoch_tx(tx, &ctx_f2, None),
                "not_initialized",
            );
            Ok(())
        })
        .expect("partial journal check");
    store_f2.close().expect("close f2");

    // F3: missing restore_artifact after init_tx.
    let dir_f3 = TempDir::new("partial-art");
    let pid_f3 = ProfileId::new(format!("prof-part-a-{}", std::process::id())).expect("pid");
    let ch_f3 = TrustedChannel::new(pid_f3.clone(), OWNER).expect("ch");
    let ctx_f3 = TrustedContext::new(OWNER, pid_f3.clone(), 1).expect("ctx");
    let safe = safe_build();
    let auth_f3 = make_authority(pid_f3.as_str(), &[&safe], INDEX_VERSION);
    let mut store_f3 = open_db(&dir_f3.join("profile.db"), &pid_f3, OpenMode::CreateNew);
    store_f3
        .with_transaction(|tx| {
            init_tx(tx, &ch_f3, dir_f3.path(), &safe, &auth_f3)?;
            tx.execute("DROP TABLE restore_artifact;", &[])?;
            expect_restore_code(
                verify_admission_epoch_tx(tx, &ctx_f3, None),
                "state_corrupt",
            );
            Ok(())
        })
        .expect("partial artifact check");
    store_f3.close().expect("close f3");

    // G & I: dispatch generation drift + Protected mode refusal.
    let (bundle, host, _, _) = setup_full_profile("drift-prot", false);
    let root = bundle.dir.path().to_path_buf();
    let ch_g = bundle.channel.clone();
    let auth_g = bundle.authority.clone();
    let pid_g = bundle.profile_id.clone();
    let stale_auth = make_authority(
        bundle.profile_id.as_str(),
        &[&bundle.safe, &bundle.a, &bundle.b],
        INDEX_VERSION - 1,
    );
    let ig = FinalGateDispatchInner {
        requests: Arc::new(Mutex::new(HashMap::new())),
        policy_store: Arc::clone(&bundle.policy_store),
        authorizer: Arc::clone(&bundle.authorizer),
        gate: bundle.gate.clone(),
        clock: Arc::clone(&bundle.clock),
        hmac_key: Arc::clone(&bundle.hmac_key),
        mark_calls: Arc::new(AtomicUsize::new(0)),
    };
    host.run(WorkClass::Control, "opk-drift-check-00001", move |tx| {
        let ctx = TrustedContext::new(OWNER, pid_g, 1).expect("ctx");
        switch_tx(
            tx,
            &ch_g,
            &root,
            &SwitchRequest {
                expected_generation_id: SAFE_ID.to_owned(),
                expected_epoch: 1,
                target_generation_id: A_ID.to_owned(),
            },
            &auth_g,
        )?;
        do_boot_and_confirm_tx(tx, &ch_g, &root, &auth_g);
        migrate_dispatch_tx(tx)?;
        // Dispatch is 1 while restore is 2 -> fencing_conflict until synced.
        expect_restore_code(
            verify_admission_epoch_tx(tx, &ctx, None),
            "fencing_conflict",
        );
        sync_dispatch_generation_if_present_tx(tx, &ctx, T0 + 10)?;
        assert_eq!(verify_admission_epoch_tx(tx, &ctx, None)?, Some(2));
        // Dispatch ahead of restore (3 > 2) -> state_corrupt.
        assert_eq!(
            advance_generation_tx(tx, &ctx, 2, 3, T0 + 20)?,
            EpochDecision::Advanced
        );
        expect_restore_code(verify_admission_epoch_tx(tx, &ctx, None), "state_corrupt");
        expect_restore_code(
            sync_dispatch_generation_if_present_tx(tx, &ctx, T0 + 21),
            "state_corrupt",
        );
        // Rollback authority version triggers Protected mode (epoch bumps to 3).
        let dec = boot_begin_tx(tx, &ch_g, &root, &stale_auth)?;
        assert_eq!(dec.mode, RestoreMode::Protected);
        assert_eq!(dec.generation_epoch, 3);
        sync_dispatch_generation_if_present_tx(tx, &ctx, T0 + 22)?;
        expect_restore_code(verify_admission_epoch_tx(tx, &ctx, None), "protected_mode");
        let mut guard = EpochCheckedDispatchGuard::new(ch_g, ig);
        let denied = guard.verify_attempt(
            tx,
            &AttemptFacts {
                owner_id: OWNER,
                profile_id: ctx.profile_id().as_str(),
                method: ATOMIC_METHOD_APPEND_JOURNAL,
                operation_key: "opk-none",
                event_id: "evt:1",
                attempt_no: 1,
                recipient: "local-rcpt",
                action_sha256: [0u8; 32],
                effect_key: "eff",
                billing_key: "bill",
                fencing_epoch: 1,
                authority_revision: 1,
                policy_revision: 1,
                generation: 3,
                reserve_units: 1,
                deadline_ms: T0 + 30_000,
                now_ms: T0 + 25,
                is_retry: false,
                prior_outcome_ambiguous: false,
                reservation_id: None,
            },
        )?;
        assert!(matches!(denied, Verification::Denied("protected_mode")));
        Ok(())
    })
    .expect("drift and protected checks");
    host.shutdown();
}

fn dur_ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn ns_to_ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}

fn nearest_rank(samples: &[u64], pct: usize) -> u64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = (sorted.len() * pct).div_ceil(100).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

#[test]
fn queued_probe_waits_for_epoch_refusal_after_control_delay() {
    let (bundle, host, _, _) = setup_full_profile("qlink-hold", true);
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (probe_done, done_rx) = std::sync::mpsc::channel::<()>();
    let handle = host.handle.clone();
    let admitted = AtomicU64::new(0);
    let result = thread::scope(|scope| {
        let control = scope.spawn(|| {
            host.run(WorkClass::Control, "opk-ql-hold-control", move |tx| {
                let switched = do_switch_with_journal_tx(
                    tx,
                    &ch,
                    &root,
                    &auth,
                    SwitchSpec {
                        switch_op_key: "opk-ql-hold-switch",
                        expected_gen: SAFE_ID,
                        expected_epoch: 1,
                        target_gen: A_ID,
                        now_ms: T0 + 1,
                    },
                )?;
                entered_tx.send(()).expect("control entered");
                // Start the hold only once the real writer has admitted the probe.
                let deadline = Instant::now() + LIMIT;
                while handle.metrics().class(WorkClass::NewCommand).admitted_total == 0 {
                    assert!(Instant::now() < deadline, "probe not queued");
                    thread::yield_now();
                }
                assert_eq!(
                    done_rx.recv_timeout(PROBE_WAIT + Duration::from_millis(50)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout),
                    "probe completed before the switch could commit"
                );
                Ok(switched)
            })
        });
        entered_rx.recv_timeout(LIMIT).expect("control started");
        let pid = bundle.profile_id.clone();
        let result = submit_on_handle(
            &host.handle,
            &bundle.profile_id,
            WorkClass::NewCommand,
            "opk-ql-hold-probe",
            WaitMode::Probe(&admitted),
            move |tx| {
                let ctx = TrustedContext::new(OWNER, pid, 1).expect("ctx");
                verify_admission_epoch_tx(
                    tx,
                    &ctx,
                    Some(ExpectedGeneration {
                        generation_id: SAFE_ID,
                        generation_epoch: 1,
                    }),
                )
            },
        );
        drop(probe_done);
        assert_eq!(
            control.join().expect("control worker").expect("switch"),
            (A_ID.to_owned(), 2)
        );
        result
    });
    let metrics = host.handle.metrics();
    let probes = metrics.class(WorkClass::NewCommand);
    host.shutdown();
    expect_restore_code(result.expect("probe submitted").0, "admission_closed");
    assert_eq!(admitted.load(Ordering::SeqCst), 1);
    assert_eq!(probes.admitted_total, 1);
    assert_eq!(probes.rolled_back_before_commit, 1);
    assert_eq!(probes.cancelled_before_start, 0);
    assert_eq!(probes.uncertain_outcomes, 0);
    assert_eq!(probes.response_lost, 0);
    assert!(probes.wait_max_ns.expect("queue wait") >= dur_ns(PROBE_WAIT));
}

#[test]
fn queued_rollback_lt_1s_halts_old_epoch_finalgate_and_dispatch() {
    let (bundle, host, b_ver, b_seq) = setup_full_profile("qlink-1s", true);
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let pid = bundle.profile_id.clone();

    // Seed A(2), register unstarted #107 event at epoch 2, then warmup B(3) + confirm.
    let now = bundle.clock.tick(10);
    let old_evt_id = host
        .run(WorkClass::Control, "opk-ql-seed-0000001", move |tx| {
            let s1 = do_switch_with_journal_tx(
                tx,
                &ch,
                &root,
                &auth,
                SwitchSpec {
                    switch_op_key: "opk-ql-sw-a2-000001",
                    expected_gen: SAFE_ID,
                    expected_epoch: 1,
                    target_gen: A_ID,
                    now_ms: now,
                },
            )?;
            assert_eq!(s1, (A_ID.to_owned(), 2));
            let _ = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
            let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
            let eid = seed_atomic_outbox_event_tx(
                tx,
                &pid,
                ATOMIC_METHOD_APPEND_JOURNAL,
                "opk-q-disp-old-000001",
                "task.journal.appended",
            );
            assert_eq!(
                register_event_tx(
                    tx,
                    &ctx,
                    &EventSpec {
                        method: ATOMIC_METHOD_APPEND_JOURNAL,
                        operation_key: "opk-q-disp-old-000001",
                        event_id: &eid,
                        chain_id: "chain-q-old",
                        chain_seq: 1,
                        recipient: "local-rcpt",
                        action_sha256: action_fingerprint("local-rcpt", b"eff-q-old"),
                        effect_key: "eff-q-old",
                        billing_key: "bill-q",
                        dedup_window_ms: 10_000,
                        deadline_ms: T0 + 30_000,
                        max_attempts: 3,
                        base_backoff_ms: 100,
                        max_backoff_ms: 1_000,
                        reserve_units: 2,
                        fencing_epoch: 1,
                        authority_revision: 1,
                        policy_revision: 1,
                        expected_generation: 2,
                        now_ms: now,
                    },
                )?,
                RegistrationOutcome::Registered
            );
            let s2 = do_switch_with_journal_tx(
                tx,
                &ch,
                &root,
                &auth,
                SwitchSpec {
                    switch_op_key: "opk-ql-warmup-b3-01",
                    expected_gen: A_ID,
                    expected_epoch: 2,
                    target_gen: B_ID,
                    now_ms: now + 1,
                },
            )?;
            assert_eq!(s2, (B_ID.to_owned(), 3));
            let _ = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
            Ok(eid)
        })
        .expect("seed qlink scenario");

    let mark_calls = Arc::new(AtomicUsize::new(0));
    let req_map = Arc::new(Mutex::new(HashMap::new()));
    req_map.lock().unwrap_or_else(|e| e.into_inner()).insert(
        "opk-q-disp-old-000001".to_owned(),
        (
            admission_request(
                &bundle.profile_id,
                ROOT_GRANT_V1,
                BINDING_V1,
                b_ver,
                &bundle.policy_v1,
                "opk-q-disp-old-000001",
            ),
            b_ver,
            b_seq,
        ),
    );
    let inner_guard = FinalGateDispatchInner {
        requests: req_map,
        policy_store: Arc::clone(&bundle.policy_store),
        authorizer: Arc::clone(&bundle.authorizer),
        gate: bundle.gate.clone(),
        clock: Arc::clone(&bundle.clock),
        hmac_key: Arc::clone(&bundle.hmac_key),
        mark_calls: Arc::clone(&mark_calls),
    };

    let stop = Arc::new(AtomicBool::new(false));
    let observed_gen = Arc::new(AtomicU64::new(3));
    let admitted106 = Arc::new(AtomicU64::new(0));
    let admitted107 = Arc::new(AtomicU64::new(0));
    let old106_rejected = Arc::new(AtomicU64::new(0));
    let old107_rejected = Arc::new(AtomicU64::new(0));
    let queue_rejected = Arc::new(AtomicU64::new(0));
    let unexpected = Arc::new(AtomicU64::new(0));
    let exec_calls = Arc::new(AtomicU64::new(0));

    let mut workers = Vec::new();
    for tid in 0..4usize {
        let h = host.handle.clone();
        let pid = bundle.profile_id.clone();
        let ch = bundle.channel.clone();
        let ps = Arc::clone(&bundle.policy_store);
        let az = Arc::clone(&bundle.authorizer);
        let gt = bundle.gate.clone();
        let ck = Arc::clone(&bundle.clock);
        let hk = Arc::clone(&bundle.hmac_key);
        let pol = bundle.policy_v1.clone();
        let ig = inner_guard.clone();
        let eid = old_evt_id.clone();
        let stop = Arc::clone(&stop);
        let observed_gen = Arc::clone(&observed_gen);
        let admitted106 = Arc::clone(&admitted106);
        let admitted107 = Arc::clone(&admitted107);
        let old106_rejected = Arc::clone(&old106_rejected);
        let old107_rejected = Arc::clone(&old107_rejected);
        let queue_rejected = Arc::clone(&queue_rejected);
        let unexpected = Arc::clone(&unexpected);
        let exec_calls = Arc::clone(&exec_calls);
        workers.push(thread::spawn(move || {
            let mut iter: u64 = 0;
            let mut late = 0;
            // Only admit probes after the first measured rollback has committed.
            while !stop.load(Ordering::Relaxed) && observed_gen.load(Ordering::Acquire) == 3 {
                thread::yield_now();
            }
            while !stop.load(Ordering::Relaxed) {
                iter = iter.wrapping_add(1);
                let key = format!("opk-ql-w{tid}-{iter:012}");
                let started = Instant::now();
                if tid % 2 == 0 {
                    let req = admission_request(&pid, ROOT_GRANT_V1, BINDING_V1, b_ver, &pol, &key);
                    let f = freshness_for(&pid, BINDING_V1, b_ver, b_seq);
                    let ps = Arc::clone(&ps);
                    let az = Arc::clone(&az);
                    let gt = gt.clone();
                    let ck = Arc::clone(&ck);
                    let hk = Arc::clone(&hk);
                    match submit_on_handle(
                        &h,
                        &pid,
                        WorkClass::NewCommand,
                        &key,
                        WaitMode::Probe(&admitted106),
                        move |tx| {
                            admit_with_epoch_in_tx(
                                tx,
                                &ps,
                                &az,
                                &gt,
                                ck.as_ref(),
                                &hk,
                                &req,
                                f,
                                None,
                                ExpectedGeneration {
                                    generation_id: A_ID,
                                    generation_epoch: 2,
                                },
                            )
                        },
                    ) {
                        Ok((Ok(_), _)) => {
                            exec_calls.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok((Err(StorageError::TransactionFailed(ref m)), _))
                            if m == "restore:fencing_conflict"
                                || m == "restore:admission_closed" =>
                        {
                            old106_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(
                            QueueError::QueueFull
                            | QueueError::ByteLimitExceeded
                            | QueueError::SourceLimitExceeded
                            | QueueError::WaiterTimedOut,
                        ) => {
                            queue_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            eprintln!("#106 unexpected pre-admission rejection {err:?}");
                            unexpected.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok((Err(_), _)) => {
                            eprintln!("#106 unexpected transaction failure");
                            unexpected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    let try_gen = if iter.is_multiple_of(2) {
                        2
                    } else {
                        observed_gen.load(Ordering::Relaxed)
                    };
                    let ch = ch.clone();
                    let pid_inner = pid.clone();
                    let ig = ig.clone();
                    let eid = eid.clone();
                    let now = ck.now_ms();
                    match submit_on_handle(
                        &h,
                        &pid,
                        WorkClass::NewCommand,
                        &key,
                        WaitMode::Probe(&admitted107),
                        move |tx| {
                            let ctx = TrustedContext::new(OWNER, pid_inner, 1).expect("ctx");
                            let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
                            mark_attempt_tx(
                                tx,
                                &ctx,
                                &mut guard,
                                &MarkRequest {
                                    method: ATOMIC_METHOD_APPEND_JOURNAL,
                                    operation_key: "opk-q-disp-old-000001",
                                    event_id: &eid,
                                    executor_id: "exec-old",
                                    fencing_epoch: 1,
                                    authority_revision: 1,
                                    policy_revision: 1,
                                    expected_generation: try_gen,
                                    expected_attempt: 0,
                                    expected_deadline_ms: T0 + 30_000,
                                    recipient: "local-rcpt",
                                    action_sha256: action_fingerprint("local-rcpt", b"eff-q-old"),
                                    effect_key: "eff-q-old",
                                    billing_key: "bill-q",
                                    lease_ms: 5_000,
                                    now_ms: now,
                                },
                            )
                        },
                    ) {
                        Ok((Ok(AttemptDecision::Marked(_)), _)) => {
                            exec_calls.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok((
                            Ok(AttemptDecision::Refused(
                                "stale_generation" | "admission_closed" | "fencing_conflict",
                            )),
                            _,
                        )) => {
                            old107_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(
                            QueueError::QueueFull
                            | QueueError::ByteLimitExceeded
                            | QueueError::SourceLimitExceeded
                            | QueueError::WaiterTimedOut,
                        ) => {
                            queue_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            eprintln!("#107 unexpected pre-admission rejection {err:?}");
                            unexpected.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok((Err(_), _)) => {
                            eprintln!("#107 unexpected transaction failure");
                            unexpected.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok((Ok(AttemptDecision::Refused(_)), _)) => {
                            eprintln!("#107 unexpected refusal code");
                            unexpected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if started.elapsed() >= PROBE_WAIT {
                    late += 1;
                }
            }
            (iter, late)
        }));
    }

    let mut cur_gen = B_ID.to_owned();
    let mut cur_epoch = 3u64;
    let mut full_ns = Vec::with_capacity(QMEAS_SAMPLES);
    let mut queue_ns = Vec::with_capacity(QMEAS_SAMPLES);
    let mut commit_ns = Vec::with_capacity(QMEAS_SAMPLES);
    let mut window_end = None;

    let rollbacks = (0..QMEAS_SAMPLES).try_for_each(|idx| -> Result<(), &'static str> {
        let target = if cur_gen == A_ID { B_ID } else { A_ID };
        let key = format!("opk-ql-roll-{idx:06}");
        let key_inner = key.clone();
        let expected_gen = cur_gen.clone();
        let root = bundle.dir.path().to_path_buf();
        let ch = bundle.channel.clone();
        let auth = bundle.authority.clone();
        let now = bundle.clock.tick(1);
        let (res, timings) = submit_on_handle(
            &host.handle,
            &host.profile_id,
            WorkClass::Control,
            &key,
            WaitMode::Rollback,
            move |tx| {
                do_switch_with_journal_tx(
                    tx,
                    &ch,
                    &root,
                    &auth,
                    SwitchSpec {
                        switch_op_key: &key_inner,
                        expected_gen: &expected_gen,
                        expected_epoch: cur_epoch,
                        target_gen: target,
                        now_ms: now,
                    },
                )
            },
        )
        .map_err(|_| "rollback rejected before admission")?;
        let (next_gen, next_epoch) = res.map_err(|_| "rollback did not confirm a commit")?;
        if next_gen != target || next_epoch != cur_epoch + 1 {
            return Err("wrong generation or epoch");
        }
        observed_gen.store(next_epoch, Ordering::Release);
        let t = timings.ok_or("missing rollback timings")?;
        full_ns.push(dur_ns(t.full));
        queue_ns.push(dur_ns(t.queue));
        commit_ns.push(dur_ns(t.commit));
        cur_gen = next_gen;
        cur_epoch = next_epoch;
        // The writer can prioritize all remaining Control commands. Count probes
        // admitted before the last switch and verify their outcomes after join.
        if idx + 2 == QMEAS_SAMPLES {
            window_end = Some((
                admitted106.load(Ordering::SeqCst),
                admitted107.load(Ordering::SeqCst),
            ));
        }
        Ok(())
    });

    stop.store(true, Ordering::Relaxed);
    let mut submitted = 0;
    let mut late = 0;
    let mut worker_failures = 0;
    for w in workers {
        match w.join() {
            Ok((attempts, late_attempts)) => {
                submitted += attempts;
                late += late_attempts;
            }
            Err(_) => worker_failures += 1,
        }
    }
    let metrics = host.handle.metrics();
    let probes = metrics.class(WorkClass::NewCommand);
    if rollbacks.is_err() || worker_failures != 0 {
        let control = metrics.class(WorkClass::Control);
        eprintln!(
            "EPOCH_LINK_QMEAS completed={} worker_failures={worker_failures} \
             control_uncertain={} control_cancelled={} control_timeouts={} control_response_lost={} \
             submitted={submitted} probe_cancelled={} probe_uncertain={} probe_response_lost={}",
            full_ns.len(),
            control.uncertain_outcomes,
            control.cancelled_before_start,
            control.timeouts,
            control.response_lost,
            probes.cancelled_before_start,
            probes.uncertain_outcomes,
            probes.response_lost,
        );
        host.shutdown();
        rollbacks.expect("queued rollback");
        panic!("probe worker failed");
    }
    let (in_window106, in_window107) = window_end.expect("penultimate rollback");

    // Post-window check with admission explicitly open on final generation.
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let pid = bundle.profile_id.clone();
    let ps = Arc::clone(&bundle.policy_store);
    let az = Arc::clone(&bundle.authorizer);
    let gt = bundle.gate.clone();
    let ck = Arc::clone(&bundle.clock);
    let hk = Arc::clone(&bundle.hmac_key);
    let pol = bundle.policy_v1.clone();
    let ig = inner_guard;
    let now = bundle.clock.tick(10);
    host.run(WorkClass::Control, "opk-ql-final-chk-01", move |tx| {
        let confirmed = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
        assert_eq!(confirmed.1, cur_epoch);
        let req = admission_request(
            &pid,
            ROOT_GRANT_V1,
            BINDING_V1,
            b_ver,
            &pol,
            "opk-ql-final-106-1",
        );
        expect_restore_code(
            admit_with_epoch_in_tx(
                tx,
                &ps,
                &az,
                &gt,
                ck.as_ref(),
                &hk,
                &req,
                freshness_for(&pid, BINDING_V1, b_ver, b_seq),
                None,
                ExpectedGeneration {
                    generation_id: A_ID,
                    generation_epoch: 2,
                },
            ),
            "fencing_conflict",
        );
        let ctx = TrustedContext::new(OWNER, pid, 1).expect("ctx");
        let mut guard = EpochCheckedDispatchGuard::new(ch, ig);
        for (try_gen, expected) in [(2u64, "stale_generation"), (cur_epoch, "fencing_conflict")] {
            match mark_attempt_tx(
                tx,
                &ctx,
                &mut guard,
                &MarkRequest {
                    method: ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key: "opk-q-disp-old-000001",
                    event_id: &old_evt_id,
                    executor_id: "exec-old",
                    fencing_epoch: 1,
                    authority_revision: 1,
                    policy_revision: 1,
                    expected_generation: try_gen,
                    expected_attempt: 0,
                    expected_deadline_ms: T0 + 30_000,
                    recipient: "local-rcpt",
                    action_sha256: action_fingerprint("local-rcpt", b"eff-q-old"),
                    effect_key: "eff-q-old",
                    billing_key: "bill-q",
                    lease_ms: 5_000,
                    now_ms: now,
                },
            )? {
                AttemptDecision::Refused(code) => assert_eq!(code, expected),
                AttemptDecision::Marked(_) => panic!("old dispatch event ran after confirm"),
            }
        }
        Ok(())
    })
    .expect("post-window fencing checks");

    let full_max = full_ns.iter().copied().max().unwrap_or(0);
    let queue_max = queue_ns.iter().copied().max().unwrap_or(0);
    let commit_max = commit_ns.iter().copied().max().unwrap_or(0);
    let full_viol = full_ns.iter().filter(|&&ns| ns >= LIMIT_NS).count();
    let old106 = old106_rejected.load(Ordering::Relaxed);
    let old107 = old107_rejected.load(Ordering::Relaxed);
    let queue_rejected = queue_rejected.load(Ordering::Relaxed);
    let unexpected = unexpected.load(Ordering::Relaxed);
    let exec_calls = exec_calls.load(Ordering::SeqCst);
    println!(
        "EPOCH_LINK_QMEAS n={QMEAS_SAMPLES} full_p50_ms={:.3} full_p95_ms={:.3} \
         full_p99_ms={:.3} full_max_ms={:.3} queue_max_ms={:.3} commit_max_ms={:.3} \
         violations={full_viol} old106_rejected={old106} old107_rejected={old107} \
         queue_rejected={queue_rejected} unexpected={unexpected} exec_calls={exec_calls} mark_calls={} \
         submitted={submitted} probe_ge_200ms={late} admitted={} committed={} rolled_back={} \
         cancelled={} uncertain={} timeouts={} response_lost={} probe_queue_max_ns={:?} \
         admitted_in_window106={in_window106} admitted_in_window107={in_window107}",
        ns_to_ms(nearest_rank(&full_ns, 50)),
        ns_to_ms(nearest_rank(&full_ns, 95)),
        ns_to_ms(nearest_rank(&full_ns, 99)),
        ns_to_ms(full_max),
        ns_to_ms(queue_max),
        ns_to_ms(commit_max),
        mark_calls.load(Ordering::SeqCst),
        probes.admitted_total,
        probes.completed_committed,
        probes.rolled_back_before_commit,
        probes.cancelled_before_start,
        probes.uncertain_outcomes,
        probes.timeouts,
        probes.response_lost,
        probes.wait_max_ns,
    );
    assert_eq!(
        submitted,
        old106 + old107 + queue_rejected + unexpected + exec_calls
    );
    assert_eq!(probes.cancelled_before_start, 0);
    assert_eq!(probes.uncertain_outcomes, 0);
    assert_eq!(probes.timeouts, 0);
    assert_eq!(probes.response_lost, 0);
    assert_eq!(unexpected, 0);
    assert_eq!(exec_calls, 0);
    assert_eq!(mark_calls.load(Ordering::SeqCst), 0);
    // Only the two probe paths submit NewCommand. #106 rolls back its rejected
    // transaction, while #107 commits an explicit AttemptDecision::Refused.
    assert_eq!(probes.pre_admission.total_rejected, queue_rejected);
    assert_eq!(probes.admitted_total, old106 + old107);
    assert_eq!(probes.rolled_back_before_commit, old106);
    assert_eq!(probes.completed_committed, old107);
    assert_eq!(admitted106.load(Ordering::SeqCst), old106);
    assert_eq!(admitted107.load(Ordering::SeqCst), old107);
    assert!(old106 > 0, "expected concurrent old #106 rejections");
    assert!(old107 > 0, "expected concurrent old #107 rejections");
    assert!(
        in_window106 > 0,
        "no #106 probe admitted during rollback series"
    );
    assert!(
        in_window107 > 0,
        "no #107 probe admitted during rollback series"
    );
    assert_eq!(full_viol, 0, "rollback full exceeded 1s");
    assert!(full_max < LIMIT_NS, "full_max {full_max}ns >= {LIMIT_NS}ns");
    assert!(
        queue_max < LIMIT_NS,
        "queue_max {queue_max}ns >= {LIMIT_NS}ns"
    );
    assert!(
        commit_max < LIMIT_NS,
        "commit_max {commit_max}ns >= {LIMIT_NS}ns"
    );

    host.shutdown();
}

struct StaticHmacResolver {
    key_byte: u8,
}

impl DestinationTrustHmacKeyResolver for StaticHmacResolver {
    fn resolve_hmac_key(
        &self,
        _profile_id: &ProfileId,
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        DestinationTrustHmacKey::from_raw_bytes([self.key_byte; 32])
    }
}

#[test]
fn real_dispatch_service_enforces_epoch_link_on_first_launch_and_retry() {
    let (bundle, host, b_ver, b_seq) = setup_full_profile("real-svc", true);
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let pid = bundle.profile_id.clone();

    let op_unstarted = "opk-rs-unstart-001";
    let op_rw_closed_unsync = "opk-rs-rw-cu-00002";
    let op_rw_closed_sync = "opk-rs-rw-cs-00003";
    let op_unk_closed_sync = "opk-rs-unk-cs-0004";
    let op_unk_fence_a4 = "opk-rs-unk-fa4-005";
    let op_fresh_a4 = "opk-rs-fresh-a4-06";
    let op_rw_protected = "opk-rs-rw-prot-007";

    let now = bundle.clock.tick(10);
    let events = host
        .run(WorkClass::Control, "opk-rs-seed-0000001", move |tx| {
            let sw = do_switch_with_journal_tx(
                tx,
                &ch,
                &root,
                &auth,
                SwitchSpec {
                    switch_op_key: "opk-rs-sw-a2-00001",
                    expected_gen: SAFE_ID,
                    expected_epoch: 1,
                    target_gen: A_ID,
                    now_ms: now,
                },
            )?;
            assert_eq!(sw, (A_ID.to_owned(), 2));
            let confirmed = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
            assert_eq!(confirmed, (A_ID.to_owned(), 2));
            let mut ids = HashMap::new();
            for op in [
                op_unstarted,
                op_rw_closed_unsync,
                op_rw_closed_sync,
                op_unk_closed_sync,
                op_unk_fence_a4,
                op_fresh_a4,
                op_rw_protected,
            ] {
                let eid = seed_atomic_outbox_event_tx(
                    tx,
                    &pid,
                    TRUST_METHOD_USE,
                    op,
                    "domain_trust.dispatch_requested",
                );
                ids.insert(op.to_owned(), eid);
            }
            Ok(ids)
        })
        .expect("seed A(2) and real dispatch outbox events");
    host.shutdown();

    let ctx = || TrustedContext::new(OWNER, bundle.profile_id.clone(), 1).expect("ctx");
    let start_svc = || {
        let storage = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
        RealDispatchService::new(
            storage,
            bundle.gate.clone(),
            WriterConfig::default(),
            Arc::clone(&bundle.policy_store),
            Arc::new(InMemoryAuditSink::new(64)),
            Arc::new(StaticHmacResolver {
                key_byte: HMAC_KEY_BYTE,
            }),
            bundle.clock.clone(),
        )
        .expect("start RealDispatchService")
    };
    let make_req = |op_key: &str| {
        admission_request(
            &bundle.profile_id,
            ROOT_GRANT_V1,
            BINDING_V1,
            b_ver,
            &bundle.policy_v1,
            op_key,
        )
    };
    let make_freshness = || freshness_for(&bundle.profile_id, BINDING_V1, b_ver, b_seq);
    let make_spec = |op_key: &str, chain_id: &str, gen: u64, now_ms: u64| {
        let req = make_req(op_key);
        let validated = validate_request_facts(&req, T0).expect("valid facts");
        let action_sha256 =
            decode_action_sha256_hex(&validated.action_sha256).expect("action sha256");
        OwnedEventSpec {
            method: TRUST_METHOD_USE.to_owned(),
            operation_key: op_key.to_owned(),
            event_id: events[op_key].clone(),
            chain_id: chain_id.to_owned(),
            chain_seq: 1,
            recipient: format!("{}{}", req.prepared.origin, req.prepared.path),
            action_sha256,
            effect_key: format!("eff-{chain_id}"),
            billing_key: format!("bill-{chain_id}"),
            dedup_window_ms: 20_000,
            deadline_ms: req.deadline_ms,
            max_attempts: 3,
            base_backoff_ms: 10,
            max_backoff_ms: 50,
            reserve_units: req.request_budget.max_usd_micros as i64,
            fencing_epoch: 1,
            authority_revision: req.authority_revision,
            policy_revision: req.expected_policy.generation,
            expected_generation: gen,
            now_ms,
        }
    };
    let make_mark = |spec: &OwnedEventSpec, executor: &str, attempt: u64, gen: u64, now_ms: u64| {
        OwnedMarkRequest {
            method: spec.method.clone(),
            operation_key: spec.operation_key.clone(),
            event_id: spec.event_id.clone(),
            executor_id: executor.to_owned(),
            fencing_epoch: spec.fencing_epoch,
            authority_revision: spec.authority_revision,
            policy_revision: spec.policy_revision,
            expected_generation: gen,
            expected_attempt: attempt,
            expected_deadline_ms: spec.deadline_ms,
            recipient: spec.recipient.clone(),
            action_sha256: spec.action_sha256,
            effect_key: spec.effect_key.clone(),
            billing_key: spec.billing_key.clone(),
            lease_ms: 500,
            now_ms,
        }
    };
    let retry_facts = || OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(2, 10, 1_000, 1)),
        budget_expires_at_ms: Some(T0 + 10_000),
    };
    let advance_clock = |target: u64| {
        let cur = bundle.clock.now_ms();
        if target > cur {
            bundle.clock.tick(target - cur);
        }
        bundle.clock.now_ms()
    };
    let lookup = |op_key: &str| OperationLookup {
        owner_id: OWNER.to_owned(),
        profile_id: bundle.profile_id.as_str().to_owned(),
        method: TRUST_METHOD_USE.to_owned(),
        operation_key: op_key.to_owned(),
    };
    let event_next_ms = |svc: &RealDispatchService, op_key: &str| {
        svc.inspect_events(ctx(), 100)
            .expect("inspect events")
            .into_iter()
            .find(|ev| ev.event_id == events[op_key])
            .expect("event status")
            .next_attempt_ms
    };

    // Prepare epoch-2 unstarted, retry_wait, and unknown events through real RealDispatchService.
    let svc = start_svc();
    let now = bundle.clock.tick(10);
    let spec_unstarted = make_spec(op_unstarted, "rs-unstart", 2, now);
    let spec_rw_cu = make_spec(op_rw_closed_unsync, "rs-rw-cu", 2, now);
    let spec_rw_cs = make_spec(op_rw_closed_sync, "rs-rw-cs", 2, now);
    let spec_unk_cs = make_spec(op_unk_closed_sync, "rs-unk-cs", 2, now);
    let spec_unk_fa4 = make_spec(op_unk_fence_a4, "rs-unk-fa4", 2, now);
    for spec in [
        &spec_unstarted,
        &spec_rw_cu,
        &spec_rw_cs,
        &spec_unk_cs,
        &spec_unk_fa4,
    ] {
        assert_eq!(
            svc.register_event(
                ctx(),
                OwnedEventSpec {
                    method: spec.method.clone(),
                    operation_key: spec.operation_key.clone(),
                    event_id: spec.event_id.clone(),
                    chain_id: spec.chain_id.clone(),
                    chain_seq: spec.chain_seq,
                    recipient: spec.recipient.clone(),
                    action_sha256: spec.action_sha256,
                    effect_key: spec.effect_key.clone(),
                    billing_key: spec.billing_key.clone(),
                    dedup_window_ms: spec.dedup_window_ms,
                    deadline_ms: spec.deadline_ms,
                    max_attempts: spec.max_attempts,
                    base_backoff_ms: spec.base_backoff_ms,
                    max_backoff_ms: spec.max_backoff_ms,
                    reserve_units: spec.reserve_units,
                    fencing_epoch: spec.fencing_epoch,
                    authority_revision: spec.authority_revision,
                    policy_revision: spec.policy_revision,
                    expected_generation: spec.expected_generation,
                    now_ms: spec.now_ms,
                },
            )
            .expect("register event"),
            RegistrationOutcome::Registered
        );
    }

    for (spec, obs) in [
        (
            &spec_rw_cu,
            SendObservation::ConfirmedNotSent {
                code: "conn_refused",
                retry_after_ms: 10,
            },
        ),
        (
            &spec_rw_cs,
            SendObservation::ConfirmedNotSent {
                code: "conn_refused",
                retry_after_ms: 10,
            },
        ),
        (
            &spec_unk_cs,
            SendObservation::Ambiguous { code: "ack_lost" },
        ),
        (
            &spec_unk_fa4,
            SendObservation::Ambiguous { code: "ack_lost" },
        ),
    ] {
        let RealDeliveryOutcome::Observed {
            attempt_id,
            reservation_id,
            ..
        } = svc.mark_and_deliver(
            ctx(),
            make_mark(spec, "exec-a2", 0, 2, now),
            make_req(&spec.operation_key),
            make_freshness(),
            None,
            None,
            true,
            |_| obs,
        )
        else {
            panic!("expected observed attempt 1 for {}", spec.operation_key);
        };
        assert_eq!(
            reservation_id,
            budget_reservation_id(
                OWNER,
                bundle.profile_id.as_str(),
                TRUST_METHOD_USE,
                &spec.operation_key,
            )
        );
        assert_eq!(
            svc.record_outcome(
                ctx(),
                OwnedOutcomeReport {
                    method: spec.method.clone(),
                    operation_key: spec.operation_key.clone(),
                    event_id: spec.event_id.clone(),
                    attempt_id,
                    attempt_no: 1,
                    executor_id: "exec-a2".to_owned(),
                    fencing_epoch: 1,
                    observation: obs,
                },
                None,
                now + 1,
            )
            .expect("record attempt 1 outcome"),
            OutcomeDecision::Recorded
        );
    }
    let rw_cu_ready = event_next_ms(&svc, op_rw_closed_unsync);
    let rw_cs_ready = event_next_ms(&svc, op_rw_closed_sync);
    svc.shutdown_drain().expect("shutdown after A(2) setup");

    // 1a. Switch A(2) -> B(3) WITHOUT syncing dispatch generation (admission_open = 0).
    let mut storage = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    storage
        .with_transaction(|tx| {
            let st = switch_tx(
                tx,
                &bundle.channel,
                bundle.dir.path(),
                &SwitchRequest {
                    expected_generation_id: A_ID.to_owned(),
                    expected_epoch: 2,
                    target_generation_id: B_ID.to_owned(),
                },
                &bundle.authority,
            )?;
            assert_eq!(st.generation_epoch, 3);
            assert!(!st.admission_open);
            Ok(())
        })
        .expect("switch A(2) -> B(3) without dispatch sync");
    storage.close().expect("close after unsynced switch");

    let svc = start_svc();
    let retry_now = advance_clock(rw_cu_ready);
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_rw_cu, "exec-b3", 1, 2, retry_now),
            make_req(op_rw_closed_unsync),
            make_freshness(),
            Some(retry_facts()),
            Some(T0 + 10_000),
            true,
            |_| panic!("unsynced closed admission retry must not transmit"),
        ),
        RealDeliveryOutcome::Refused("admission_closed")
    ));
    svc.shutdown_drain().expect("shutdown after unsynced retry");

    // 1b. Sync dispatch generation to 3 while admission remains closed on B(3).
    let mut storage = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    let sync_now = bundle.clock.tick(1);
    storage
        .with_transaction(|tx| sync_dispatch_generation_if_present_tx(tx, &ctx(), sync_now))
        .expect("sync dispatch generation to 3");
    storage.close().expect("close after dispatch sync");

    let svc = start_svc();
    let retry_now = advance_clock(rw_cs_ready);
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_rw_cs, "exec-b3", 1, 3, retry_now),
            make_req(op_rw_closed_sync),
            make_freshness(),
            Some(retry_facts()),
            Some(T0 + 10_000),
            true,
            |_| panic!("synced closed admission retry_wait must not transmit"),
        ),
        RealDeliveryOutcome::Refused("admission_closed")
    ));
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_unk_cs, "exec-b3", 1, 3, retry_now),
            make_req(op_unk_closed_sync),
            make_freshness(),
            Some(retry_facts()),
            Some(T0 + 10_000),
            true,
            |_| panic!("synced closed admission unknown retry must not transmit"),
        ),
        RealDeliveryOutcome::Refused("admission_closed")
    ));
    svc.shutdown_drain().expect("shutdown after synced closed");

    // 2. Confirm B(3), switch B(3) -> A(4) (same digest A) with sync, and confirm A(4).
    let mut storage = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    let sw_now = bundle.clock.tick(10);
    storage
        .with_transaction(|tx| {
            let b_ok =
                do_boot_and_confirm_tx(tx, &bundle.channel, bundle.dir.path(), &bundle.authority);
            assert_eq!(b_ok, (B_ID.to_owned(), 3));
            let sw = do_switch_with_journal_tx(
                tx,
                &bundle.channel,
                bundle.dir.path(),
                &bundle.authority,
                SwitchSpec {
                    switch_op_key: "opk-rs-sw-a4-00001",
                    expected_gen: B_ID,
                    expected_epoch: 3,
                    target_gen: A_ID,
                    now_ms: sw_now,
                },
            )?;
            assert_eq!(sw, (A_ID.to_owned(), 4));
            let a_ok =
                do_boot_and_confirm_tx(tx, &bundle.channel, bundle.dir.path(), &bundle.authority);
            assert_eq!(a_ok, (A_ID.to_owned(), 4));
            Ok(())
        })
        .expect("B(3) -> A(4) confirmed");
    storage.close().expect("close after A(4) confirm");

    let svc = start_svc();
    let a4_now = bundle.clock.tick(10);
    // Counterexample 2: unstarted epoch-2 event cannot launch under expected_generation = 4.
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_unstarted, "exec-a4", 0, 4, a4_now),
            make_req(op_unstarted),
            make_freshness(),
            None,
            None,
            true,
            |_| panic!("old unstarted event must not transmit on A(4)"),
        ),
        RealDeliveryOutcome::Refused("fencing_conflict")
    ));
    assert!(svc
        .reservation_status(lookup(op_unstarted))
        .expect("unstarted rsv status")
        .is_none());

    // Counterexample 1b: unknown epoch-2 event cannot retry under confirmed A(4).
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_unk_fa4, "exec-a4", 1, 4, a4_now),
            make_req(op_unk_fence_a4),
            make_freshness(),
            Some(retry_facts()),
            Some(T0 + 10_000),
            true,
            |_| panic!("old unknown event must not retry on A(4)"),
        ),
        RealDeliveryOutcome::Refused("fencing_conflict")
    ));

    // Positive control on confirmed A(4): new event delivers once; setup Protected retry_wait.
    let spec_fresh_a4 = make_spec(op_fresh_a4, "rs-fresh-a4", 4, a4_now);
    let spec_rw_prot = make_spec(op_rw_protected, "rs-rw-prot", 4, a4_now);
    for spec in [&spec_fresh_a4, &spec_rw_prot] {
        assert_eq!(
            svc.register_event(
                ctx(),
                OwnedEventSpec {
                    method: spec.method.clone(),
                    operation_key: spec.operation_key.clone(),
                    event_id: spec.event_id.clone(),
                    chain_id: spec.chain_id.clone(),
                    chain_seq: spec.chain_seq,
                    recipient: spec.recipient.clone(),
                    action_sha256: spec.action_sha256,
                    effect_key: spec.effect_key.clone(),
                    billing_key: spec.billing_key.clone(),
                    dedup_window_ms: spec.dedup_window_ms,
                    deadline_ms: spec.deadline_ms,
                    max_attempts: spec.max_attempts,
                    base_backoff_ms: spec.base_backoff_ms,
                    max_backoff_ms: spec.max_backoff_ms,
                    reserve_units: spec.reserve_units,
                    fencing_epoch: spec.fencing_epoch,
                    authority_revision: spec.authority_revision,
                    policy_revision: spec.policy_revision,
                    expected_generation: spec.expected_generation,
                    now_ms: spec.now_ms,
                },
            )
            .expect("register A(4) event"),
            RegistrationOutcome::Registered
        );
    }
    let mut positive_transmits = 0usize;
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_fresh_a4, "exec-a4", 0, 4, a4_now),
            make_req(op_fresh_a4),
            make_freshness(),
            None,
            None,
            true,
            |_| {
                positive_transmits += 1;
                SendObservation::Ambiguous { code: "sent_a4" }
            },
        ),
        RealDeliveryOutcome::Observed { .. }
    ));
    assert_eq!(positive_transmits, 1);

    let prot_obs = SendObservation::ConfirmedNotSent {
        code: "conn_refused",
        retry_after_ms: 10,
    };
    let RealDeliveryOutcome::Observed {
        attempt_id: prot_att,
        ..
    } = svc.mark_and_deliver(
        ctx(),
        make_mark(&spec_rw_prot, "exec-a4", 0, 4, a4_now),
        make_req(op_rw_protected),
        make_freshness(),
        None,
        None,
        true,
        |_| prot_obs,
    )
    else {
        panic!("expected observed attempt 1 for protected-mode event");
    };
    assert_eq!(
        svc.record_outcome(
            ctx(),
            OwnedOutcomeReport {
                method: spec_rw_prot.method.clone(),
                operation_key: spec_rw_prot.operation_key.clone(),
                event_id: spec_rw_prot.event_id.clone(),
                attempt_id: prot_att,
                attempt_no: 1,
                executor_id: "exec-a4".to_owned(),
                fencing_epoch: 1,
                observation: prot_obs,
            },
            None,
            a4_now + 1,
        )
        .expect("record protected event retry_wait"),
        OutcomeDecision::Recorded
    );
    let rw_prot_ready = event_next_ms(&svc, op_rw_protected);
    svc.shutdown_drain().expect("shutdown after A(4) checks");

    // 3. Transition into Protected mode (epoch 5) and verify retry is blocked.
    let stale_auth = make_authority(
        bundle.profile_id.as_str(),
        &[&bundle.safe, &bundle.a, &bundle.b],
        INDEX_VERSION - 1,
    );
    let mut storage = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    let prot_now = advance_clock(rw_prot_ready);
    storage
        .with_transaction(|tx| {
            let dec = boot_begin_tx(tx, &bundle.channel, bundle.dir.path(), &stale_auth)?;
            assert_eq!(dec.mode, RestoreMode::Protected);
            assert_eq!(dec.generation_epoch, 5);
            sync_dispatch_generation_if_present_tx(tx, &ctx(), prot_now)
        })
        .expect("enter protected mode");
    storage.close().expect("close after protected mode");

    let svc = start_svc();
    assert!(matches!(
        svc.mark_and_deliver(
            ctx(),
            make_mark(&spec_rw_prot, "exec-p5", 1, 5, prot_now),
            make_req(op_rw_protected),
            make_freshness(),
            Some(retry_facts()),
            Some(T0 + 10_000),
            true,
            |_| panic!("protected mode retry must not transmit"),
        ),
        RealDeliveryOutcome::Refused("protected_mode")
    ));
    svc.shutdown_drain()
        .expect("shutdown after protected check");

    // 4. Verify persisted SQLCipher state across reopen (no generation hijack, reserves intact).
    let mut reopened = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    reopened
        .with_transaction(|tx| {
            let st = state_tx(tx, &bundle.channel)?;
            assert_eq!(st.mode, RestoreMode::Protected);
            assert_eq!(st.generation_epoch, 5);
            let dgen = tx
                .query_row(
                    "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(dgen, 5);
            for (op, state, attempt, gen, rsv_state, err_code) in [
                (
                    op_unstarted,
                    "pending",
                    0i64,
                    2i64,
                    "none",
                    "fencing_conflict",
                ),
                (
                    op_rw_closed_unsync,
                    "manual_reconcile",
                    1,
                    2,
                    "held",
                    "admission_closed",
                ),
                (
                    op_rw_closed_sync,
                    "manual_reconcile",
                    1,
                    2,
                    "held",
                    "admission_closed",
                ),
                (
                    op_unk_closed_sync,
                    "manual_reconcile",
                    1,
                    2,
                    "held",
                    "admission_closed",
                ),
                (
                    op_unk_fence_a4,
                    "manual_reconcile",
                    1,
                    2,
                    "held",
                    "fencing_conflict",
                ),
                (
                    op_rw_protected,
                    "manual_reconcile",
                    1,
                    4,
                    "held",
                    "protected_mode",
                ),
                (op_fresh_a4, "in_flight", 1, 4, "held", ""),
            ] {
                let row = tx.query_row(
                    "SELECT state, current_attempt, generation, reservation_state, last_error_code
                     FROM dispatch_events WHERE event_id = ?1;",
                    &[SqlValue::Text(events[op].clone())],
                )?;
                assert_eq!(
                    (
                        row.get_text(0)?,
                        row.get_i64(1)?,
                        row.get_i64(2)?,
                        row.get_text(3)?,
                        row.get_text(4)?,
                    ),
                    (state, attempt, gen, rsv_state, err_code),
                    "unexpected persisted state for {op}"
                );
                let rsv = budgets::reservation_status(tx, &lookup(op))?;
                if op == op_unstarted {
                    assert!(rsv.is_none(), "unstarted event must hold no reservation");
                } else {
                    assert_eq!(
                        rsv.expect("reservation present").state,
                        ReservationState::PossibleSend,
                        "unexpected reservation state for {op}"
                    );
                }
            }
            Ok(())
        })
        .expect("verify persisted real dispatch + epoch_link state");
    reopened.close().expect("close reopened");
}

#[test]
fn advance_generation_updates_first_byte_barrier_and_respects_restore_epoch() {
    let ctx = |pid: &ProfileId| TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
    let lookup = |pid: &ProfileId, op_key: &str| OperationLookup {
        owner_id: OWNER.to_owned(),
        profile_id: pid.as_str().to_owned(),
        method: TRUST_METHOD_USE.to_owned(),
        operation_key: op_key.to_owned(),
    };

    // Counterexample A: legacy dispatch profile (no #108) where advance_generation commits in the
    // COMMIT -> first-byte window must deny the paused generation-1 attempt before transmit.
    let dir = TempDir::new("adv-gen-barrier");
    let legacy_db = dir.join("legacy.db");
    let legacy_pid = ProfileId::new(format!("prof-adv-leg-{}", std::process::id())).expect("pid");
    let hmac_key =
        Arc::new(DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).expect("hmac key"));
    let (policy_store, _secret, policy_v1) = open_policy_store(dir.join("cedar-rev.json"));
    let authorizer = Arc::new(CedarAuthorizer::new(
        Arc::clone(&policy_store),
        Arc::new(InMemoryAuditSink::new(64)),
    ));
    let clock = Arc::new(MutableClock::new(T0));
    let leg_op = "opk-adv-leg-000001";

    let mut legacy_storage = open_db(&legacy_db, &legacy_pid, OpenMode::CreateNew);
    migrate_atomic(&mut legacy_storage, AtomicLimits::default()).expect("migrate atomic");
    let (leg_b_ver, leg_b_seq, leg_event_id) = legacy_storage
        .with_transaction(|tx| {
            for method in [TRUST_METHOD_GRANT, TRUST_METHOD_REVOKE, TRUST_METHOD_USE] {
                set_authority_tx(tx, OWNER, &legacy_pid, method, 1, false)?;
            }
            trust::migrate_domain_trust_bindings(tx)?;
            grants::ensure_grant_schema(tx)?;
            budgets::ensure_budget_schema(tx, legacy_pid.as_str())?;
            migrate_dispatch_tx(tx)?;
            let (b_ver, b_seq) = seed_binding(
                tx,
                &legacy_pid,
                &hmac_key,
                SeedBindingSpec {
                    binding_id: BINDING_V1,
                    grant_op_key: "opk-adv-bind-v1-0001",
                    approval_id: "l4-adv-v1",
                    policy: &policy_v1,
                    now_ms: T0,
                },
            );
            seed_root_grant(tx, &legacy_pid, &authorizer, ROOT_GRANT_V1, &policy_v1, T0);
            let event_id = seed_atomic_outbox_event_tx(
                tx,
                &legacy_pid,
                TRUST_METHOD_USE,
                leg_op,
                "domain_trust.dispatch_requested",
            );
            Ok((b_ver, b_seq, event_id))
        })
        .expect("seed legacy dispatch profile");
    legacy_storage.close().expect("close seeded legacy profile");

    let hook_fired = Arc::new(AtomicBool::new(false));
    let svc_slot: Arc<OnceLock<Weak<RealDispatchService>>> = Arc::new(OnceLock::new());
    let hook_fired_h = Arc::clone(&hook_fired);
    let svc_slot_h = Arc::clone(&svc_slot);
    let pid_h = legacy_pid.clone();
    let leg_svc = Arc::new(
        RealDispatchService::new_with_hooks(
            open_db(&legacy_db, &legacy_pid, OpenMode::OpenExisting),
            AdmissionGate::new(),
            WriterConfig::default(),
            Arc::clone(&policy_store),
            Arc::new(InMemoryAuditSink::new(64)),
            Arc::new(StaticHmacResolver {
                key_byte: HMAC_KEY_BYTE,
            }),
            clock.clone(),
            None,
            Some(Arc::new(move || {
                if hook_fired_h.swap(true, Ordering::SeqCst) {
                    return;
                }
                let s = svc_slot_h
                    .get()
                    .and_then(Weak::upgrade)
                    .expect("service alive in hook");
                assert_eq!(
                    s.advance_generation(
                        TrustedContext::new(OWNER, pid_h.clone(), 1).expect("hook ctx"),
                        1,
                        2,
                        T0 + 5,
                    )
                    .expect("advance generation in post-commit window"),
                    EpochDecision::Advanced
                );
            })),
        )
        .expect("start legacy RealDispatchService"),
    );
    let _ = svc_slot.set(Arc::downgrade(&leg_svc));

    let leg_req = admission_request(
        &legacy_pid,
        ROOT_GRANT_V1,
        BINDING_V1,
        leg_b_ver,
        &policy_v1,
        leg_op,
    );
    let leg_validated = validate_request_facts(&leg_req, T0).expect("valid legacy facts");
    let leg_action_sha =
        decode_action_sha256_hex(&leg_validated.action_sha256).expect("legacy action sha256");
    let leg_recipient = format!("{}{}", leg_req.prepared.origin, leg_req.prepared.path);
    assert_eq!(
        leg_svc
            .register_event(
                ctx(&legacy_pid),
                OwnedEventSpec {
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: leg_op.to_owned(),
                    event_id: leg_event_id.clone(),
                    chain_id: "adv-leg".to_owned(),
                    chain_seq: 1,
                    recipient: leg_recipient.clone(),
                    action_sha256: leg_action_sha,
                    effect_key: "eff-adv-leg".to_owned(),
                    billing_key: "bill-adv-leg".to_owned(),
                    dedup_window_ms: 20_000,
                    deadline_ms: leg_req.deadline_ms,
                    max_attempts: 3,
                    base_backoff_ms: 10,
                    max_backoff_ms: 50,
                    reserve_units: leg_req.request_budget.max_usd_micros as i64,
                    fencing_epoch: 1,
                    authority_revision: leg_req.authority_revision,
                    policy_revision: leg_req.expected_policy.generation,
                    expected_generation: 1,
                    now_ms: T0,
                },
            )
            .expect("register legacy event"),
        RegistrationOutcome::Registered
    );
    let RealDeliveryOutcome::BarrierDenied { proof, reason } = leg_svc.mark_and_deliver(
        ctx(&legacy_pid),
        OwnedMarkRequest {
            method: TRUST_METHOD_USE.to_owned(),
            operation_key: leg_op.to_owned(),
            event_id: leg_event_id,
            executor_id: "exec-leg-1".to_owned(),
            fencing_epoch: 1,
            authority_revision: leg_req.authority_revision,
            policy_revision: leg_req.expected_policy.generation,
            expected_generation: 1,
            expected_attempt: 0,
            expected_deadline_ms: leg_req.deadline_ms,
            recipient: leg_recipient,
            action_sha256: leg_action_sha,
            effect_key: "eff-adv-leg".to_owned(),
            billing_key: "bill-adv-leg".to_owned(),
            lease_ms: 500,
            now_ms: T0,
        },
        leg_req,
        freshness_for(&legacy_pid, BINDING_V1, leg_b_ver, leg_b_seq),
        None,
        None,
        true,
        |_| panic!("stale generation attempt must not transmit after advance_generation"),
    ) else {
        panic!("expected barrier denial after post-commit advance_generation");
    };
    assert!(hook_fired.load(Ordering::SeqCst));
    assert_eq!(reason, "stale_generation");
    assert_eq!(
        leg_svc
            .abort_confirmed_not_sent(
                ctx(&legacy_pid),
                TRUST_METHOD_USE.to_owned(),
                leg_op.to_owned(),
                proof,
                T0 + 6,
            )
            .expect("abort stale generation attempt"),
        AbortDecision::Cancelled
    );
    assert_eq!(
        leg_svc
            .reservation_status(lookup(&legacy_pid, leg_op))
            .expect("legacy rsv status")
            .expect("legacy rsv present")
            .state,
        ReservationState::Cancelled
    );
    assert_eq!(
        leg_svc
            .advance_generation(ctx(&legacy_pid), 2, 1, T0 + 7)
            .expect("refuse downgrade"),
        EpochDecision::Refused("invalid_generation")
    );
    Arc::try_unwrap(leg_svc)
        .ok()
        .expect("unique legacy service ref")
        .shutdown_drain()
        .expect("shutdown legacy service");

    // Counterexample B: initialized #108 profile must not let advance_generation outrun restore_meta
    // or leave dispatch_gen > restore_epoch; exact catch-up to restore_epoch remains allowed.
    let (bundle, host, _b_ver, _b_seq) = setup_full_profile("adv-gen-restore", true);
    let root = bundle.dir.path().to_path_buf();
    let ch = bundle.channel.clone();
    let auth = bundle.authority.clone();
    let now = bundle.clock.tick(10);
    host.run(WorkClass::Control, "opk-ag-init-a2-001", move |tx| {
        let sw = do_switch_with_journal_tx(
            tx,
            &ch,
            &root,
            &auth,
            SwitchSpec {
                switch_op_key: "opk-ag-sw-a2-00001",
                expected_gen: SAFE_ID,
                expected_epoch: 1,
                target_gen: A_ID,
                now_ms: now,
            },
        )?;
        assert_eq!(sw, (A_ID.to_owned(), 2));
        let confirmed = do_boot_and_confirm_tx(tx, &ch, &root, &auth);
        assert_eq!(confirmed, (A_ID.to_owned(), 2));
        Ok(())
    })
    .expect("seed confirmed A(2)");
    host.shutdown();

    let start_restore_svc = || {
        RealDispatchService::new(
            open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting),
            bundle.gate.clone(),
            WriterConfig::default(),
            Arc::clone(&bundle.policy_store),
            Arc::new(InMemoryAuditSink::new(64)),
            Arc::new(StaticHmacResolver {
                key_byte: HMAC_KEY_BYTE,
            }),
            bundle.clock.clone(),
        )
        .expect("start restore RealDispatchService")
    };

    let svc = start_restore_svc();
    assert_eq!(
        svc.advance_generation(ctx(&bundle.profile_id), 2, 5, now + 1)
            .expect("outrun 2->5"),
        EpochDecision::Refused("restore_epoch_mismatch")
    );
    assert_eq!(
        svc.advance_generation(ctx(&bundle.profile_id), 2, 3, now + 2)
            .expect("outrun 2->3"),
        EpochDecision::Refused("restore_epoch_mismatch")
    );
    assert_eq!(
        svc.advance_generation(ctx(&bundle.profile_id), 2, 1, now + 3)
            .expect("downgrade 2->1"),
        EpochDecision::Refused("invalid_generation")
    );
    expect_restore_code(
        svc.advance_generation(
            TrustedContext::new("other-owner", bundle.profile_id.clone(), 1).expect("other ctx"),
            2,
            3,
            now + 4,
        ),
        "forbidden_owner",
    );
    svc.shutdown_drain()
        .expect("shutdown after restore refusals");

    let mut storage = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    storage
        .with_transaction(|tx| {
            let st = state_tx(tx, &bundle.channel)?;
            assert_eq!(st.generation_epoch, 2);
            let dgen = tx
                .query_row(
                    "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(dgen, 2);
            assert_eq!(
                verify_admission_epoch_tx(tx, &ctx(&bundle.profile_id), None)?,
                Some(2)
            );
            sync_dispatch_generation_if_present_tx(tx, &ctx(&bundle.profile_id), now + 5)?;
            let sw = switch_tx(
                tx,
                &bundle.channel,
                bundle.dir.path(),
                &SwitchRequest {
                    expected_generation_id: A_ID.to_owned(),
                    expected_epoch: 2,
                    target_generation_id: B_ID.to_owned(),
                },
                &bundle.authority,
            )?;
            assert_eq!(sw.generation_epoch, 3);
            Ok(())
        })
        .expect("verify no drift and switch A(2)->B(3) without sync");
    storage.close().expect("close after unsynced switch");

    let svc = start_restore_svc();
    assert_eq!(
        svc.advance_generation(ctx(&bundle.profile_id), 2, 5, now + 6)
            .expect("outrun unsynced 2->5"),
        EpochDecision::Refused("restore_epoch_mismatch")
    );
    assert_eq!(
        svc.advance_generation(ctx(&bundle.profile_id), 2, 3, now + 7)
            .expect("catch up 2->3"),
        EpochDecision::Advanced
    );
    assert_eq!(
        svc.advance_generation(ctx(&bundle.profile_id), 2, 3, now + 8)
            .expect("stale expected after catch-up"),
        EpochDecision::Refused("stale_generation")
    );
    svc.shutdown_drain().expect("shutdown after catch-up");

    let mut reopened = open_db(&bundle.db_path, &bundle.profile_id, OpenMode::OpenExisting);
    reopened
        .with_transaction(|tx| {
            let dgen = tx
                .query_row(
                    "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            assert_eq!(dgen, 3);
            // Low-level dispatch::advance_generation_tx remains available for negative tests.
            assert_eq!(
                advance_generation_tx(tx, &ctx(&bundle.profile_id), 3, 5, now + 9)?,
                EpochDecision::Advanced
            );
            expect_restore_code(
                advance_dispatch_generation_checked_tx(
                    tx,
                    &ctx(&bundle.profile_id),
                    5,
                    6,
                    now + 10,
                ),
                "state_corrupt",
            );
            tx.execute("DROP TABLE restore_boot;", &[])?;
            expect_restore_code(
                advance_dispatch_generation_checked_tx(
                    tx,
                    &ctx(&bundle.profile_id),
                    5,
                    6,
                    now + 11,
                ),
                "state_corrupt",
            );
            tx.execute("DROP TABLE restore_artifact;", &[])?;
            tx.execute("DROP TABLE restore_build;", &[])?;
            tx.execute("DROP TABLE restore_meta;", &[])?;
            tx.execute("DROP TABLE restore_journal;", &[])?;
            expect_restore_code(
                advance_dispatch_generation_checked_tx(
                    tx,
                    &ctx(&bundle.profile_id),
                    5,
                    6,
                    now + 12,
                ),
                "not_initialized",
            );
            Ok(())
        })
        .expect("verify fail-closed drift and missing/partial restore tables");
    reopened.close().expect("close reopened");
}
