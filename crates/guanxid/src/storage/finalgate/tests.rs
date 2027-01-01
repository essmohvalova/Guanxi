//! Unit and concurrency tests for the `#106` final admission barrier on real SQLCipher,
//! `ProfileWriter`, `AdmissionGate`, `PolicyStore`/Cedar (`#80`/`#85`), `storage::trust` (`#103`),
//! `storage::grants` (`#104`), and `storage::budgets` (`#105`), with zero network effects.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::thread;

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};

use crate::authorization::{
    sha256_bytes, stage_and_validate, standard_policy_bundle_candidate,
    standard_trusted_policy_config, to_lower_hex, InMemoryAuditSink, OwnerContext, PolicyClock,
    PolicyStore, RevocationTarget, SecretKey,
};
use crate::storage::atomic::{migrate as migrate_atomic, set_authority_tx, AtomicLimits};
use crate::storage::budgets::{
    self, AccountKind, BudgetAccountRef, BudgetUsage, CancelOutcome, CancelProof,
    CancelReservationRequest, ConfirmOutcome, ConfirmUsageRequest, OperationLookup,
    ReservationState, TrustedSource, TrustedTariff,
};
use crate::storage::grants::{
    self, ChildGrantRequest, GrantConstraints, PolicyBinding, RevocationKind, RevokeGrantRequest,
    RootGrantRequest, TrustedActorBinding, TrustedAuthority,
};
use crate::storage::trust::{
    self, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver, GrantDomainTrustBindingRequest,
    IndependentTrustFreshness, L4GrantConsent, TrustCommandEnvelope, TrustFreshness,
    TRUST_METHOD_GRANT, TRUST_METHOD_REVOKE, TRUST_METHOD_USE,
};
use crate::storage::{
    AdmissionGate, OpenMode, OperationKey, ProfileId, ProfileResolver, ProfileStorage,
    ResolvedProfile, SqlValue, StorageConfig, StorageError, StorageKey, WriterConfig,
};

use super::{
    capture_preflight_snapshot, ControlledExecutor, DispatchTargetKind, ExecutorOutcome,
    ExpectedOperationFacts, FinalAdmissionFaultHook, FinalAdmissionFaultPoint,
    FinalAdmissionOutcome, FinalAdmissionRequest, FinalAdmissionService, FinalDenyCode,
    OutboxRetryFacts, PreparedExecutorRequest, TrustedChannelFacts, VerifiedDispatchAction,
};

mod binding_version_transition;

const T0: u64 = 1_766_500_000_000;
const HOUR_MS: u64 = 3_600_000;
const ISSUER: &str = "finalgate-test-issuer";
const KEY_ID: &str = "finalgate-test-key";
const OWNER_USER: &str = "owner-local";
const NODE_ID: &str = "node-local-1";
const BINDING_ID: &str = "tofu-shop-1";
const ROOT_GRANT_ID: &str = "grant-root-1";
const SQLCIPHER_KEY_BYTE: u8 = 0x33;
const HMAC_KEY_BYTE: u8 = 0x67;
const WRONG_HMAC_KEY_BYTE: u8 = 0x99;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static PROFILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_profile_id() -> ProfileId {
    let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
    ProfileId::new(format!("profile-finalgate-{}-{seq}", std::process::id())).unwrap()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("gx-finalgate-{}-{seq}-{tag}", std::process::id()));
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
        panic!("exhausted temp dir names");
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("profile.db")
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

struct StaticHmacResolver {
    seed: Option<u8>,
}

impl DestinationTrustHmacKeyResolver for StaticHmacResolver {
    fn resolve_hmac_key(
        &self,
        _profile_id: &ProfileId,
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        match self.seed {
            Some(byte) => DestinationTrustHmacKey::from_raw_bytes([byte; 32]),
            None => Err(StorageError::KeyUnavailable(
                "synthetic keychain unavailable".to_owned(),
            )),
        }
    }
}

struct MutableClock {
    now_ms: AtomicU64,
}

impl MutableClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }

    fn set(&self, now_ms: u64) {
        self.now_ms.store(now_ms, Ordering::SeqCst);
    }
}

impl PolicyClock for MutableClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct RecordingExecutor {
    calls: AtomicUsize,
    lose_response: AtomicBool,
    captured: Mutex<Vec<VerifiedDispatchAction>>,
}

impl RecordingExecutor {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            lose_response: AtomicBool::new(false),
            captured: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn captured(&self) -> Vec<VerifiedDispatchAction> {
        self.captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ControlledExecutor for RecordingExecutor {
    fn dispatch(&self, action: VerifiedDispatchAction) -> ExecutorOutcome {
        let seq = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let actual_usage = BudgetUsage {
            usd_micros: action.request_budget.max_usd_micros,
            tokens: action.request_budget.max_tokens,
            wall_time_ms: 100,
            steps: u64::from(action.request_budget.max_steps),
        };
        self.captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(action);
        if self.lose_response.load(Ordering::SeqCst) {
            return ExecutorOutcome::ResponseLost;
        }
        ExecutorOutcome::Delivered {
            confirmation_id: format!("ack-{seq}"),
            actual_usage,
        }
    }
}

fn sha_tag(tag: &str) -> String {
    to_lower_hex(&sha256_bytes(tag.as_bytes()))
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
        user_id: OWNER_USER.to_owned(),
        profile_id: profile.to_owned(),
        project_id: None,
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
    }
}

fn actor_binding(profile: &str, recipient: &str) -> TrustedActorBinding {
    TrustedActorBinding {
        owner_user_id: OWNER_USER.to_owned(),
        profile_id: profile.to_owned(),
        project_id: None,
        session_id: "sess-1".to_owned(),
        task_id: "task-1".to_owned(),
        node_id: NODE_ID.to_owned(),
        area_id: "area-1".to_owned(),
        recipient_id: recipient.to_owned(),
        executor_id: "exec-local".to_owned(),
        executor_version: "1.0.0".to_owned(),
        artifact_sha256: sha_tag("artifact-1"),
    }
}

fn make_policy_store() -> (Arc<PolicyStore>, PolicyBinding, SecretKey) {
    let secret = SecretKey::new(b"finalgate-synthetic-signing-key-32b".to_vec()).unwrap();
    let store = Arc::new(PolicyStore::new_in_memory());
    let candidate = standard_policy_bundle_candidate(
        "finalgate-v1",
        1,
        ISSUER,
        KEY_ID,
        &secret,
        T0 - 1_000,
        T0 + 2 * HOUR_MS,
    );
    let cfg = standard_trusted_policy_config(ISSUER, KEY_ID, secret.clone(), T0, 24 * HOUR_MS);
    let validated = stage_and_validate(&cfg, candidate).expect("valid policy bundle");
    let gen = store.publish(validated, T0).expect("publish policy");
    let binding = PolicyBinding {
        generation: gen.generation,
        bundle_sha256: gen.bundle_sha256.clone(),
    };
    (store, binding, secret)
}

struct TestEnv {
    profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    policy: PolicyBinding,
    signing_secret: SecretKey,
    admission_gate: AdmissionGate,
    clock: Arc<MutableClock>,
    binding_version: u64,
    binding_row_seq: u64,
    service: Option<FinalAdmissionService>,
    // Drop last: FIFO drops `service` (joining writer and releasing OwnerGuard) first.
    _dir: TempDir,
}

struct EnvOpts {
    origin: &'static str,
    methods: Vec<&'static str>,
    prefixes: Vec<&'static str>,
    classes: Vec<DataSensitivityClass>,
    binding_limit: BudgetEnvelope,
    root_limit: BudgetEnvelope,
    root_expires_at_ms: u64,
    allow_sensitive: bool,
    hmac_seed: Option<u8>,
    tamper_hmac: bool,
    seed_children: Vec<(&'static str, &'static str)>,
    fault_hook: Option<FinalAdmissionFaultHook>,
}

impl Default for EnvOpts {
    fn default() -> Self {
        Self {
            origin: "https://shop.example.com",
            methods: vec!["GET"],
            prefixes: vec!["/reports"],
            classes: vec![DataSensitivityClass::PersonalPii],
            binding_limit: budget(10, 100, 60_000, 10),
            root_limit: budget(100, 1_000, 120_000, 100),
            root_expires_at_ms: T0 + HOUR_MS,
            allow_sensitive: false,
            hmac_seed: Some(HMAC_KEY_BYTE),
            tamper_hmac: false,
            seed_children: Vec::new(),
            fault_hook: None,
        }
    }
}

impl TestEnv {
    fn new(tag: &str, opts: EnvOpts) -> Self {
        let dir = TempDir::new(tag);
        let profile_id = next_profile_id();
        let (policy_store, policy, signing_secret) = make_policy_store();
        let admission_gate = AdmissionGate::new();
        let clock = Arc::new(MutableClock::new(T0));
        let audit_sink = Arc::new(InMemoryAuditSink::new(64));

        let mut storage = ProfileStorage::open(
            &StaticResolver {
                path: dir.db_path(),
            },
            profile_id.clone(),
            OpenMode::CreateNew,
            StorageConfig::default(),
        )
        .expect("open sqlcipher");

        migrate_atomic(&mut storage, AtomicLimits::default()).expect("migrate atomic");
        let hmac_key = DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).unwrap();
        let owner = owner_ctx(profile_id.as_str());
        let trust_ctx = crate::storage::atomic::TrustedContext::new(
            owner.user_id.clone(),
            profile_id.clone(),
            1,
        )
        .unwrap();

        let (binding_version, binding_row_seq) = storage
            .with_transaction(|tx| {
                for method in [
                    TRUST_METHOD_GRANT,
                    TRUST_METHOD_REVOKE,
                    TRUST_METHOD_USE,
                    grants::GRANT_METHOD_REVOKE,
                ] {
                    set_authority_tx(tx, OWNER_USER, &profile_id, method, 1, false)?;
                }
                trust::migrate_domain_trust_bindings(tx)?;
                grants::ensure_grant_schema(tx)?;
                budgets::ensure_budget_schema(tx, profile_id.as_str())?;

                let binding = DomainTrustBinding {
                    binding_id: BINDING_ID.to_owned(),
                    origin: opts.origin.to_owned(),
                    peer_scope: PeerTrustScope::OwnerLocalOnly,
                    allowed_classes: opts.classes.clone(),
                    allowed_methods: opts.methods.iter().map(|s| (*s).to_owned()).collect(),
                    path_prefixes: opts.prefixes.iter().map(|s| (*s).to_owned()).collect(),
                    max_budget: Some(opts.binding_limit),
                    approved_by: "touch_id".to_owned(),
                    verified_at_ms: T0,
                    expires_at_ms: Some(T0 + HOUR_MS),
                    policy_sha256: Some(policy.bundle_sha256.clone()),
                    revoked: false,
                };
                let consent = L4GrantConsent::synthetic_for_test(
                    &owner.user_id,
                    profile_id.as_str(),
                    1,
                    &binding,
                    "l4-appr-1",
                    T0,
                )?;
                let op_key = OperationKey::new("grant-binding-op-1").unwrap();
                let env = TrustCommandEnvelope {
                    ctx: &trust_ctx,
                    owner: &owner,
                    profile_id: &profile_id,
                    operation_key: &op_key,
                    params_schema_version: 1,
                };
                let granted = trust::grant_domain_binding(
                    tx,
                    &env,
                    &hmac_key,
                    &GrantDomainTrustBindingRequest {
                        expected_version: 0,
                        new_version: 1,
                        binding,
                    },
                    &consent,
                    T0,
                )?;
                if opts.tamper_hmac {
                    tx.execute(
                        "UPDATE domain_trust_bindings SET row_hmac = ?1 WHERE binding_id = ?2;",
                        &[
                            SqlValue::Blob(vec![0xaa; 32]),
                            SqlValue::Text(BINDING_ID.to_owned()),
                        ],
                    )?;
                }

                let authorizer = Arc::new(crate::authorization::CedarAuthorizer::new(
                    Arc::clone(&policy_store),
                    Arc::new(InMemoryAuditSink::new(16)),
                ));
                let authority = TrustedAuthority::bind(profile_id.as_str())?;
                grants::mint_root_grant(
                    tx,
                    &authorizer,
                    &authority,
                    &RootGrantRequest {
                        grant_id: ROOT_GRANT_ID.to_owned(),
                        binding: actor_binding(profile_id.as_str(), "exec-local"),
                        max_trust: TrustLevel::L4,
                        allowed_paths: Vec::new(),
                        budget: opts.root_limit,
                        expires_at_ms: Some(opts.root_expires_at_ms),
                        constraints: GrantConstraints {
                            allowed_actions: vec![ActionClass::ExternalWrite],
                            allowed_egress: vec![EgressZone::AllowlistedExternal],
                            inherited_taint: TaintLevel::CleanUserIntent,
                            owner_local_only: true,
                            allow_sensitive_transfer: opts.allow_sensitive,
                            can_delegate: true,
                        },
                    },
                    &policy,
                    T0,
                )?;
                let root_caller = actor_binding(profile_id.as_str(), "exec-local");
                for (child_id, recipient_id) in &opts.seed_children {
                    grants::mint_child_grant(
                        tx,
                        &authorizer,
                        &root_caller,
                        &ChildGrantRequest {
                            parent_grant_id: ROOT_GRANT_ID.to_owned(),
                            parent_version: 1,
                            requested_grant_id: (*child_id).to_owned(),
                            recipient: actor_binding(profile_id.as_str(), recipient_id),
                            max_trust: TrustLevel::L3,
                            allowed_paths: Vec::new(),
                            budget: opts.root_limit,
                            expires_at_ms: Some(opts.root_expires_at_ms),
                            constraints: GrantConstraints {
                                allowed_actions: vec![ActionClass::ExternalWrite],
                                allowed_egress: vec![EgressZone::AllowlistedExternal],
                                inherited_taint: TaintLevel::CleanUserIntent,
                                owner_local_only: true,
                                allow_sensitive_transfer: opts.allow_sensitive,
                                can_delegate: false,
                            },
                        },
                        &policy,
                        T0,
                    )?;
                }
                Ok((granted.version, granted.row_sequence))
            })
            .expect("seed sqlcipher profile");

        let service = FinalAdmissionService::new_with_fault_hook(
            storage,
            admission_gate.clone(),
            WriterConfig::default(),
            Arc::clone(&policy_store),
            audit_sink,
            Arc::new(StaticHmacResolver {
                seed: opts.hmac_seed,
            }),
            clock.clone(),
            opts.fault_hook,
        )
        .expect("start finalgate service");

        Self {
            _dir: dir,
            profile_id,
            policy_store,
            policy,
            signing_secret,
            admission_gate,
            clock,
            binding_version,
            binding_row_seq,
            service: Some(service),
        }
    }

    fn service(&self) -> &FinalAdmissionService {
        self.service.as_ref().expect("service running")
    }

    fn freshness(&self) -> TrustFreshness {
        TrustFreshness::Independent(
            IndependentTrustFreshness::from_independent_source(
                OWNER_USER,
                self.profile_id.as_str(),
                BINDING_ID,
                self.binding_version,
                self.binding_row_seq,
                false,
                None,
            )
            .unwrap(),
        )
    }

    fn base_request(
        &self,
        op_key: &str,
        method: &str,
        path: &str,
        amount_usd: u64,
    ) -> FinalAdmissionRequest {
        let req_budget = budget(amount_usd, 10, 1_000, 1);
        let owner = owner_ctx(self.profile_id.as_str());
        let actor = actor_binding(self.profile_id.as_str(), "exec-local");
        let intent = "read:Reports".to_owned();
        let body_sha = sha_tag("body-1");
        FinalAdmissionRequest {
            channel: TrustedChannelFacts {
                owner,
                profile_id: self.profile_id.clone(),
                node_id: NODE_ID.to_owned(),
                actor,
            },
            prepared: PreparedExecutorRequest {
                origin: "https://shop.example.com".to_owned(),
                method: method.to_owned(),
                path: path.to_owned(),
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
                method: method.to_owned(),
                path: path.to_owned(),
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
            grant_id: ROOT_GRANT_ID.to_owned(),
            expected_grant_version: 1,
            binding_id: BINDING_ID.to_owned(),
            expected_binding_version: self.binding_version,
            expected_policy: self.policy.clone(),
            authority_revision: 1,
            operation_key: OperationKey::new(op_key).unwrap(),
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

    fn shutdown_and_reopen(&mut self) -> ProfileStorage {
        if let Some(svc) = self.service.take() {
            svc.shutdown_drain().expect("shutdown writer");
        }
        ProfileStorage::open(
            &StaticResolver {
                path: self._dir.db_path(),
            },
            self.profile_id.clone(),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen sqlcipher")
    }

    fn publish_next_policy(&self, bundle_ver: &str, seq: u64) -> PolicyBinding {
        let candidate = standard_policy_bundle_candidate(
            bundle_ver,
            seq,
            ISSUER,
            KEY_ID,
            &self.signing_secret,
            T0 - 500,
            T0 + 3 * HOUR_MS,
        );
        let cfg = standard_trusted_policy_config(
            ISSUER,
            KEY_ID,
            self.signing_secret.clone(),
            T0,
            24 * HOUR_MS,
        );
        let validated = stage_and_validate(&cfg, candidate).expect("valid next bundle");
        let gen = self
            .policy_store
            .publish(validated, T0)
            .expect("publish next");
        PolicyBinding {
            generation: gen.generation,
            bundle_sha256: gen.bundle_sha256.clone(),
        }
    }
}

fn assert_denied(outcome: FinalAdmissionOutcome, expected: FinalDenyCode) {
    match outcome {
        FinalAdmissionOutcome::Denied { code, .. } => assert_eq!(code, expected),
        other => panic!("expected Denied({expected:?}), got {other:?}"),
    }
}

// =========================================================================
// H1: Mandatory facts, origin, method, path, intent, HMAC, versions, TTL
// =========================================================================

#[test]
fn h1_missing_mandatory_facts_deny_before_release() {
    let env = TestEnv::new("h1-missing", EnvOpts::default());
    let exec = RecordingExecutor::new();

    let mut no_class = env.base_request("op-no-cls", "GET", "/reports", 2);
    no_class.expected.sensitivity_class = None;
    assert_denied(
        env.service()
            .admit_and_dispatch(no_class, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut no_taint_flag = env.base_request("op-no-tf", "GET", "/reports", 2);
    no_taint_flag.expected.taint_fact_present = false;
    assert_denied(
        env.service()
            .admit_and_dispatch(no_taint_flag, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut no_taint_val = env.base_request("op-no-tv", "GET", "/reports", 2);
    no_taint_val.expected.taint_level = None;
    assert_denied(
        env.service()
            .admit_and_dispatch(no_taint_val, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut empty_origin = env.base_request("op-no-orig", "GET", "/reports", 2);
    empty_origin.prepared.origin.clear();
    assert_denied(
        env.service()
            .admit_and_dispatch(empty_origin, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut empty_method = env.base_request("op-no-meth", "GET", "/reports", 2);
    empty_method.prepared.method.clear();
    assert_denied(
        env.service()
            .admit_and_dispatch(empty_method, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut empty_path = env.base_request("op-no-path", "GET", "/reports", 2);
    empty_path.prepared.path.clear();
    assert_denied(
        env.service()
            .admit_and_dispatch(empty_path, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut empty_intent = env.base_request("op-no-int", "GET", "/reports", 2);
    empty_intent.prepared.operation_intent.clear();
    assert_denied(
        env.service()
            .admit_and_dispatch(empty_intent, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    let mut bad_body = env.base_request("op-bad-body", "GET", "/reports", 2);
    bad_body.prepared.body_sha256 = "not-sha".to_owned();
    assert_denied(
        env.service()
            .admit_and_dispatch(bad_body, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );

    assert_eq!(exec.count(), 0);
}

#[test]
fn h1_origin_port_subdomain_scheme_rejected() {
    let env = TestEnv::new("h1-origin", EnvOpts::default());
    let exec = RecordingExecutor::new();

    for bad_origin in [
        "https://shop.example.com:8443",
        "https://shop.example.com:443",
        "https://sub.shop.example.com",
        "http://shop.example.com",
        "HTTPS://shop.example.com",
        "https://shop.example.com/reports",
    ] {
        let mut req = env.base_request("op-bad-origin", "GET", "/reports", 2);
        req.prepared.origin = bad_origin.to_owned();
        req.expected.origin = bad_origin.to_owned();
        assert_denied(
            env.service()
                .admit_and_dispatch(req, env.freshness(), &exec),
            FinalDenyCode::InvalidOrigin,
        );
    }
    assert_eq!(exec.count(), 0);
}

#[test]
fn h1_expired_ttl_bad_hmac_stale_policy_and_binding_version_rejected() {
    let exec = RecordingExecutor::new();

    // Tampered HMAC in SQLCipher.
    let bad_hmac = TestEnv::new(
        "h1-hmac",
        EnvOpts {
            tamper_hmac: true,
            ..EnvOpts::default()
        },
    );
    let req = bad_hmac.base_request("op-hmac", "GET", "/reports", 2);
    assert_denied(
        bad_hmac
            .service()
            .admit_and_dispatch(req, bad_hmac.freshness(), &exec),
        FinalDenyCode::HmacOrBindingInvalid,
    );

    // Wrong HMAC key.
    let wrong_key = TestEnv::new(
        "h1-wkey",
        EnvOpts {
            hmac_seed: Some(WRONG_HMAC_KEY_BYTE),
            ..EnvOpts::default()
        },
    );
    let req = wrong_key.base_request("op-wkey", "GET", "/reports", 2);
    assert_denied(
        wrong_key
            .service()
            .admit_and_dispatch(req, wrong_key.freshness(), &exec),
        FinalDenyCode::HmacOrBindingInvalid,
    );

    // Unverified freshness, stale binding version, expired TTL, stale policy generation.
    let env = TestEnv::new("h1-stale", EnvOpts::default());
    let req_unv = env.base_request("op-unv", "GET", "/reports", 2);
    assert_denied(
        env.service()
            .admit_and_dispatch(req_unv, TrustFreshness::Unverified, &exec),
        FinalDenyCode::HmacOrBindingInvalid,
    );

    let mut req_bver = env.base_request("op-bver", "GET", "/reports", 2);
    req_bver.expected_binding_version = 99;
    assert_denied(
        env.service()
            .admit_and_dispatch(req_bver, env.freshness(), &exec),
        FinalDenyCode::PreflightMismatch,
    );

    let mut req_exp = env.base_request("op-exp", "GET", "/reports", 2);
    env.clock.set(T0 + HOUR_MS);
    req_exp.deadline_ms = T0 + HOUR_MS + 10_000;
    assert_denied(
        env.service()
            .admit_and_dispatch(req_exp, env.freshness(), &exec),
        FinalDenyCode::DeadlineExpired,
    );
    env.clock.set(T0);

    let _next = env.publish_next_policy("finalgate-v2", 2);
    let req_stale_pol = env.base_request("op-spol", "GET", "/reports", 2);
    assert_denied(
        env.service()
            .admit_and_dispatch(req_stale_pol, env.freshness(), &exec),
        FinalDenyCode::PolicyMismatchOrFault,
    );

    assert_eq!(exec.count(), 0);
}

#[test]
fn h1_allowed_methods_forbids_post_when_only_get_allowed() {
    let env = TestEnv::new("h1-method", EnvOpts::default());
    let exec = RecordingExecutor::new();

    let post = env.base_request("op-post", "POST", "/reports", 2);
    assert_denied(
        env.service()
            .admit_and_dispatch(post, env.freshness(), &exec),
        FinalDenyCode::InvalidMethod,
    );
    assert_eq!(exec.count(), 0);

    let get = env.base_request("op-get", "GET", "/reports", 2);
    assert!(matches!(
        env.service()
            .admit_and_dispatch(get, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);
}

#[test]
fn h1_path_prefixes_segment_boundaries_and_rfc3986() {
    let env = TestEnv::new("h1-paths", EnvOpts::default());
    let exec = RecordingExecutor::new();

    for bad_path in [
        "/reports-old",
        "/reports/../admin",
        "/reports/%2e%2e/admin",
        "/reports/%2E%2E/admin",
        "/reports/%2fadmin",
        "/reports/%2Fadmin",
        "/reports//a",
        "/reports;v=1",
        "/reports?a=1",
        "/reports#frag",
        "/reports\\a",
        "/",
    ] {
        let req = env.base_request("op-bad-path", "GET", bad_path, 1);
        assert_denied(
            env.service()
                .admit_and_dispatch(req, env.freshness(), &exec),
            FinalDenyCode::InvalidPath,
        );
    }
    assert_eq!(exec.count(), 0);

    for (idx, ok_path) in ["/reports", "/reports/a"].into_iter().enumerate() {
        let req = env.base_request(&format!("op-ok-path-{idx}"), "GET", ok_path, 1);
        assert!(matches!(
            env.service()
                .admit_and_dispatch(req, env.freshness(), &exec),
            FinalAdmissionOutcome::Delivered { .. }
        ));
    }
    assert_eq!(exec.count(), 2);
}

#[test]
fn h1_graphql_distinct_sensitive_operations_require_intent_and_body_match() {
    let env = TestEnv::new(
        "h1-gql",
        EnvOpts {
            methods: vec!["POST"],
            prefixes: vec!["/graphql"],
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();

    let mut swapped_intent = env.base_request("op-gql-swap1", "POST", "/graphql", 2);
    swapped_intent.expected.operation_intent = "query:GetBalance".to_owned();
    swapped_intent.prepared.operation_intent = "mutation:TransferFunds".to_owned();
    assert_denied(
        env.service()
            .admit_and_dispatch(swapped_intent, env.freshness(), &exec),
        FinalDenyCode::IntentMismatch,
    );

    let mut swapped_body = env.base_request("op-gql-swap2", "POST", "/graphql", 2);
    swapped_body.expected.operation_intent = "query:GetBalance".to_owned();
    swapped_body.prepared.operation_intent = "query:GetBalance".to_owned();
    swapped_body.expected.body_sha256 = sha_tag("query-balance");
    swapped_body.prepared.body_sha256 = sha_tag("mutation-transfer");
    assert_denied(
        env.service()
            .admit_and_dispatch(swapped_body, env.freshness(), &exec),
        FinalDenyCode::IntentMismatch,
    );
    assert_eq!(exec.count(), 0);

    let mut matching = env.base_request("op-gql-ok", "POST", "/graphql", 2);
    matching.expected.operation_intent = "query:GetBalance".to_owned();
    matching.prepared.operation_intent = "query:GetBalance".to_owned();
    matching.expected.body_sha256 = sha_tag("query-balance");
    matching.prepared.body_sha256 = sha_tag("query-balance");
    assert!(matches!(
        env.service()
            .admit_and_dispatch(matching, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);
}

#[test]
fn h1_forced_hmac_key_unavailable_and_channel_mismatch_fail_closed() {
    let locked = TestEnv::new(
        "h1-locked-hmac",
        EnvOpts {
            hmac_seed: None,
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();
    let req = locked.base_request("op-locked-hmac", "GET", "/reports", 2);
    assert_denied(
        locked
            .service()
            .admit_and_dispatch(req, locked.freshness(), &exec),
        FinalDenyCode::HmacUnavailable,
    );

    let env = TestEnv::new("h1-chan", EnvOpts::default());
    let mut bad_node = env.base_request("op-bad-node", "GET", "/reports", 2);
    bad_node.channel.node_id = "node-impostor".to_owned();
    assert_denied(
        env.service()
            .admit_and_dispatch(bad_node, env.freshness(), &exec),
        FinalDenyCode::OwnerOrChannelMismatch,
    );
    assert_eq!(exec.count(), 0);
}

// =========================================================================
// H2: peer_scope, Cedar, effective_taint(), BankCard, and Outbox retries
// =========================================================================

#[test]
fn h2_peer_scope_rejects_guest_under_owner_local_only() {
    let env = TestEnv::new("h2-peer", EnvOpts::default());
    let exec = RecordingExecutor::new();

    let mut guest = env.base_request("op-guest", "GET", "/reports", 2);
    guest.channel.owner.is_owner_local = false;
    guest.channel.owner.peer_id = Some("guest-peer-1".to_owned());
    assert_denied(
        env.service()
            .admit_and_dispatch(guest, env.freshness(), &exec),
        FinalDenyCode::PeerScopeDenied,
    );
    assert_eq!(exec.count(), 0);
}

#[test]
fn h2_untrusted_web_denies_outbound_l3_l4_bank_card_and_gov_id() {
    let env = TestEnv::new(
        "h2-taint",
        EnvOpts {
            classes: vec![
                DataSensitivityClass::PersonalPii,
                DataSensitivityClass::BankCard,
                DataSensitivityClass::GovIdDocument,
            ],
            allow_sensitive: true,
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();

    for (tag, taint, web_flag, trust, cls) in [
        (
            "web-l3",
            TaintLevel::UntrustedWeb,
            false,
            TrustLevel::L3,
            DataSensitivityClass::PersonalPii,
        ),
        (
            "legacy-l4",
            TaintLevel::CleanUserIntent,
            true,
            TrustLevel::L4,
            DataSensitivityClass::PersonalPii,
        ),
        (
            "web-card",
            TaintLevel::UntrustedWeb,
            false,
            TrustLevel::L3,
            DataSensitivityClass::BankCard,
        ),
        (
            "web-gov",
            TaintLevel::UntrustedWeb,
            false,
            TrustLevel::L3,
            DataSensitivityClass::GovIdDocument,
        ),
    ] {
        let mut req = env.base_request(&format!("op-{tag}"), "GET", "/reports", 1);
        req.expected.taint_level = Some(taint);
        req.expected.web_tainted = web_flag;
        req.expected.required_trust = trust;
        req.expected.sensitivity_class = Some(cls);
        assert_denied(
            env.service()
                .admit_and_dispatch(req, env.freshness(), &exec),
            FinalDenyCode::TaintDenied,
        );
    }
    assert_eq!(exec.count(), 0);
}

#[test]
fn h2_raw_bank_card_in_llm_and_cdp_denied_even_with_clean_intent_and_valid_grant() {
    let env = TestEnv::new(
        "h2-card",
        EnvOpts {
            classes: vec![DataSensitivityClass::BankCard],
            allow_sensitive: true,
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();

    for (tag, kind) in [
        ("llm", DispatchTargetKind::LlmPrompt),
        ("cdp", DispatchTargetKind::CdpBrowser),
    ] {
        let mut req = env.base_request(&format!("op-card-{tag}"), "GET", "/reports", 1);
        req.prepared.target_kind = kind;
        req.expected.target_kind = kind;
        req.expected.sensitivity_class = Some(DataSensitivityClass::BankCard);
        assert_denied(
            env.service()
                .admit_and_dispatch(req, env.freshness(), &exec),
            FinalDenyCode::BankCardDenied,
        );
    }

    let mut raw_hint = env.base_request("op-card-hint", "GET", "/reports", 1);
    raw_hint.expected.sensitivity_class = Some(DataSensitivityClass::BankCard);
    raw_hint.prepared.input_field_hint = Some("cc-number".to_owned());
    assert_denied(
        env.service()
            .admit_and_dispatch(raw_hint, env.freshness(), &exec),
        FinalDenyCode::BankCardDenied,
    );
    assert_eq!(exec.count(), 0);
}

#[test]
fn h2_outbox_retry_allows_clean_idempotent_with_valid_budget_and_denies_untrusted_external() {
    let env = TestEnv::new("h2-retry", EnvOpts::default());
    let exec = RecordingExecutor::new();

    let mut untrusted_retry = env.base_request("op-rt-ext", "GET", "/reports", 2);
    untrusted_retry.expected.taint_level = Some(TaintLevel::UntrustedExternal);
    untrusted_retry.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(10, 100, 60_000, 10)),
        budget_expires_at_ms: Some(T0 + 60_000),
    });
    assert_denied(
        env.service()
            .admit_and_dispatch(untrusted_retry, env.freshness(), &exec),
        FinalDenyCode::RetryDeniedTaint,
    );
    assert_eq!(exec.count(), 0);

    let mut ok_retry = env.base_request("op-rt-ok", "GET", "/reports", 2);
    ok_retry.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(10, 100, 60_000, 10)),
        budget_expires_at_ms: Some(T0 + 60_000),
    });
    assert!(matches!(
        env.service()
            .admit_and_dispatch(ok_retry, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);
}

#[test]
fn h2_outbox_retry_denies_invalid_budget_or_unconfirmed_idempotency() {
    let env = TestEnv::new("h2-retry-bad", EnvOpts::default());
    let exec = RecordingExecutor::new();

    let mut not_idem = env.base_request("op-rt-noidem", "GET", "/reports", 2);
    not_idem.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: false,
        budget_envelope: Some(budget(10, 100, 60_000, 10)),
        budget_expires_at_ms: Some(T0 + 60_000),
    });
    assert_denied(
        env.service()
            .admit_and_dispatch(not_idem, env.freshness(), &exec),
        FinalDenyCode::RetryDeniedNotIdempotent,
    );

    let mut no_env = env.base_request("op-rt-noenv", "GET", "/reports", 2);
    no_env.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: None,
        budget_expires_at_ms: Some(T0 + 60_000),
    });
    assert_denied(
        env.service()
            .admit_and_dispatch(no_env, env.freshness(), &exec),
        FinalDenyCode::RetryDeniedBudgetInvalid,
    );

    let mut expired_env = env.base_request("op-rt-exp", "GET", "/reports", 2);
    expired_env.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(10, 100, 60_000, 10)),
        budget_expires_at_ms: Some(T0),
    });
    assert_denied(
        env.service()
            .admit_and_dispatch(expired_env, env.freshness(), &exec),
        FinalDenyCode::RetryDeniedBudgetInvalid,
    );

    let mut too_small_env = env.base_request("op-rt-small", "GET", "/reports", 5);
    too_small_env.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(4, 100, 60_000, 10)),
        budget_expires_at_ms: Some(T0 + 60_000),
    });
    assert_denied(
        env.service()
            .admit_and_dispatch(too_small_env, env.freshness(), &exec),
        FinalDenyCode::RetryDeniedBudgetInvalid,
    );

    assert_eq!(exec.count(), 0);
}

#[test]
fn h2_cedar_policy_unavailable_or_revoked_fails_closed() {
    let env = TestEnv::new("h2-cedar-fault", EnvOpts::default());
    let exec = RecordingExecutor::new();

    env.policy_store.mark_freshness_unconfirmed();
    let req = env.base_request("op-unconf", "GET", "/reports", 2);
    assert_denied(
        env.service()
            .admit_and_dispatch(req, env.freshness(), &exec),
        FinalDenyCode::PolicyMismatchOrFault,
    );
    assert_eq!(exec.count(), 0);
}

// =========================================================================
// H3: max_budget, concurrency race, Outbox replay, TOCTOU, revoke, faults
// =========================================================================

#[test]
fn h3_max_budget_single_cumulative_and_parent_chain_limit() {
    let env = TestEnv::new("h3-budget", EnvOpts::default());
    let exec = RecordingExecutor::new();

    // Single op 11 > binding limit 10.
    let single = env.base_request("op-b-single", "GET", "/reports", 11);
    assert_denied(
        env.service()
            .admit_and_dispatch(single, env.freshness(), &exec),
        FinalDenyCode::BudgetExceeded,
    );

    // Cumulative 6 + 5 > 10.
    let first = env.base_request("op-b-1", "GET", "/reports", 6);
    assert!(matches!(
        env.service()
            .admit_and_dispatch(first, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    let second = env.base_request("op-b-2", "GET", "/reports", 5);
    assert_denied(
        env.service()
            .admit_and_dispatch(second, env.freshness(), &exec),
        FinalDenyCode::BudgetExceeded,
    );
    assert_eq!(exec.count(), 1);

    // Two sibling child grants share the parent root grant limit of 10 (wide binding limit 100).
    let chain_env = TestEnv::new(
        "h3-chain-budget",
        EnvOpts {
            binding_limit: budget(100, 1_000, 60_000, 100),
            root_limit: budget(10, 100, 60_000, 10),
            seed_children: vec![
                ("grant-child-a", "exec-child-a"),
                ("grant-child-b", "exec-child-b"),
            ],
            ..EnvOpts::default()
        },
    );
    let chain_exec = RecordingExecutor::new();
    let mut child_a = chain_env.base_request("op-chain-a", "GET", "/reports", 6);
    child_a.grant_id = "grant-child-a".to_owned();
    child_a.channel.actor = actor_binding(chain_env.profile_id.as_str(), "exec-child-a");
    assert!(matches!(
        chain_env
            .service()
            .admit_and_dispatch(child_a, chain_env.freshness(), &chain_exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));

    let mut child_b = chain_env.base_request("op-chain-b", "GET", "/reports", 6);
    child_b.grant_id = "grant-child-b".to_owned();
    child_b.channel.actor = actor_binding(chain_env.profile_id.as_str(), "exec-child-b");
    assert_denied(
        chain_env
            .service()
            .admit_and_dispatch(child_b, chain_env.freshness(), &chain_exec),
        FinalDenyCode::BudgetExceeded,
    );
    assert_eq!(chain_exec.count(), 1);
}

#[test]
fn h3_concurrent_max_budget_race_allows_only_one_of_two() {
    let mut env = TestEnv::new("h3-race", EnvOpts::default());
    let service = Arc::new(env.service.take().unwrap());
    let exec = Arc::new(RecordingExecutor::new());
    let barrier = Arc::new(Barrier::new(2));
    let req1 = env.base_request("op-race-1", "GET", "/reports", 6);
    let req2 = env.base_request("op-race-2", "GET", "/reports", 6);
    let f1 = env.freshness();
    let f2 = env.freshness();

    let s1 = Arc::clone(&service);
    let e1 = Arc::clone(&exec);
    let b1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        b1.wait();
        s1.admit_and_dispatch(req1, f1, e1.as_ref())
    });

    let s2 = Arc::clone(&service);
    let e2 = Arc::clone(&exec);
    let b2 = Arc::clone(&barrier);
    let t2 = thread::spawn(move || {
        b2.wait();
        s2.admit_and_dispatch(req2, f2, e2.as_ref())
    });

    // Join both threads before unwrapping so a panic in `t1` cannot detach `t2` past `_dir` drop.
    let r1 = t1.join();
    let r2 = t2.join();
    let outcomes = [r1.unwrap(), r2.unwrap()];
    let delivered = outcomes
        .iter()
        .filter(|o| matches!(o, FinalAdmissionOutcome::Delivered { .. }))
        .count();
    let budget_denied = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o,
                FinalAdmissionOutcome::Denied {
                    code: FinalDenyCode::BudgetExceeded,
                    ..
                }
            )
        })
        .count();
    assert_eq!(delivered, 1);
    assert_eq!(budget_denied, 1);
    assert_eq!(exec.count(), 1);

    let svc = Arc::try_unwrap(service).ok().expect("unique service");
    svc.shutdown_drain().expect("shutdown");
    let mut storage = ProfileStorage::open(
        &StaticResolver {
            path: env._dir.db_path(),
        },
        env.profile_id.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen");
    let bal = storage
        .with_transaction(|tx| {
            budgets::account_balance(
                tx,
                env.profile_id.as_str(),
                &BudgetAccountRef {
                    kind: AccountKind::Binding,
                    account_id: BINDING_ID.to_owned(),
                },
            )
        })
        .expect("balance")
        .expect("binding account exists");
    assert_eq!(bal.reserved.usd_micros, 6);
    assert_eq!(bal.spent.usd_micros, 0);
}

#[test]
fn h3_outbox_repeat_same_key_never_creates_second_reserve_or_auto_retries_already_marked() {
    let mut env = TestEnv::new("h3-repeat", EnvOpts::default());
    let exec = RecordingExecutor::new();
    let req = env.base_request("op-idem-1", "GET", "/reports", 6);

    assert!(matches!(
        env.service()
            .admit_and_dispatch(req.clone(), env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);

    // Repeating same key after PossibleSend must NOT auto-retry or create a second reserve.
    assert_denied(
        env.service()
            .admit_and_dispatch(req.clone(), env.freshness(), &exec),
        FinalDenyCode::AlreadyMarkedReconciliationRequired,
    );
    assert_eq!(exec.count(), 1);

    let mut storage = env.shutdown_and_reopen();
    let settled = storage
        .with_transaction(|tx| {
            let bal = budgets::account_balance(
                tx,
                env.profile_id.as_str(),
                &BudgetAccountRef {
                    kind: AccountKind::Binding,
                    account_id: BINDING_ID.to_owned(),
                },
            )?
            .unwrap();
            assert_eq!(bal.reserved.usd_micros, 6);
            let confirm = budgets::confirm_usage(
                tx,
                &ConfirmUsageRequest {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-idem-1".to_owned(),
                    confirmation_id: "ack-1".to_owned(),
                    actual: BudgetUsage {
                        usd_micros: 6,
                        tokens: 10,
                        wall_time_ms: 100,
                        steps: 1,
                    },
                    now_ms: T0 + 10,
                },
            )?;
            let dup = budgets::confirm_usage(
                tx,
                &ConfirmUsageRequest {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-idem-1".to_owned(),
                    confirmation_id: "ack-1".to_owned(),
                    actual: BudgetUsage {
                        usd_micros: 6,
                        tokens: 10,
                        wall_time_ms: 100,
                        steps: 1,
                    },
                    now_ms: T0 + 20,
                },
            )?;
            Ok((confirm, dup))
        })
        .expect("settle");
    assert!(matches!(settled.0, ConfirmOutcome::Settled(_)));
    assert!(matches!(settled.1, ConfirmOutcome::AlreadySettled(_)));
}

#[test]
fn h3_preflight_mutation_invalidates_decision_toctou() {
    let env = TestEnv::new("h3-toctou", EnvOpts::default());
    let exec = RecordingExecutor::new();
    let base = env.base_request("op-toctou", "GET", "/reports", 2);
    let rev_epoch = env
        .policy_store
        .revocation_state()
        .unwrap()
        .revocation_epoch;
    let snap = capture_preflight_snapshot(&base, rev_epoch, T0).expect("preflight");

    let mut changed_path = base.clone();
    changed_path.preflight = Some(snap.clone());
    changed_path.prepared.path = "/reports/a".to_owned();
    changed_path.expected.path = "/reports/a".to_owned();
    assert_denied(
        env.service()
            .admit_and_dispatch(changed_path, env.freshness(), &exec),
        FinalDenyCode::PreflightMismatch,
    );

    let mut changed_budget = base;
    changed_budget.preflight = Some(snap);
    changed_budget.request_budget.max_usd_micros = 3;
    changed_budget.tariff.max_price.max_usd_micros = 3;
    assert_denied(
        env.service()
            .admit_and_dispatch(changed_budget, env.freshness(), &exec),
        FinalDenyCode::PreflightMismatch,
    );
    assert_eq!(exec.count(), 0);
}

#[test]
fn h3_revocation_race_strictly_blocks_after_revoke() {
    // 1. Mid-flight PolicyStore revoke between Cedar admit and mark_possible_send rolls back.
    let hook_store_slot: Arc<Mutex<Option<Arc<PolicyStore>>>> = Arc::new(Mutex::new(None));
    let slot_clone = Arc::clone(&hook_store_slot);
    let hook: FinalAdmissionFaultHook = Arc::new(move |point| {
        if point == FinalAdmissionFaultPoint::AfterCedarAdmit {
            if let Some(store) = slot_clone.lock().unwrap().as_ref() {
                let _ = store.revoke(RevocationTarget::Grant(ROOT_GRANT_ID.to_owned()));
            }
        }
        Ok(())
    });
    let env = TestEnv::new(
        "h3-rev-mid",
        EnvOpts {
            fault_hook: Some(hook),
            ..EnvOpts::default()
        },
    );
    *hook_store_slot.lock().unwrap() = Some(Arc::clone(&env.policy_store));
    let exec = RecordingExecutor::new();
    let req = env.base_request("op-rev-mid", "GET", "/reports", 2);
    assert_denied(
        env.service()
            .admit_and_dispatch(req, env.freshness(), &exec),
        FinalDenyCode::Revoked,
    );
    assert_eq!(exec.count(), 0);

    // 2. Post-COMMIT PolicyStore revoke strictly before executor invocation: 0 releases, held!
    let post_slot: Arc<Mutex<Option<Arc<PolicyStore>>>> = Arc::new(Mutex::new(None));
    let post_clone = Arc::clone(&post_slot);
    let post_hook: FinalAdmissionFaultHook = Arc::new(move |point| {
        if point == FinalAdmissionFaultPoint::AfterCommitBeforeDispatch {
            if let Some(store) = post_clone.lock().unwrap().as_ref() {
                let _ = store.revoke(RevocationTarget::Grant(ROOT_GRANT_ID.to_owned()));
            }
        }
        Ok(())
    });
    let env2 = TestEnv::new(
        "h3-rev-post",
        EnvOpts {
            fault_hook: Some(post_hook),
            ..EnvOpts::default()
        },
    );
    *post_slot.lock().unwrap() = Some(Arc::clone(&env2.policy_store));
    let req2 = env2.base_request("op-rev-post", "GET", "/reports", 2);
    match env2
        .service()
        .admit_and_dispatch(req2, env2.freshness(), &exec)
    {
        FinalAdmissionOutcome::Denied {
            code: FinalDenyCode::Revoked,
            post_commit_held: true,
            ..
        } => {}
        other => panic!("expected post-commit Revoked held, got {other:?}"),
    }
    assert_eq!(exec.count(), 0);

    // 3. Dedicated Control revocation of the grant blocks subsequent delivery.
    let env3 = TestEnv::new("h3-rev-ctrl", EnvOpts::default());
    env3.service()
        .submit_control_revoke_grant(
            crate::storage::atomic::TrustedContext::new(
                OWNER_USER.to_owned(),
                env3.profile_id.clone(),
                1,
            )
            .unwrap(),
            OperationKey::new("op-ctrl-revoke-root-0001").unwrap(),
            TrustedAuthority::bind(env3.profile_id.as_str()).unwrap(),
            RevokeGrantRequest {
                grant_id: ROOT_GRANT_ID.to_owned(),
                expected_version: 1,
                kind: RevocationKind::Revoked,
                reason_code: "USER_REVOKED".to_owned(),
            },
            env3.policy.clone(),
            T0 + 5,
        )
        .expect("control revoke");
    let req3 = env3.base_request("op-rev-ctrl", "GET", "/reports", 2);
    assert_denied(
        env3.service()
            .admit_and_dispatch(req3, env3.freshness(), &exec),
        FinalDenyCode::Revoked,
    );
    assert_eq!(exec.count(), 0);
}

#[test]
fn h3_post_commit_control_revoke_grant_blocks_child_dispatch() {
    let (committed_tx, committed_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let committed_tx = Mutex::new(committed_tx);
    let release_rx = Mutex::new(release_rx);
    let hook: FinalAdmissionFaultHook = Arc::new(move |point| {
        if point == FinalAdmissionFaultPoint::AfterCommitBeforeDispatch {
            let _ = committed_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send(());
            let _ = release_rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
        }
        Ok(())
    });
    let mut env = TestEnv::new(
        "h3-rev-post-ctrl-grant",
        EnvOpts {
            seed_children: vec![("grant-child-a", "exec-child-a")],
            fault_hook: Some(hook),
            ..EnvOpts::default()
        },
    );
    let service = Arc::new(env.service.take().unwrap());
    let exec = Arc::new(RecordingExecutor::new());
    let mut req = env.base_request("op-rev-post-ctrl-g", "GET", "/reports", 2);
    req.grant_id = "grant-child-a".to_owned();
    req.channel.actor = actor_binding(env.profile_id.as_str(), "exec-child-a");
    let freshness = env.freshness();

    let outcome = thread::scope(|scope| {
        // Move release_tx here so an unwind unblocks t1 before scope joins it.
        let release = release_tx;
        let t1 = scope.spawn(|| service.admit_and_dispatch(req, freshness, exec.as_ref()));

        committed_rx.recv().expect("admit committed");
        service
            .submit_control_revoke_grant(
                crate::storage::atomic::TrustedContext::new(
                    OWNER_USER.to_owned(),
                    env.profile_id.clone(),
                    1,
                )
                .unwrap(),
                OperationKey::new("op-ctrl-revoke-post-0001").unwrap(),
                TrustedAuthority::bind(env.profile_id.as_str()).unwrap(),
                RevokeGrantRequest {
                    grant_id: ROOT_GRANT_ID.to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "USER_REVOKED".to_owned(),
                },
                env.policy.clone(),
                T0 + 5,
            )
            .expect("control revoke root grant");
        release.send(()).expect("release post-commit check");

        t1.join().expect("join admit thread")
    });

    match outcome {
        FinalAdmissionOutcome::Denied {
            code: FinalDenyCode::Revoked,
            post_commit_held: true,
            ..
        } => {}
        other => panic!("expected post-commit Revoked held, got {other:?}"),
    }
    assert_eq!(exec.count(), 0);

    let svc = Arc::try_unwrap(service).ok().expect("unique service");
    svc.shutdown_drain().expect("shutdown");
    let mut storage = ProfileStorage::open(
        &StaticResolver {
            path: env._dir.db_path(),
        },
        env.profile_id.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen");
    let status = storage
        .with_transaction(|tx| {
            budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-rev-post-ctrl-g".to_owned(),
                },
            )
        })
        .expect("status");
    assert_eq!(status.unwrap().state, ReservationState::PossibleSend);
}

#[test]
fn h3_post_commit_control_revoke_binding_blocks_dispatch() {
    let (committed_tx, committed_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let committed_tx = Mutex::new(committed_tx);
    let release_rx = Mutex::new(release_rx);
    let hook: FinalAdmissionFaultHook = Arc::new(move |point| {
        if point == FinalAdmissionFaultPoint::AfterCommitBeforeDispatch {
            let _ = committed_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send(());
            let _ = release_rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
        }
        Ok(())
    });
    let mut env = TestEnv::new(
        "h3-rev-post-ctrl-bnd",
        EnvOpts {
            fault_hook: Some(hook),
            ..EnvOpts::default()
        },
    );
    let service = Arc::new(env.service.take().unwrap());
    let exec = Arc::new(RecordingExecutor::new());
    let req = env.base_request("op-rev-post-ctrl-b", "GET", "/reports", 2);
    let freshness = env.freshness();

    let outcome = thread::scope(|scope| {
        // Move release_tx here so an unwind unblocks t1 before scope joins it.
        let release = release_tx;
        let t1 = scope.spawn(|| service.admit_and_dispatch(req, freshness, exec.as_ref()));

        committed_rx.recv().expect("admit committed");
        service
            .submit_control_revoke_binding(
                crate::storage::atomic::TrustedContext::new(
                    OWNER_USER.to_owned(),
                    env.profile_id.clone(),
                    1,
                )
                .unwrap(),
                owner_ctx(env.profile_id.as_str()),
                OperationKey::new("op-ctrl-revoke-bnd").unwrap(),
                BINDING_ID.to_owned(),
                env.binding_version,
                T0 + 5,
            )
            .expect("control revoke binding");
        release.send(()).expect("release post-commit check");

        t1.join().expect("join admit thread")
    });

    match outcome {
        FinalAdmissionOutcome::Denied {
            code: FinalDenyCode::Revoked,
            post_commit_held: true,
            ..
        } => {}
        other => panic!("expected post-commit Revoked held, got {other:?}"),
    }
    assert_eq!(exec.count(), 0);

    let follow_up = env.base_request("op-rev-post-ctrl-b-after", "GET", "/reports", 2);
    match service.admit_and_dispatch(follow_up, env.freshness(), exec.as_ref()) {
        FinalAdmissionOutcome::Denied {
            code: FinalDenyCode::Revoked,
            post_commit_held: false,
            ..
        } => {}
        other => panic!("expected pre-tx Revoked after control binding revoke, got {other:?}"),
    }
    assert_eq!(exec.count(), 0);

    let svc = Arc::try_unwrap(service).ok().expect("unique service");
    svc.shutdown_drain().expect("shutdown");
    let mut storage = ProfileStorage::open(
        &StaticResolver {
            path: env._dir.db_path(),
        },
        env.profile_id.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen");
    let status = storage
        .with_transaction(|tx| {
            budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-rev-post-ctrl-b".to_owned(),
                },
            )
        })
        .expect("status");
    assert_eq!(status.unwrap().state, ReservationState::PossibleSend);
}

#[test]
fn h3_deadline_recheck_enforces_source_grant_retry_and_wall_time() {
    #[derive(Clone, Copy)]
    enum DeadlineCase {
        SourceWallTime,
        GrantExpiry,
        RetryExpiry,
        RemainingWallTime,
        PostCommitRollback,
    }

    let exec = RecordingExecutor::new();
    let cases = [
        (
            "source-step10",
            DeadlineCase::SourceWallTime,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterMarkPossibleSend,
            T0 + 12_000,
            false,
        ),
        (
            "source-post",
            DeadlineCase::SourceWallTime,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            T0 + 12_000,
            true,
        ),
        (
            "grant-step10",
            DeadlineCase::GrantExpiry,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterMarkPossibleSend,
            T0 + 12_000,
            false,
        ),
        (
            "grant-post",
            DeadlineCase::GrantExpiry,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            T0 + 12_000,
            true,
        ),
        (
            "retry-step8",
            DeadlineCase::RetryExpiry,
            None,
            FinalAdmissionFaultPoint::AfterBudgetReserve,
            T0 + 12_000,
            false,
        ),
        (
            "retry-step10",
            DeadlineCase::RetryExpiry,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterMarkPossibleSend,
            T0 + 12_000,
            false,
        ),
        (
            "retry-post",
            DeadlineCase::RetryExpiry,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            T0 + 12_000,
            true,
        ),
        (
            "wall-step10",
            DeadlineCase::RemainingWallTime,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterMarkPossibleSend,
            T0 + 12_000,
            false,
        ),
        (
            "wall-post",
            DeadlineCase::RemainingWallTime,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            T0 + 12_000,
            true,
        ),
        (
            "rollback-post",
            DeadlineCase::PostCommitRollback,
            Some(T0 + 9_000),
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            T0 + 8_000,
            true,
        ),
    ];

    for (label, case, pre_mark_ts, trigger_point, trigger_ts, expect_held) in cases {
        let clock_slot: Arc<Mutex<Option<Arc<MutableClock>>>> = Arc::new(Mutex::new(None));
        let slot_clone = Arc::clone(&clock_slot);
        let hook: FinalAdmissionFaultHook = Arc::new(move |point| {
            if let Some(clock) = slot_clone
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                if let Some(ts) = pre_mark_ts {
                    if point == FinalAdmissionFaultPoint::AfterBudgetReserve {
                        clock.set(ts);
                    }
                }
                if point == trigger_point {
                    clock.set(trigger_ts);
                }
            }
            Ok(())
        });
        let opts = match case {
            DeadlineCase::SourceWallTime => EnvOpts {
                root_limit: budget(100, 1_000, 10_000, 100),
                fault_hook: Some(hook),
                ..EnvOpts::default()
            },
            DeadlineCase::GrantExpiry => EnvOpts {
                root_expires_at_ms: T0 + 10_000,
                fault_hook: Some(hook),
                ..EnvOpts::default()
            },
            DeadlineCase::RemainingWallTime => EnvOpts {
                binding_limit: budget(10, 100, 20_000, 10),
                fault_hook: Some(hook),
                ..EnvOpts::default()
            },
            DeadlineCase::RetryExpiry | DeadlineCase::PostCommitRollback => EnvOpts {
                fault_hook: Some(hook),
                ..EnvOpts::default()
            },
        };
        let mut env = TestEnv::new(&format!("h3-dl-{label}"), opts);
        *clock_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&env.clock));

        let op_key = format!("op-dl-{label}");
        let mut req = env.base_request(&op_key, "GET", "/reports", 2);
        match case {
            DeadlineCase::SourceWallTime => {
                req.source.limit = budget(500, 5_000, 10_000, 500);
            }
            DeadlineCase::RetryExpiry => {
                req.retry = Some(OutboxRetryFacts {
                    idempotency_confirmed: true,
                    budget_envelope: Some(budget(10, 100, 60_000, 10)),
                    budget_expires_at_ms: Some(T0 + 10_000),
                });
            }
            DeadlineCase::RemainingWallTime => {
                let b = budget(2, 10, 10_000, 1);
                req.request_budget = b;
                req.tariff.max_price = b;
            }
            DeadlineCase::GrantExpiry | DeadlineCase::PostCommitRollback => {}
        }

        let outcome = env
            .service()
            .admit_and_dispatch(req, env.freshness(), &exec);
        match outcome {
            FinalAdmissionOutcome::Denied {
                code,
                post_commit_held,
                ..
            } => {
                assert_eq!(code, FinalDenyCode::DeadlineExpired, "case {label}");
                assert_eq!(post_commit_held, expect_held, "case {label}");
            }
            other => panic!("case {label}: expected Denied(DeadlineExpired), got {other:?}"),
        }

        let mut storage = env.shutdown_and_reopen();
        let status = storage
            .with_transaction(|tx| {
                budgets::reservation_status(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER_USER.to_owned(),
                        profile_id: env.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: op_key,
                    },
                )
            })
            .expect("status");
        if expect_held {
            assert_eq!(
                status.unwrap().state,
                ReservationState::PossibleSend,
                "case {label}"
            );
        } else {
            assert!(status.is_none(), "case {label} must roll back reserve");
        }
    }
    assert_eq!(exec.count(), 0);
}

#[test]
fn h3_replay_reserved_enforces_narrowed_stored_source_deadline() {
    #[derive(Clone, Copy)]
    enum NarrowKind {
        ExpiresAt,
        WallTime,
    }

    let exec = RecordingExecutor::new();
    let cases = [
        (
            "exp-step10",
            NarrowKind::ExpiresAt,
            FinalAdmissionFaultPoint::AfterMarkPossibleSend,
            false,
        ),
        (
            "exp-post",
            NarrowKind::ExpiresAt,
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            true,
        ),
        (
            "wall-step10",
            NarrowKind::WallTime,
            FinalAdmissionFaultPoint::AfterMarkPossibleSend,
            false,
        ),
        (
            "wall-post",
            NarrowKind::WallTime,
            FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
            true,
        ),
    ];

    for (label, narrow_kind, trigger_point, expect_held) in cases {
        let clock_slot: Arc<Mutex<Option<Arc<MutableClock>>>> = Arc::new(Mutex::new(None));
        let slot_clone = Arc::clone(&clock_slot);
        let hook: FinalAdmissionFaultHook = Arc::new(move |point| {
            if point == trigger_point {
                if let Some(clock) = slot_clone
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                {
                    clock.set(T0 + 10_500);
                }
            }
            Ok(())
        });

        let mut env = TestEnv::new(
            &format!("h3-src-narrow-{label}"),
            EnvOpts {
                root_expires_at_ms: T0 + 60_000,
                root_limit: budget(100, 1_000, 120_000, 100),
                binding_limit: budget(10, 100, 60_000, 10),
                ..EnvOpts::default()
            },
        );
        *clock_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&env.clock));

        let op_a_key = format!("op-replay-a-{label}");
        let mut req_a = env.base_request(&op_a_key, "GET", "/reports", 2);
        req_a.source.limit = budget(500, 5_000, 120_000, 500);
        req_a.source.expires_at_ms = Some(T0 + 60_000);
        req_a.deadline_ms = T0 + 30_000;

        let op_b_key = format!("op-narrow-b-{label}");
        let mut req_b = env.base_request(&op_b_key, "GET", "/reports", 2);
        req_b.grant_id = "grant-b".to_owned();
        req_b.channel.actor = actor_binding(env.profile_id.as_str(), "exec-b");
        match narrow_kind {
            NarrowKind::ExpiresAt => {
                req_b.source.limit = budget(500, 5_000, 120_000, 500);
                req_b.source.expires_at_ms = Some(T0 + 10_000);
            }
            NarrowKind::WallTime => {
                req_b.source.limit = budget(500, 5_000, 10_000, 500);
                req_b.source.expires_at_ms = Some(T0 + 60_000);
            }
        }
        req_b.deadline_ms = T0 + 30_000;

        let hmac_key = DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).unwrap();
        let mut storage = env.shutdown_and_reopen();
        let source_deadline = storage
            .with_transaction(|tx| {
                let authorizer = Arc::new(crate::authorization::CedarAuthorizer::new(
                    Arc::clone(&env.policy_store),
                    Arc::new(InMemoryAuditSink::new(16)),
                ));
                let authority = TrustedAuthority::bind(env.profile_id.as_str())?;
                grants::mint_root_grant(
                    tx,
                    &authorizer,
                    &authority,
                    &RootGrantRequest {
                        grant_id: "grant-b".to_owned(),
                        binding: actor_binding(env.profile_id.as_str(), "exec-b"),
                        max_trust: TrustLevel::L4,
                        allowed_paths: Vec::new(),
                        budget: budget(100, 1_000, 10_000, 100),
                        expires_at_ms: Some(T0 + 10_000),
                        constraints: GrantConstraints {
                            allowed_actions: vec![ActionClass::ExternalWrite],
                            allowed_egress: vec![EgressZone::AllowlistedExternal],
                            inherited_taint: TaintLevel::CleanUserIntent,
                            owner_local_only: true,
                            allow_sensitive_transfer: false,
                            can_delegate: true,
                        },
                    },
                    &env.policy,
                    T0,
                )?;

                for req in [&req_a, &req_b] {
                    let validated = super::validate_request_facts(req, T0).unwrap();
                    let trust_ctx = crate::storage::atomic::TrustedContext::new(
                        req.channel.owner.user_id.clone(),
                        req.channel.profile_id.clone(),
                        req.authority_revision,
                    )
                    .unwrap();
                    let lookup = OperationLookup {
                        owner_id: req.channel.owner.user_id.clone(),
                        profile_id: req.channel.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: req.operation_key.as_str().to_owned(),
                    };
                    let used = budgets::binding_usage_excluding_self(tx, &lookup, &req.binding_id)?;
                    let cumulative_spent = super::usage_to_envelope(used).unwrap();
                    let trust_access = trust::TrustAccessContext {
                        ctx: &trust_ctx,
                        owner: &req.channel.owner,
                        profile_id: &req.channel.profile_id,
                    };
                    let binding_rec = trust::verify_domain_binding_record(
                        tx,
                        &trust_access,
                        &hmac_key,
                        &trust::DestinationTrustAccessRequest {
                            binding_id: req.binding_id.clone(),
                            expected_version: req.expected_binding_version,
                            dispatch: validated.dispatch.clone(),
                            effective_taint: validated.effective_taint,
                            cumulative_spent,
                            active_policy_sha256: req.expected_policy.bundle_sha256.clone(),
                            now_ms: T0,
                        },
                        env.freshness(),
                    )?;
                    let admitted = grants::admit_grant_action_with_domain(
                        tx,
                        &authorizer,
                        &grants::TrustedActionRequest {
                            binding: req.channel.actor.clone(),
                            membership_revision: req.channel.owner.membership_revision,
                            grant_id: req.grant_id.clone(),
                            grant_version: req.expected_grant_version,
                            action_id: req.action_id.clone(),
                            action_class: ActionClass::ExternalWrite,
                            required_trust: req.expected.required_trust,
                            target_resource: validated.target_resource.clone(),
                            trusted_target_path: None,
                            trusted_worktree_root: None,
                            file_intent: None,
                            egress_zone: EgressZone::AllowlistedExternal,
                            taint_level: validated.effective_taint,
                            web_tainted: req.expected.web_tainted
                                || validated.effective_taint != TaintLevel::CleanUserIntent,
                            sensitivity_class: Some(validated.sensitivity_class),
                            target_origin: Some(validated.dispatch.target_origin.clone()),
                            vault_refs: req.prepared.vault_refs.clone(),
                            is_owner_local: req.channel.owner.is_owner_local,
                            peer_id: req.channel.owner.peer_id.clone(),
                            requested_budget: Some(req.request_budget),
                            action_sha256: validated.action_sha256.clone(),
                        },
                        &req.expected_policy,
                        T0,
                        Some((&binding_rec, &validated.dispatch)),
                    )?;
                    let budget_ctx =
                        super::build_trusted_budget_context(req, &binding_rec.binding, &admitted)
                            .unwrap();
                    let outcome = budgets::reserve_budget(
                        tx,
                        &budgets::ReserveBudgetRequest {
                            context: budget_ctx,
                            now_ms: T0,
                        },
                    )?;
                    assert!(matches!(
                        outcome,
                        budgets::ReserveOutcome::Reserved(status)
                            if status.state == ReservationState::Reserved
                    ));
                }

                Ok(budgets::account_balance(
                    tx,
                    env.profile_id.as_str(),
                    &BudgetAccountRef {
                        kind: AccountKind::Source,
                        account_id: "src-main".to_owned(),
                    },
                )?
                .unwrap()
                .wall_deadline_ms)
            })
            .expect("seed replay and narrowed source");
        assert_eq!(source_deadline, T0 + 10_000, "case {label}");

        let service = FinalAdmissionService::new_with_fault_hook(
            storage,
            env.admission_gate.clone(),
            WriterConfig::default(),
            Arc::clone(&env.policy_store),
            Arc::new(InMemoryAuditSink::new(64)),
            Arc::new(StaticHmacResolver {
                seed: Some(HMAC_KEY_BYTE),
            }),
            env.clock.clone(),
            Some(hook),
        )
        .expect("restart finalgate service");

        env.clock.set(T0 + 9_000);
        let outcome = service.admit_and_dispatch(req_a, env.freshness(), &exec);
        match outcome {
            FinalAdmissionOutcome::Denied {
                code,
                post_commit_held,
                ..
            } => {
                assert_eq!(code, FinalDenyCode::DeadlineExpired, "case {label}");
                assert_eq!(post_commit_held, expect_held, "case {label}");
            }
            other => panic!("case {label}: expected Denied(DeadlineExpired), got {other:?}"),
        }

        service
            .shutdown_drain()
            .expect("shutdown restarted service");
        let mut storage = ProfileStorage::open(
            &StaticResolver {
                path: env._dir.db_path(),
            },
            env.profile_id.clone(),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen sqlcipher");
        let status = storage
            .with_transaction(|tx| {
                budgets::reservation_status(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER_USER.to_owned(),
                        profile_id: env.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: op_a_key,
                    },
                )
            })
            .expect("status");
        let expected_state = if expect_held {
            ReservationState::PossibleSend
        } else {
            ReservationState::Reserved
        };
        assert_eq!(status.unwrap().state, expected_state, "case {label}");
    }
    assert_eq!(exec.count(), 0);
}

#[test]
fn h3_response_lost_retains_possible_send_and_reserve_until_reconciled() {
    let mut env = TestEnv::new("h3-lost", EnvOpts::default());
    let exec = RecordingExecutor::new();
    exec.lose_response.store(true, Ordering::SeqCst);
    let req = env.base_request("op-lost-1", "GET", "/reports", 6);
    assert!(matches!(
        env.service()
            .admit_and_dispatch(req, env.freshness(), &exec),
        FinalAdmissionOutcome::UncertainAfterSend { .. }
    ));
    assert_eq!(exec.count(), 1);

    let mut storage = env.shutdown_and_reopen();
    let (held, released) = storage
        .with_transaction(|tx| {
            let before = budgets::cancel_reservation(
                tx,
                &CancelReservationRequest {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-lost-1".to_owned(),
                    proof: CancelProof::BeforeSend,
                    now_ms: T0 + 10,
                },
            )?;
            let after = budgets::cancel_reservation(
                tx,
                &CancelReservationRequest {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-lost-1".to_owned(),
                    proof: CancelProof::ReconciledNoEffect {
                        evidence_id: "reconcile-no-effect-1".to_owned(),
                    },
                    now_ms: T0 + 20,
                },
            )?;
            Ok((before, after))
        })
        .expect("reconcile");
    assert!(matches!(held, CancelOutcome::HeldUnknown(_)));
    assert!(matches!(released, CancelOutcome::Released(_)));
}

#[test]
fn h3_forced_faults_at_every_barrier_step_rollback_with_zero_releases() {
    let exec = RecordingExecutor::new();
    let points = [
        FinalAdmissionFaultPoint::BeforeHmacResolve,
        FinalAdmissionFaultPoint::AfterVerifyAccess,
        FinalAdmissionFaultPoint::AfterBindingUsage,
        FinalAdmissionFaultPoint::AfterVerifyBinding,
        FinalAdmissionFaultPoint::AfterCedarAdmit,
        FinalAdmissionFaultPoint::AfterBudgetReserve,
        FinalAdmissionFaultPoint::AfterPolicyRecheck,
        FinalAdmissionFaultPoint::BeforeMarkPossibleSend,
        FinalAdmissionFaultPoint::AfterMarkPossibleSend,
        FinalAdmissionFaultPoint::BeforeCommit,
        FinalAdmissionFaultPoint::AfterCommitBeforeDispatch,
    ];

    for (idx, target_point) in points.into_iter().enumerate() {
        let hook: FinalAdmissionFaultHook = Arc::new(move |point| {
            if point == target_point {
                Err(FinalDenyCode::ForcedFault)
            } else {
                Ok(())
            }
        });
        let mut env = TestEnv::new(
            &format!("h3-fault-{idx}"),
            EnvOpts {
                fault_hook: Some(hook),
                ..EnvOpts::default()
            },
        );
        let req = env.base_request(&format!("op-fault-{idx}"), "GET", "/reports", 3);
        let outcome = env
            .service()
            .admit_and_dispatch(req, env.freshness(), &exec);
        let mut storage = env.shutdown_and_reopen();
        let status = storage
            .with_transaction(|tx| {
                budgets::reservation_status(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER_USER.to_owned(),
                        profile_id: env.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: format!("op-fault-{idx}"),
                    },
                )
            })
            .expect("status");

        if target_point == FinalAdmissionFaultPoint::AfterCommitBeforeDispatch {
            assert!(matches!(
                outcome,
                FinalAdmissionOutcome::UncertainBeforeSend { .. }
            ));
            assert_eq!(status.unwrap().state, ReservationState::PossibleSend);
        } else {
            assert_denied(outcome, FinalDenyCode::ForcedFault);
            assert!(status.is_none(), "pre-commit fault must roll back reserve");
        }
    }
    assert_eq!(exec.count(), 0);
}

// =========================================================================
// H4: End-to-end controlled executor parity & consolidated denial matrix
// =========================================================================

#[test]
fn h4_allowed_request_releases_once_with_exact_verified_parameters_and_graphql_swap_blocks() {
    let env = TestEnv::new(
        "h4-e2e",
        EnvOpts {
            methods: vec!["POST"],
            prefixes: vec!["/graphql"],
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();
    let mut ok = env.base_request("op-e2e-ok", "POST", "/graphql", 4);
    ok.expected.operation_intent = "query:GetBalance".to_owned();
    ok.prepared.operation_intent = "query:GetBalance".to_owned();
    ok.expected.body_sha256 = sha_tag("gql-balance-body");
    ok.prepared.body_sha256 = sha_tag("gql-balance-body");

    match env.service().admit_and_dispatch(ok, env.freshness(), &exec) {
        FinalAdmissionOutcome::Delivered { action, .. } => {
            assert_eq!(action.origin, "https://shop.example.com");
            assert_eq!(action.method, "POST");
            assert_eq!(action.path, "/graphql");
            assert_eq!(action.operation_intent, "query:GetBalance");
            assert_eq!(action.body_sha256, sha_tag("gql-balance-body"));
            assert_eq!(action.operation_key.as_str(), "op-e2e-ok");
            assert_eq!(action.binding_id, BINDING_ID);
            assert_eq!(action.grant_id, ROOT_GRANT_ID);
        }
        other => panic!("expected Delivered, got {other:?}"),
    }
    assert_eq!(exec.count(), 1);
    assert_eq!(exec.captured().len(), 1);

    let mut swap = env.base_request("op-e2e-swap", "POST", "/graphql", 4);
    swap.expected.operation_intent = "query:GetBalance".to_owned();
    swap.prepared.operation_intent = "mutation:DeleteAccount".to_owned();
    assert_denied(
        env.service()
            .admit_and_dispatch(swap, env.freshness(), &exec),
        FinalDenyCode::IntentMismatch,
    );
    assert_eq!(exec.count(), 1);
}

#[test]
fn h4_consolidated_denial_matrix_yields_zero_executor_invocations() {
    let mut env = TestEnv::new("h4-matrix", EnvOpts::default());
    let exec = RecordingExecutor::new();

    // 1. Missing fact
    let mut r1 = env.base_request("m-1", "GET", "/reports", 1);
    r1.expected.sensitivity_class = None;
    assert_denied(
        env.service().admit_and_dispatch(r1, env.freshness(), &exec),
        FinalDenyCode::MissingRequiredFact,
    );
    // 2. Method mismatch
    assert_denied(
        env.service().admit_and_dispatch(
            env.base_request("m-2", "POST", "/reports", 1),
            env.freshness(),
            &exec,
        ),
        FinalDenyCode::InvalidMethod,
    );
    // 3. Path boundary mismatch
    assert_denied(
        env.service().admit_and_dispatch(
            env.base_request("m-3", "GET", "/reports-old", 1),
            env.freshness(),
            &exec,
        ),
        FinalDenyCode::InvalidPath,
    );
    // 4. Guest peer scope
    let mut r4 = env.base_request("m-4", "GET", "/reports", 1);
    r4.channel.owner.is_owner_local = false;
    r4.channel.owner.peer_id = Some("guest-x".to_owned());
    assert_denied(
        env.service().admit_and_dispatch(r4, env.freshness(), &exec),
        FinalDenyCode::PeerScopeDenied,
    );
    // 5. UntrustedWeb taint
    let mut r5 = env.base_request("m-5", "GET", "/reports", 1);
    r5.expected.taint_level = Some(TaintLevel::UntrustedWeb);
    assert_denied(
        env.service().admit_and_dispatch(r5, env.freshness(), &exec),
        FinalDenyCode::TaintDenied,
    );
    // 6. BankCard in LLM
    let mut r6 = env.base_request("m-6", "GET", "/reports", 1);
    r6.prepared.target_kind = DispatchTargetKind::LlmPrompt;
    r6.expected.target_kind = DispatchTargetKind::LlmPrompt;
    r6.expected.sensitivity_class = Some(DataSensitivityClass::BankCard);
    assert_denied(
        env.service().admit_and_dispatch(r6, env.freshness(), &exec),
        FinalDenyCode::BankCardDenied,
    );
    // 7. Budget exceeded
    assert_denied(
        env.service().admit_and_dispatch(
            env.base_request("m-7", "GET", "/reports", 11),
            env.freshness(),
            &exec,
        ),
        FinalDenyCode::BudgetExceeded,
    );
    // 8. Outbox UntrustedExternal retry
    let mut r8 = env.base_request("m-8", "GET", "/reports", 1);
    r8.expected.taint_level = Some(TaintLevel::UntrustedExternal);
    r8.retry = Some(OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(10, 100, 60_000, 10)),
        budget_expires_at_ms: Some(T0 + 60_000),
    });
    assert_denied(
        env.service().admit_and_dispatch(r8, env.freshness(), &exec),
        FinalDenyCode::RetryDeniedTaint,
    );
    // 9. Stale binding version / TOCTOU
    let mut r9 = env.base_request("m-9", "GET", "/reports", 1);
    r9.expected_binding_version = 2;
    assert_denied(
        env.service().admit_and_dispatch(r9, env.freshness(), &exec),
        FinalDenyCode::PreflightMismatch,
    );
    // 10. Stopped admission gate
    env.admission_gate.close_admissions();
    assert_denied(
        env.service().admit_and_dispatch(
            env.base_request("m-10", "GET", "/reports", 1),
            env.freshness(),
            &exec,
        ),
        FinalDenyCode::Stopped,
    );

    // Confirm zero database reservations created across all 10 denials and 0 executor calls.
    assert_eq!(exec.count(), 0);
    let mut storage = env.shutdown_and_reopen();
    for key in [
        "m-1", "m-2", "m-3", "m-4", "m-5", "m-6", "m-7", "m-8", "m-9", "m-10",
    ] {
        let status = storage
            .with_transaction(|tx| {
                budgets::reservation_status(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER_USER.to_owned(),
                        profile_id: env.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: key.to_owned(),
                    },
                )
            })
            .expect("lookup");
        assert!(status.is_none(), "denial {key} must leave no reservation");
    }
}

#[test]
fn test_env_assigns_unique_profile_ids_while_storage_enforces_already_owned() {
    let env1 = TestEnv::new("uniq-1", EnvOpts::default());
    let env2 = TestEnv::new("uniq-2", EnvOpts::default());
    assert_ne!(env1.profile_id, env2.profile_id);

    let dup_dir = TempDir::new("uniq-dup");
    let res = ProfileStorage::open(
        &StaticResolver {
            path: dup_dir.db_path(),
        },
        env1.profile_id.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    );
    assert!(matches!(res, Err(StorageError::AlreadyOwned)));

    let exec = RecordingExecutor::new();
    let r1 = env1.base_request("op-uniq-1", "GET", "/reports", 1);
    let r2 = env2.base_request("op-uniq-2", "GET", "/reports", 1);
    assert!(matches!(
        env1.service()
            .admit_and_dispatch(r1, env1.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert!(matches!(
        env2.service()
            .admit_and_dispatch(r2, env2.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 2);
}

#[test]
fn h3_bind_admitted_grant_integration_and_substitutions() {
    let mut env = TestEnv::new(
        "h3-bind-105",
        EnvOpts {
            seed_children: vec![("grant-child-a", "exec-child-a")],
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();
    let mut dispatch_req = env.base_request("op-bind-dispatch", "GET", "/reports", 3);
    dispatch_req.grant_id = "grant-child-a".to_owned();
    dispatch_req.channel.actor = actor_binding(env.profile_id.as_str(), "exec-child-a");
    assert!(matches!(
        env.service()
            .admit_and_dispatch(dispatch_req, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);

    let hmac_key = DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).unwrap();
    let mut storage = env.shutdown_and_reopen();
    let expected_policy = format!("{}:{}", env.policy.generation, env.policy.bundle_sha256);
    let persisted_policy = storage
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT policy FROM _guanxi_budget_reservations WHERE profile_id = ?1 AND owner_id = ?2 AND method = ?3 AND operation_key = ?4;",
                &[
                    SqlValue::Text(env.profile_id.as_str().to_owned()),
                    SqlValue::Text(OWNER_USER.to_owned()),
                    SqlValue::Text(TRUST_METHOD_USE.to_owned()),
                    SqlValue::Text("op-bind-dispatch".to_owned()),
                ],
            )?;
            Ok(row.get_text(0)?.to_owned())
        })
        .expect("read persisted policy");
    assert_eq!(persisted_policy, expected_policy);

    let mut direct_req = env.base_request("op-bind-direct", "GET", "/reports", 2);
    direct_req.grant_id = "grant-child-a".to_owned();
    direct_req.channel.actor = actor_binding(env.profile_id.as_str(), "exec-child-a");
    storage
        .with_transaction(|tx| {
            let validated = super::validate_request_facts(&direct_req, T0).unwrap();
            let trust_ctx = crate::storage::atomic::TrustedContext::new(
                direct_req.channel.owner.user_id.clone(),
                direct_req.channel.profile_id.clone(),
                direct_req.authority_revision,
            )
            .unwrap();
            let lookup = OperationLookup {
                owner_id: direct_req.channel.owner.user_id.clone(),
                profile_id: direct_req.channel.profile_id.as_str().to_owned(),
                method: TRUST_METHOD_USE.to_owned(),
                operation_key: direct_req.operation_key.as_str().to_owned(),
            };
            let used = budgets::binding_usage_excluding_self(tx, &lookup, &direct_req.binding_id)?;
            let cumulative_spent = super::usage_to_envelope(used).unwrap();
            let trust_access = trust::TrustAccessContext {
                ctx: &trust_ctx,
                owner: &direct_req.channel.owner,
                profile_id: &direct_req.channel.profile_id,
            };
            let binding_rec = trust::verify_domain_binding_record(
                tx,
                &trust_access,
                &hmac_key,
                &trust::DestinationTrustAccessRequest {
                    binding_id: direct_req.binding_id.clone(),
                    expected_version: direct_req.expected_binding_version,
                    dispatch: validated.dispatch.clone(),
                    effective_taint: validated.effective_taint,
                    cumulative_spent,
                    active_policy_sha256: direct_req.expected_policy.bundle_sha256.clone(),
                    now_ms: T0,
                },
                env.freshness(),
            )?;
            let authorizer = Arc::new(crate::authorization::CedarAuthorizer::new(
                Arc::clone(&env.policy_store),
                Arc::new(InMemoryAuditSink::new(16)),
            ));
            let admitted = grants::admit_grant_action_with_domain(
                tx,
                &authorizer,
                &grants::TrustedActionRequest {
                    binding: direct_req.channel.actor.clone(),
                    membership_revision: direct_req.channel.owner.membership_revision,
                    grant_id: direct_req.grant_id.clone(),
                    grant_version: direct_req.expected_grant_version,
                    action_id: direct_req.action_id.clone(),
                    action_class: ActionClass::ExternalWrite,
                    required_trust: direct_req.expected.required_trust,
                    target_resource: validated.target_resource.clone(),
                    trusted_target_path: None,
                    trusted_worktree_root: None,
                    file_intent: None,
                    egress_zone: EgressZone::AllowlistedExternal,
                    taint_level: validated.effective_taint,
                    web_tainted: direct_req.expected.web_tainted
                        || validated.effective_taint != TaintLevel::CleanUserIntent,
                    sensitivity_class: Some(validated.sensitivity_class),
                    target_origin: Some(validated.dispatch.target_origin.clone()),
                    vault_refs: direct_req.prepared.vault_refs.clone(),
                    is_owner_local: direct_req.channel.owner.is_owner_local,
                    peer_id: direct_req.channel.owner.peer_id.clone(),
                    requested_budget: Some(direct_req.request_budget),
                    action_sha256: validated.action_sha256.clone(),
                },
                &direct_req.expected_policy,
                T0,
                Some((&binding_rec, &validated.dispatch)),
            )?;

            let bound =
                super::build_trusted_budget_context(&direct_req, &binding_rec.binding, &admitted)
                    .expect("bind_admitted_grant succeeds for exact facts");
            assert_eq!(bound.action.policy, expected_policy);
            assert_eq!(bound.grants.len(), 2);
            assert_eq!(bound.grants[0].grant_id, ROOT_GRANT_ID);
            assert_eq!(bound.grants[1].grant_id, "grant-child-a");
            assert_eq!(bound.tariff.max_price, direct_req.request_budget);
            assert_eq!(
                bound.binding.as_ref().unwrap().binding_version,
                direct_req.expected_binding_version
            );

            let mut wrong_req_binding = direct_req.clone();
            wrong_req_binding.binding_id = "other-binding".to_owned();
            assert_eq!(
                super::build_trusted_budget_context(
                    &wrong_req_binding,
                    &binding_rec.binding,
                    &admitted,
                ),
                Err(FinalDenyCode::HmacOrBindingInvalid)
            );

            let mut zero_binding_ver = direct_req.clone();
            zero_binding_ver.expected_binding_version = 0;
            assert_eq!(
                super::build_trusted_budget_context(
                    &zero_binding_ver,
                    &binding_rec.binding,
                    &admitted,
                ),
                Err(FinalDenyCode::HmacOrBindingInvalid)
            );

            let mut revoked_binding = binding_rec.binding.clone();
            revoked_binding.revoked = true;
            assert_eq!(
                super::build_trusted_budget_context(&direct_req, &revoked_binding, &admitted),
                Err(FinalDenyCode::Revoked)
            );

            let mut no_binding_budget = binding_rec.binding.clone();
            no_binding_budget.max_budget = None;
            assert_eq!(
                super::build_trusted_budget_context(&direct_req, &no_binding_budget, &admitted),
                Err(FinalDenyCode::BudgetExceeded)
            );

            let mut widened_binding = binding_rec.binding.clone();
            widened_binding.max_budget = Some(budget(11, 100, 60_000, 10));
            assert_eq!(
                super::build_trusted_budget_context(&direct_req, &widened_binding, &admitted),
                Err(FinalDenyCode::HmacOrBindingInvalid)
            );

            let mut shifted_expiry = binding_rec.binding.clone();
            shifted_expiry.expires_at_ms = Some(T0 + HOUR_MS + 1);
            assert_eq!(
                super::build_trusted_budget_context(&direct_req, &shifted_expiry, &admitted),
                Err(FinalDenyCode::HmacOrBindingInvalid)
            );

            let mut shifted_verified = binding_rec.binding.clone();
            shifted_verified.verified_at_ms = T0 + 1;
            assert_eq!(
                super::build_trusted_budget_context(&direct_req, &shifted_verified, &admitted),
                Err(FinalDenyCode::HmacOrBindingInvalid)
            );

            let mut wrong_price = direct_req.clone();
            wrong_price.tariff.max_price = budget(4, 10, 1_000, 1);
            assert_eq!(
                super::build_trusted_budget_context(&wrong_price, &binding_rec.binding, &admitted),
                Err(FinalDenyCode::BudgetMismatch)
            );

            let mut wrong_policy = direct_req.clone();
            wrong_policy.expected_policy.generation += 1;
            assert_eq!(
                super::build_trusted_budget_context(&wrong_policy, &binding_rec.binding, &admitted),
                Err(FinalDenyCode::GrantDenied)
            );

            let mut wrong_actor = direct_req.clone();
            wrong_actor.channel.actor.executor_version = "9.9.9".to_owned();
            assert_eq!(
                super::build_trusted_budget_context(&wrong_actor, &binding_rec.binding, &admitted),
                Err(FinalDenyCode::OwnerOrChannelMismatch)
            );

            let mut wrong_grant = direct_req.clone();
            wrong_grant.grant_id = "grant-other".to_owned();
            assert_eq!(
                super::build_trusted_budget_context(&wrong_grant, &binding_rec.binding, &admitted),
                Err(FinalDenyCode::GrantDenied)
            );

            let mut narrow_source = direct_req.clone();
            narrow_source.source.limit = budget(50, 1_000, 120_000, 100);
            assert_eq!(
                super::build_trusted_budget_context(
                    &narrow_source,
                    &binding_rec.binding,
                    &admitted,
                ),
                Err(FinalDenyCode::BudgetExceeded)
            );

            let mut late_source = direct_req.clone();
            late_source.source.started_at_ms = T0 + 1;
            assert_eq!(
                super::build_trusted_budget_context(&late_source, &binding_rec.binding, &admitted),
                Err(FinalDenyCode::DeadlineExpired)
            );

            Ok(())
        })
        .expect("bind_admitted_grant integration checks");

    let no_reserve = storage
        .with_transaction(|tx| {
            budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: env.profile_id.as_str().to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: "op-bind-direct".to_owned(),
                },
            )
        })
        .expect("lookup direct key");
    assert!(no_reserve.is_none());
    assert_eq!(exec.count(), 1);
}

#[test]
fn h3_control_revoke_grant_is_atomic_idempotent_and_rejects_conflicts() {
    let mut env = TestEnv::new(
        "h3-rev-atomic",
        EnvOpts {
            seed_children: vec![
                ("grant-child-a", "exec-child-a"),
                ("grant-child-b", "exec-child-b"),
            ],
            ..EnvOpts::default()
        },
    );
    let exec = RecordingExecutor::new();
    let ctx = crate::storage::atomic::TrustedContext::new(
        OWNER_USER.to_owned(),
        env.profile_id.clone(),
        1,
    )
    .unwrap();
    let key_a = OperationKey::new("op-ctrl-rvk-child-a-0001").unwrap();
    let key_a_alt = OperationKey::new("op-ctrl-rvk-child-a-0002").unwrap();
    let key_foreign = OperationKey::new("op-ctrl-rvk-foreign-0001").unwrap();
    let authority = TrustedAuthority::bind(env.profile_id.as_str()).unwrap();
    let revoke_a = RevokeGrantRequest {
        grant_id: "grant-child-a".to_owned(),
        expected_version: 1,
        kind: RevocationKind::Revoked,
        reason_code: "USER_REVOKED".to_owned(),
    };

    let first = env
        .service()
        .submit_control_revoke_grant(
            ctx.clone(),
            key_a.clone(),
            authority.clone(),
            revoke_a.clone(),
            env.policy.clone(),
            T0 + 5,
        )
        .expect("fresh atomic control revoke");
    assert!(!first.replayed);
    assert!(!first.value.already_revoked);
    assert!(first.value.audit_seq.is_some());

    // Restart service and verify replay, conflict isolation, foreign owner, and sibling survival.
    let storage = env.shutdown_and_reopen();
    let restarted = FinalAdmissionService::new(
        storage,
        env.admission_gate.clone(),
        WriterConfig::default(),
        Arc::clone(&env.policy_store),
        Arc::new(InMemoryAuditSink::new(64)),
        Arc::new(StaticHmacResolver {
            seed: Some(HMAC_KEY_BYTE),
        }),
        env.clock.clone(),
    )
    .expect("restart finalgate service");

    let replayed = restarted
        .submit_control_revoke_grant(
            ctx.clone(),
            key_a.clone(),
            authority.clone(),
            revoke_a.clone(),
            env.policy.clone(),
            T0 + 15,
        )
        .expect("idempotent replay after restart");
    assert!(replayed.replayed);
    assert!(replayed.value.already_revoked);
    assert_eq!(replayed.value.audit_seq, first.value.audit_seq);
    assert_eq!(replayed.value.revoked_at_ms, T0 + 5);

    let mut mutated_reason = revoke_a.clone();
    mutated_reason.reason_code = "OTHER_REASON".to_owned();
    let err_reason = restarted
        .submit_control_revoke_grant(
            ctx.clone(),
            key_a.clone(),
            authority.clone(),
            mutated_reason,
            env.policy.clone(),
            T0 + 20,
        )
        .expect_err("mutated reason must conflict");
    assert!(err_reason.to_string().contains("idempotency_conflict"));

    let revoke_b = RevokeGrantRequest {
        grant_id: "grant-child-b".to_owned(),
        expected_version: 1,
        kind: RevocationKind::Revoked,
        reason_code: "USER_REVOKED".to_owned(),
    };
    let err_target = restarted
        .submit_control_revoke_grant(
            ctx.clone(),
            key_a,
            authority.clone(),
            revoke_b.clone(),
            env.policy.clone(),
            T0 + 20,
        )
        .expect_err("reused key for different grant must conflict");
    assert!(err_target.to_string().contains("idempotency_conflict"));

    let foreign_ctx = crate::storage::atomic::TrustedContext::new(
        "foreign-owner".to_owned(),
        env.profile_id.clone(),
        1,
    )
    .unwrap();
    let err_foreign = restarted
        .submit_control_revoke_grant(
            foreign_ctx,
            key_foreign,
            authority.clone(),
            revoke_b.clone(),
            env.policy.clone(),
            T0 + 20,
        )
        .expect_err("foreign owner must be denied");
    assert!(err_foreign.to_string().contains("policy_denied"));

    let mut alt_cancel_a = revoke_a;
    alt_cancel_a.kind = RevocationKind::Cancelled;
    alt_cancel_a.reason_code = "LATE_CANCEL".to_owned();
    let already = restarted
        .submit_control_revoke_grant(
            ctx.clone(),
            key_a_alt,
            authority.clone(),
            alt_cancel_a,
            env.policy.clone(),
            T0 + 25,
        )
        .expect("distinct key on already-revoked grant writes receipt only");
    assert!(!already.replayed);
    assert!(already.value.already_revoked);
    assert!(already.value.audit_seq.is_none());

    // Revoked branch is denied; sibling branch was not poisoned by conflicting revokes.
    let mut req_a = env.base_request("op-child-a-after", "GET", "/reports", 2);
    req_a.grant_id = "grant-child-a".to_owned();
    req_a.channel.actor = actor_binding(env.profile_id.as_str(), "exec-child-a");
    assert_denied(
        restarted.admit_and_dispatch(req_a, env.freshness(), &exec),
        FinalDenyCode::Revoked,
    );
    let mut req_b = env.base_request("op-child-b-after", "GET", "/reports", 2);
    req_b.grant_id = "grant-child-b".to_owned();
    req_b.channel.actor = actor_binding(env.profile_id.as_str(), "exec-child-b");
    assert!(matches!(
        restarted.admit_and_dispatch(req_b, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);

    restarted.shutdown_drain().expect("shutdown restarted");
    let mut inspect = ProfileStorage::open(
        &StaticResolver {
            path: env._dir.db_path(),
        },
        env.profile_id.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen for inspect");
    let counts = inspect
        .with_transaction(|tx| {
            let rev_rows = tx
                .query_row("SELECT COUNT(*) FROM guanxi_grant_revocations;", &[])?
                .get_i64(0)?;
            let audit_rows = tx
                .query_row(
                    "SELECT COUNT(*) FROM guanxi_grant_audit WHERE event_kind = 'revoke';",
                    &[],
                )?
                .get_i64(0)?;
            let receipt_rows = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_receipts WHERE method = 'grant.revoke';",
                    &[],
                )?
                .get_i64(0)?;
            let outbox_rows = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_outbox WHERE topic = 'grant.revoked';",
                    &[],
                )?
                .get_i64(0)?;
            // Revoking `grant.revoke` authority blocks further revocations without new rows.
            set_authority_tx(
                tx,
                OWNER_USER,
                &env.profile_id,
                grants::GRANT_METHOD_REVOKE,
                2,
                true,
            )?;
            Ok((rev_rows, audit_rows, receipt_rows, outbox_rows))
        })
        .expect("inspect counts");
    assert_eq!(counts, (1, 1, 2, 1));

    let locked_svc = FinalAdmissionService::new(
        inspect,
        env.admission_gate.clone(),
        WriterConfig::default(),
        Arc::clone(&env.policy_store),
        Arc::new(InMemoryAuditSink::new(64)),
        Arc::new(StaticHmacResolver {
            seed: Some(HMAC_KEY_BYTE),
        }),
        env.clock.clone(),
    )
    .expect("restart with revoked grant.revoke authority");
    let err_auth = locked_svc
        .submit_control_revoke_grant(
            ctx,
            OperationKey::new("op-ctrl-rvk-child-b-0001").unwrap(),
            authority,
            revoke_b,
            env.policy.clone(),
            T0 + 30,
        )
        .expect_err("revoked grant.revoke authority must deny");
    assert!(err_auth.to_string().contains("policy_denied"));
    let mut req_b2 = env.base_request("op-child-b-after-2", "GET", "/reports", 2);
    req_b2.grant_id = "grant-child-b".to_owned();
    req_b2.channel.actor = actor_binding(env.profile_id.as_str(), "exec-child-b");
    assert!(matches!(
        locked_svc.admit_and_dispatch(req_b2, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 2);
    locked_svc.shutdown_drain().expect("shutdown locked_svc");
}

#[test]
fn new_consent_replay_denies_as_hmac_or_binding_invalid_without_reserve_or_send() {
    let mut env = TestEnv::new("consent-replay", EnvOpts::default());
    let exec = RecordingExecutor::new();
    let binding = DomainTrustBinding {
        binding_id: BINDING_ID.to_owned(),
        origin: "https://shop.example.com".to_owned(),
        peer_scope: PeerTrustScope::OwnerLocalOnly,
        allowed_classes: vec![DataSensitivityClass::PersonalPii],
        allowed_methods: vec!["GET".to_owned()],
        path_prefixes: vec!["/reports".to_owned()],
        max_budget: Some(budget(10, 100, 60_000, 10)),
        approved_by: "touch_id".to_owned(),
        verified_at_ms: T0,
        expires_at_ms: Some(T0 + HOUR_MS),
        policy_sha256: Some(env.policy.bundle_sha256.clone()),
        revoked: false,
    };
    let make_freshness = |recovery_id: &str, approval_id: &str| TrustFreshness::NewConsent {
        consent: L4GrantConsent::synthetic_recovery_for_test(
            OWNER_USER,
            env.profile_id.as_str(),
            env.binding_version,
            &binding,
            recovery_id,
            approval_id,
            T0,
        )
        .expect("synthetic recovery consent"),
        recovery_id: recovery_id.to_owned(),
    };

    assert!(matches!(
        env.service().admit_and_dispatch(
            env.base_request("op-consent-fresh", "GET", "/reports", 2),
            make_freshness("rec-fg-1", "appr-fg-1"),
            &exec,
        ),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 1);

    for (op_key, recovery_id, approval_id) in [
        ("op-consent-reuse-rec", "rec-fg-1", "appr-fg-2"),
        ("op-consent-reuse-appr", "rec-fg-2", "appr-fg-1"),
    ] {
        assert_denied(
            env.service().admit_and_dispatch(
                env.base_request(op_key, "GET", "/reports", 2),
                make_freshness(recovery_id, approval_id),
                &exec,
            ),
            FinalDenyCode::HmacOrBindingInvalid,
        );
    }
    assert_eq!(exec.count(), 1);

    let mut storage = env.shutdown_and_reopen();
    let consumed_count = storage
        .with_transaction(|tx| {
            let row = tx.query_row("SELECT COUNT(*) FROM domain_trust_consumed_consents;", &[])?;
            row.get_i64(0)
        })
        .expect("count consumed consents");
    assert_eq!(consumed_count, 2);

    for op_key in ["op-consent-reuse-rec", "op-consent-reuse-appr"] {
        let status = storage
            .with_transaction(|tx| {
                budgets::reservation_status(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER_USER.to_owned(),
                        profile_id: env.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: op_key.to_owned(),
                    },
                )
            })
            .expect("lookup reservation status");
        assert!(status.is_none(), "unexpected reservation for {op_key}");
    }
}
