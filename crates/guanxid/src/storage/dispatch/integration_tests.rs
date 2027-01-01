//! End-to-end SQLCipher integration tests for `#105` x `#106` x `#107` via `RealDispatchService`.
//!
//! Uses real `atomic` receipts/outbox, real HMAC-authenticated `domain_trust_bindings`, real
//! `grants` + Cedar `#85` `PolicyStore`, real `budgets` ledger (`#105`), real
//! `finalgate::admit_in_tx` (`#106`), real `dispatch` (`#107`), and a separate SQLCipher
//! controlled receiver profile. Zero network calls and zero mocks of `#105`/`#106`/`#107`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};

use crate::authorization::{
    sha256_bytes, stage_and_validate, standard_policy_bundle_candidate,
    standard_trusted_policy_config, to_lower_hex, InMemoryAuditSink, OwnerContext, PolicyClock,
    PolicyStore, SecretKey,
};
use crate::storage::atomic::{self, AtomicLimits, TrustedContext};
use crate::storage::budgets::{
    self, AccountKind, BudgetAccountRef, BudgetUsage, DisputeReason, OperationLookup,
    ReservationState, TrustedSource, TrustedTariff,
};
use crate::storage::finalgate::{
    validate_request_facts, DispatchTargetKind, ExpectedOperationFacts, FinalAdmissionRequest,
    FinalDenyCode, OutboxRetryFacts, PreparedExecutorRequest, TrustedChannelFacts,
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
    AdmissionGate, OpenMode, OperationKey, ProfileId, ProfileResolver, ProfileStorage,
    ResolvedProfile, SqlValue, StorageConfig, StorageError, StorageKey, WriterConfig,
};

use super::integration::{
    budget_reservation_id, decode_action_sha256_hex, OwnedConfirmedAck, OwnedEventSpec,
    OwnedMarkRequest, OwnedNoEffectReconciliation, OwnedOutcomeReport, RealDeliveryOutcome,
    RealDispatchService, TestAuthorityDriver,
};
use super::{
    migrate, AbortDecision, AckDecision, AttemptView, EpochDecision, EventStatus, OutcomeDecision,
    ReconcileDecision, RegistrationOutcome, SendObservation,
};

const T0: u64 = 1_766_600_000_000;
const HOUR_MS: u64 = 3_600_000;
const ISSUER: &str = "dispatch-int-issuer";
const KEY_ID: &str = "dispatch-int-key";
const OWNER_USER: &str = "owner-local";
const NODE_ID: &str = "node-local-1";
const BINDING_ID: &str = "tofu-int-shop-1";
const ROOT_GRANT_ID: &str = "grant-int-root-1";
const SENDER_KEY: u8 = 0x41;
const RECV_KEY: u8 = 0x52;
const HMAC_KEY: u8 = 0x73;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static PROFILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_profile_id(prefix: &str) -> ProfileId {
    let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
    ProfileId::new(format!("{prefix}-{}-{seq}", std::process::id())).expect("profile id")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("gx-dint-{}-{seq}-{tag}", std::process::id()));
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

    fn now(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

impl PolicyClock for MutableClock {
    fn now_ms(&self) -> u64 {
        self.now()
    }
}

fn open_db(path: &Path, pid: &ProfileId, mode: OpenMode, key_byte: u8) -> ProfileStorage {
    ProfileStorage::open(
        &StaticResolver {
            path: path.to_path_buf(),
            key_byte,
        },
        pid.clone(),
        mode,
        StorageConfig::default(),
    )
    .expect("open sqlcipher db")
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
        session_id: "sess-int-1".to_owned(),
        task_id: "task-int-1".to_owned(),
        node_id: NODE_ID.to_owned(),
        area_id: "area-int-1".to_owned(),
        recipient_id: recipient.to_owned(),
        executor_id: "exec-local".to_owned(),
        executor_version: "1.0.0".to_owned(),
        artifact_sha256: sha_tag("artifact-int-1"),
    }
}

fn make_policy_store() -> (Arc<PolicyStore>, PolicyBinding) {
    let secret = SecretKey::new(b"dispatch-int-signing-key-32bytes".to_vec()).expect("secret");
    let store = Arc::new(PolicyStore::new_in_memory());
    let candidate = standard_policy_bundle_candidate(
        "dispatch-int-v1",
        1,
        ISSUER,
        KEY_ID,
        &secret,
        T0 - 1_000,
        T0 + 2 * HOUR_MS,
    );
    let cfg = standard_trusted_policy_config(ISSUER, KEY_ID, secret, T0, 24 * HOUR_MS);
    let validated = stage_and_validate(&cfg, candidate).expect("valid policy bundle");
    let gen = store.publish(validated, T0).expect("publish policy");
    let binding = PolicyBinding {
        generation: gen.generation,
        bundle_sha256: gen.bundle_sha256.clone(),
    };
    (store, binding)
}

#[derive(Clone, Debug)]
struct RecvAck {
    confirmation_id: String,
    result_sha256: [u8; 32],
    actual_units: i64,
}

enum RecvResult {
    Applied(RecvAck),
    Duplicate(RecvAck),
    Rejected {
        retryable: bool,
        retry_after_ms: u64,
    },
    StaleEpoch,
}

struct ControlledReceiver {
    storage: ProfileStorage,
    enforce_epoch_barrier: bool,
}

impl ControlledReceiver {
    fn create(path: &Path, pid: ProfileId, epoch: u64) -> Self {
        let mut storage = open_db(path, &pid, OpenMode::CreateNew, RECV_KEY);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "CREATE TABLE recv_state (
                        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                        epoch INTEGER NOT NULL CHECK (epoch >= 1),
                        applied_count INTEGER NOT NULL CHECK (applied_count >= 0),
                        charge_count INTEGER NOT NULL CHECK (charge_count >= 0),
                        delivery_count INTEGER NOT NULL CHECK (delivery_count >= 0)
                    ) STRICT;",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE recv_effects (
                        effect_key TEXT PRIMARY KEY,
                        billing_key TEXT NOT NULL,
                        epoch INTEGER NOT NULL CHECK (epoch >= 1),
                        confirmation_id TEXT NOT NULL,
                        result_sha256 BLOB NOT NULL CHECK (length(result_sha256) = 32),
                        dedup_until_ms INTEGER NOT NULL CHECK (dedup_until_ms >= 0)
                    ) STRICT;",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE recv_applied_log (
                        applied_seq INTEGER PRIMARY KEY,
                        effect_key TEXT NOT NULL
                    ) STRICT;",
                    &[],
                )?;
                tx.execute(
                    "INSERT INTO recv_state (
                        singleton_id, epoch, applied_count, charge_count, delivery_count
                     ) VALUES (1, ?1, 0, 0, 0);",
                    &[SqlValue::Integer(epoch as i64)],
                )?;
                Ok(())
            })
            .expect("create receiver");
        Self {
            storage,
            enforce_epoch_barrier: true,
        }
    }

    fn open(path: &Path, pid: ProfileId) -> Self {
        Self {
            storage: open_db(path, &pid, OpenMode::OpenExisting, RECV_KEY),
            enforce_epoch_barrier: true,
        }
    }

    fn set_epoch(&mut self, epoch: u64) {
        self.storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE recv_state SET epoch = ?1 WHERE singleton_id = 1 AND epoch < ?1;",
                    &[SqlValue::Integer(epoch as i64)],
                )?;
                Ok(())
            })
            .expect("set epoch");
    }

    fn receive(
        &mut self,
        view: &AttemptView<'_>,
        now_ms: u64,
        dedup_window_ms: u64,
        actual_units: i64,
        perm_reject: bool,
    ) -> RecvResult {
        let enforce = self.enforce_epoch_barrier;
        let mut out = RecvResult::StaleEpoch;
        self.storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE recv_state SET delivery_count = delivery_count + 1
                     WHERE singleton_id = 1;",
                    &[],
                )?;
                let cur_epoch = tx
                    .query_row("SELECT epoch FROM recv_state WHERE singleton_id = 1;", &[])?
                    .get_i64(0)? as u64;
                if enforce {
                    if view.fencing_epoch < cur_epoch {
                        out = RecvResult::StaleEpoch;
                        return Ok(());
                    }
                    if view.fencing_epoch > cur_epoch {
                        tx.execute(
                            "UPDATE recv_state SET epoch = ?1 WHERE singleton_id = 1;",
                            &[SqlValue::Integer(view.fencing_epoch as i64)],
                        )?;
                    }
                }
                if perm_reject {
                    out = RecvResult::Rejected {
                        retryable: false,
                        retry_after_ms: 0,
                    };
                    return Ok(());
                }
                let existing = tx
                    .query_row(
                        "SELECT COUNT(*) FROM recv_effects WHERE effect_key = ?1;",
                        &[SqlValue::Text(view.effect_key.to_owned())],
                    )?
                    .get_i64(0)?;
                if existing == 1 && enforce {
                    let row = tx.query_row(
                        "SELECT billing_key, epoch, confirmation_id, result_sha256, dedup_until_ms
                         FROM recv_effects WHERE effect_key = ?1;",
                        &[SqlValue::Text(view.effect_key.to_owned())],
                    )?;
                    let stored_epoch = row.get_i64(1)? as u64;
                    let confirmation_id = row.get_text(2)?.to_owned();
                    let until = row.get_i64(4)? as u64;
                    let Some(SqlValue::Blob(bytes)) = row.get(3) else {
                        return Err(StorageError::TransactionFailed("bad digest".to_owned()));
                    };
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(bytes);
                    if stored_epoch > view.fencing_epoch {
                        out = RecvResult::StaleEpoch;
                        return Ok(());
                    }
                    if row.get_text(0)? == view.billing_key && now_ms < until {
                        out = RecvResult::Duplicate(RecvAck {
                            confirmation_id,
                            result_sha256: digest,
                            actual_units,
                        });
                        return Ok(());
                    }
                }
                let digest = sha256_bytes(format!("res:{}", view.effect_key).as_bytes());
                let confirmation_id = format!("conf:{}", view.effect_key);
                let until = now_ms.saturating_add(dedup_window_ms);
                if existing == 0 {
                    tx.execute(
                        "INSERT INTO recv_effects (
                            effect_key, billing_key, epoch, confirmation_id,
                            result_sha256, dedup_until_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
                        &[
                            SqlValue::Text(view.effect_key.to_owned()),
                            SqlValue::Text(view.billing_key.to_owned()),
                            SqlValue::Integer(view.fencing_epoch as i64),
                            SqlValue::Text(confirmation_id.clone()),
                            SqlValue::Blob(digest.to_vec()),
                            SqlValue::Integer(until as i64),
                        ],
                    )?;
                }
                let next_seq = tx
                    .query_row(
                        "SELECT applied_count FROM recv_state WHERE singleton_id = 1;",
                        &[],
                    )?
                    .get_i64(0)?
                    + 1;
                tx.execute(
                    "UPDATE recv_state
                     SET applied_count = applied_count + 1, charge_count = charge_count + 1
                     WHERE singleton_id = 1;",
                    &[],
                )?;
                tx.execute(
                    "INSERT INTO recv_applied_log (applied_seq, effect_key) VALUES (?1, ?2);",
                    &[
                        SqlValue::Integer(next_seq),
                        SqlValue::Text(view.effect_key.to_owned()),
                    ],
                )?;
                out = RecvResult::Applied(RecvAck {
                    confirmation_id,
                    result_sha256: digest,
                    actual_units,
                });
                Ok(())
            })
            .expect("receiver tx");
        out
    }

    fn counters(&mut self) -> (u64, u64, u64, u64) {
        self.storage
            .with_transaction(|tx| {
                let row = tx.query_row(
                    "SELECT epoch, applied_count, charge_count, delivery_count
                     FROM recv_state WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok((
                    row.get_i64(0)? as u64,
                    row.get_i64(1)? as u64,
                    row.get_i64(2)? as u64,
                    row.get_i64(3)? as u64,
                ))
            })
            .expect("recv counters")
    }

    fn applied_order(&mut self) -> Vec<String> {
        self.storage
            .with_transaction(|tx| {
                let total = tx
                    .query_row("SELECT COUNT(*) FROM recv_applied_log;", &[])?
                    .get_i64(0)?;
                let mut out = Vec::new();
                for offset in 0..total {
                    let row = tx.query_row(
                        "SELECT effect_key FROM recv_applied_log
                         ORDER BY applied_seq ASC LIMIT 1 OFFSET ?1;",
                        &[SqlValue::Integer(offset)],
                    )?;
                    out.push(row.get_text(0)?.to_owned());
                }
                Ok(out)
            })
            .expect("applied order")
    }

    fn close(self) {
        self.storage.close().expect("close receiver");
    }
}

struct SeededOp {
    op_key: String,
    event_id: String,
}

struct IntEnv {
    dir: TempDir,
    sender_db: PathBuf,
    recv_db: PathBuf,
    profile_id: ProfileId,
    recv_profile_id: ProfileId,
    policy_store: Arc<PolicyStore>,
    policy: PolicyBinding,
    clock: Arc<MutableClock>,
    binding: DomainTrustBinding,
    binding_version: u64,
    binding_row_seq: u64,
    ops: Vec<SeededOp>,
}

impl IntEnv {
    fn new(tag: &str, op_keys: &[&str], binding_limit: BudgetEnvelope) -> Self {
        let dir = TempDir::new(tag);
        let sender_db = dir.join("sender.db");
        let recv_db = dir.join("recv.db");
        let profile_id = next_profile_id("prof-dint");
        let recv_profile_id = next_profile_id("prof-dint-recv");
        let (policy_store, policy) = make_policy_store();
        let clock = Arc::new(MutableClock::new(T0));

        let mut storage = open_db(&sender_db, &profile_id, OpenMode::CreateNew, SENDER_KEY);
        atomic::migrate(&mut storage, AtomicLimits::default()).expect("atomic migrate");
        migrate(&mut storage).expect("dispatch migrate");
        let hmac_key = DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY; 32]).expect("hmac");
        let owner = owner_ctx(profile_id.as_str());
        let trust_ctx =
            TrustedContext::new(owner.user_id.clone(), profile_id.clone(), 1).expect("trust ctx");

        let (binding, binding_version, binding_row_seq, ops) = storage
            .with_transaction(|tx| {
                for method in [
                    TRUST_METHOD_GRANT,
                    TRUST_METHOD_REVOKE,
                    TRUST_METHOD_USE,
                    grants::GRANT_METHOD_REVOKE,
                ] {
                    atomic::set_authority_tx(tx, OWNER_USER, &profile_id, method, 1, false)?;
                }
                trust::migrate_domain_trust_bindings(tx)?;
                grants::ensure_grant_schema(tx)?;
                budgets::ensure_budget_schema(tx, profile_id.as_str())?;

                let binding = DomainTrustBinding {
                    binding_id: BINDING_ID.to_owned(),
                    origin: "https://shop.example.com".to_owned(),
                    peer_scope: PeerTrustScope::OwnerLocalOnly,
                    allowed_classes: vec![DataSensitivityClass::PersonalPii],
                    allowed_methods: vec!["GET".to_owned()],
                    path_prefixes: vec!["/reports".to_owned()],
                    max_budget: Some(binding_limit),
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
                    "l4-appr-int-1",
                    T0,
                )?;
                let grant_op_key = OperationKey::new("grant-binding-int-1").expect("op key");
                let env = TrustCommandEnvelope {
                    ctx: &trust_ctx,
                    owner: &owner,
                    profile_id: &profile_id,
                    operation_key: &grant_op_key,
                    params_schema_version: 1,
                };
                let granted = trust::grant_domain_binding(
                    tx,
                    &env,
                    &hmac_key,
                    &GrantDomainTrustBindingRequest {
                        expected_version: 0,
                        new_version: 1,
                        binding: binding.clone(),
                    },
                    &consent,
                    T0,
                )?;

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
                        budget: budget(100, 1_000, 120_000, 100),
                        expires_at_ms: Some(T0 + HOUR_MS),
                        constraints: GrantConstraints {
                            allowed_actions: vec![ActionClass::ExternalWrite],
                            allowed_egress: vec![EgressZone::AllowlistedExternal],
                            inherited_taint: TaintLevel::CleanUserIntent,
                            owner_local_only: true,
                            allow_sensitive_transfer: false,
                            can_delegate: true,
                        },
                    },
                    &policy,
                    T0,
                )?;

                let mut ops = Vec::with_capacity(op_keys.len());
                for op_key_str in op_keys {
                    let meta = atomic::verify_command_access(tx, &trust_ctx, TRUST_METHOD_USE)?;
                    let plan =
                        atomic::plan_outbox_event(&meta, "domain_trust.dispatch_requested", "{}")?;
                    atomic::write_outbox_event(tx, &trust_ctx, &plan)?;
                    let op_key = OperationKey::new(*op_key_str).expect("op key");
                    let cmd_req = atomic::CommandRequest {
                        ctx: &trust_ctx,
                        method: TRUST_METHOD_USE,
                        operation_key: &op_key,
                        params_schema_version: 1,
                        canonical_payload: b"{}",
                    };
                    atomic::write_command_receipt(tx, &cmd_req, "{}", Some(&plan.event_id))?;
                    let usage = atomic::plan_command_usage(&meta, 2 + plan.payload_bytes as usize)?;
                    atomic::commit_command_usage(tx, &meta, &usage, Some(&plan))?;
                    ops.push(SeededOp {
                        op_key: (*op_key_str).to_owned(),
                        event_id: plan.event_id,
                    });
                }
                Ok((binding, granted.version, granted.row_sequence, ops))
            })
            .expect("seed integration env");
        storage.close().expect("close seeded sender");

        Self {
            dir,
            sender_db,
            recv_db,
            profile_id,
            recv_profile_id,
            policy_store,
            policy,
            clock,
            binding,
            binding_version,
            binding_row_seq,
            ops,
        }
    }

    fn start_service(&self) -> Arc<RealDispatchService> {
        let storage = open_db(
            &self.sender_db,
            &self.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        Arc::new(
            RealDispatchService::new(
                storage,
                AdmissionGate::new(),
                WriterConfig::default(),
                Arc::clone(&self.policy_store),
                Arc::new(InMemoryAuditSink::new(64)),
                Arc::new(StaticHmacResolver { key_byte: HMAC_KEY }),
                self.clock.clone(),
            )
            .expect("start real dispatch service"),
        )
    }

    fn start_service_with_post_hook(
        &self,
        post_hook: Arc<dyn Fn() + Send + Sync>,
    ) -> Arc<RealDispatchService> {
        let storage = open_db(
            &self.sender_db,
            &self.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        Arc::new(
            RealDispatchService::new_with_hooks(
                storage,
                AdmissionGate::new(),
                WriterConfig::default(),
                Arc::clone(&self.policy_store),
                Arc::new(InMemoryAuditSink::new(64)),
                Arc::new(StaticHmacResolver { key_byte: HMAC_KEY }),
                self.clock.clone(),
                None,
                Some(post_hook),
            )
            .expect("start real dispatch service with hook"),
        )
    }

    fn ctx(&self) -> TrustedContext {
        TrustedContext::new(OWNER_USER, self.profile_id.clone(), 1).expect("ctx")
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
            .expect("freshness"),
        )
    }

    fn new_consent_freshness(
        &self,
        recovery_id: &str,
        approval_id: &str,
        decided_at_ms: u64,
    ) -> TrustFreshness {
        let consent = L4GrantConsent::synthetic_recovery_for_test(
            OWNER_USER,
            self.profile_id.as_str(),
            self.binding_version,
            &self.binding,
            recovery_id,
            approval_id,
            decided_at_ms,
        )
        .expect("synthetic recovery consent");
        TrustFreshness::NewConsent {
            consent,
            recovery_id: recovery_id.to_owned(),
        }
    }

    fn consumed_consent_count(&self) -> i64 {
        let mut storage = open_db(
            &self.sender_db,
            &self.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        let count = storage
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT COUNT(*) FROM domain_trust_consumed_consents
                     WHERE owner_id = ?1 AND profile_id = ?2;",
                    &[
                        SqlValue::Text(OWNER_USER.to_owned()),
                        SqlValue::Text(self.profile_id.as_str().to_owned()),
                    ],
                )?
                .get_i64(0)
            })
            .expect("count consumed consents");
        storage.close().expect("close");
        count
    }

    fn request(&self, op_key: &str, amount_usd: u64) -> FinalAdmissionRequest {
        let req_budget = budget(amount_usd, 10, 1_000, 1);
        let intent = "read:Reports".to_owned();
        let body_sha = sha_tag("body-int-1");
        FinalAdmissionRequest {
            channel: TrustedChannelFacts {
                owner: owner_ctx(self.profile_id.as_str()),
                profile_id: self.profile_id.clone(),
                node_id: NODE_ID.to_owned(),
                actor: actor_binding(self.profile_id.as_str(), "exec-local"),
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
            action_id: "act-int-reports-1".to_owned(),
            grant_id: ROOT_GRANT_ID.to_owned(),
            expected_grant_version: 1,
            binding_id: BINDING_ID.to_owned(),
            expected_binding_version: self.binding_version,
            expected_policy: self.policy.clone(),
            authority_revision: 1,
            operation_key: OperationKey::new(op_key).expect("op key"),
            source: TrustedSource {
                source_id: "src-main".to_owned(),
                limit: budget(500, 5_000, 120_000, 500),
                started_at_ms: T0,
                expires_at_ms: Some(T0 + HOUR_MS),
            },
            tariff: TrustedTariff {
                tariff_id: "tariff-int-1".to_owned(),
                tariff_version: 1,
                max_price: req_budget,
            },
            request_budget: req_budget,
            retry: None,
            preflight: None,
            deadline_ms: T0 + 30_000,
        }
    }

    fn event_spec(
        &self,
        op: &SeededOp,
        chain_id: &str,
        chain_seq: u64,
        effect_key: &str,
        req: &FinalAdmissionRequest,
        epoch: u64,
        generation: u64,
        dedup_window_ms: u64,
    ) -> OwnedEventSpec {
        let validated = validate_request_facts(req, T0).expect("valid facts");
        let action_sha256 =
            decode_action_sha256_hex(&validated.action_sha256).expect("action sha256");
        OwnedEventSpec {
            method: TRUST_METHOD_USE.to_owned(),
            operation_key: op.op_key.clone(),
            event_id: op.event_id.clone(),
            chain_id: chain_id.to_owned(),
            chain_seq,
            recipient: format!("{}{}", req.prepared.origin, req.prepared.path),
            action_sha256,
            effect_key: effect_key.to_owned(),
            billing_key: format!("bill-{chain_id}"),
            dedup_window_ms,
            deadline_ms: req.deadline_ms,
            max_attempts: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 500,
            reserve_units: req.request_budget.max_usd_micros as i64,
            fencing_epoch: epoch,
            authority_revision: req.authority_revision,
            policy_revision: req.expected_policy.generation,
            expected_generation: generation,
            now_ms: T0,
        }
    }

    fn mark_req(
        &self,
        spec: &OwnedEventSpec,
        executor: &str,
        expected_attempt: u64,
        generation: u64,
        lease_ms: u64,
        now_ms: u64,
    ) -> OwnedMarkRequest {
        OwnedMarkRequest {
            method: spec.method.clone(),
            operation_key: spec.operation_key.clone(),
            event_id: spec.event_id.clone(),
            executor_id: executor.to_owned(),
            fencing_epoch: spec.fencing_epoch,
            authority_revision: spec.authority_revision,
            policy_revision: spec.policy_revision,
            expected_generation: generation,
            expected_attempt,
            expected_deadline_ms: spec.deadline_ms,
            recipient: spec.recipient.clone(),
            action_sha256: spec.action_sha256,
            effect_key: spec.effect_key.clone(),
            billing_key: spec.billing_key.clone(),
            lease_ms,
            now_ms,
        }
    }

    fn lookup(&self, op_key: &str) -> OperationLookup {
        OperationLookup {
            owner_id: OWNER_USER.to_owned(),
            profile_id: self.profile_id.as_str().to_owned(),
            method: TRUST_METHOD_USE.to_owned(),
            operation_key: op_key.to_owned(),
        }
    }

    fn status(&self, svc: &RealDispatchService, event_id: &str) -> EventStatus {
        svc.inspect_events(self.ctx(), 100)
            .expect("inspect")
            .into_iter()
            .find(|ev| ev.event_id == event_id)
            .expect("event status")
    }

    fn atomic_delivery_states(&self, op_key: &str, event_id: &str) -> (String, String) {
        let mut storage = open_db(
            &self.sender_db,
            &self.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        let pair = storage
            .with_transaction(|tx| {
                let r = tx
                    .query_row(
                        "SELECT delivery_state FROM atomic_receipts
                         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
                           AND operation_key = ?4;",
                        &[
                            SqlValue::Text(OWNER_USER.to_owned()),
                            SqlValue::Text(self.profile_id.as_str().to_owned()),
                            SqlValue::Text(TRUST_METHOD_USE.to_owned()),
                            SqlValue::Text(op_key.to_owned()),
                        ],
                    )?
                    .get_text(0)?
                    .to_owned();
                let o = tx
                    .query_row(
                        "SELECT delivery_state FROM atomic_outbox
                         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3;",
                        &[
                            SqlValue::Text(OWNER_USER.to_owned()),
                            SqlValue::Text(self.profile_id.as_str().to_owned()),
                            SqlValue::Text(event_id.to_owned()),
                        ],
                    )?
                    .get_text(0)?
                    .to_owned();
                Ok((r, o))
            })
            .expect("atomic delivery states");
        storage.close().expect("close");
        pair
    }
}

fn shutdown(svc: Arc<RealDispatchService>) {
    Arc::try_unwrap(svc)
        .ok()
        .expect("unique service ref")
        .shutdown_drain()
        .expect("shutdown");
}

fn actual_usage(usd: u64) -> BudgetUsage {
    BudgetUsage {
        usd_micros: usd,
        tokens: 10,
        wall_time_ms: 100,
        steps: 1,
    }
}

fn make_ack(
    spec: &OwnedEventSpec,
    rsv_id: &str,
    attempt_id: &str,
    attempt_no: u64,
    executor: &str,
    ack: &RecvAck,
) -> OwnedConfirmedAck {
    OwnedConfirmedAck {
        method: spec.method.clone(),
        operation_key: spec.operation_key.clone(),
        event_id: spec.event_id.clone(),
        attempt_id: attempt_id.to_owned(),
        attempt_no,
        executor_id: executor.to_owned(),
        fencing_epoch: spec.fencing_epoch,
        reservation_id: rsv_id.to_owned(),
        recipient: spec.recipient.clone(),
        action_sha256: spec.action_sha256,
        effect_key: spec.effect_key.clone(),
        billing_key: spec.billing_key.clone(),
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: ack.actual_units,
    }
}

#[test]
fn real_integration_happy_path_single_mark_and_ack_after_restart() {
    let env = IntEnv::new("happy", &["op-int-happy-1"], budget(10, 100, 60_000, 10));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    let op = &env.ops[0];
    let req = env.request(&op.op_key, 2);
    let spec = env.event_spec(op, "chain-h", 1, "eff-happy-1", &req, 1, 1, 10_000);
    assert_eq!(
        svc.register_event(env.ctx(), clone_spec(&spec))
            .expect("register"),
        RegistrationOutcome::Registered
    );

    let mut captured: Option<RecvAck> = None;
    let delivery = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-1", 0, 1, 500, T0),
        req.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0, spec.dedup_window_ms, 2, false) {
            RecvResult::Applied(ack) => {
                captured = Some(ack);
                SendObservation::Ambiguous {
                    code: "ack_captured",
                }
            }
            _ => panic!("expected applied"),
        },
    );
    let RealDeliveryOutcome::Observed {
        attempt_id,
        attempt_no,
        reservation_id,
        ..
    } = delivery
    else {
        panic!("expected observed delivery");
    };
    assert_eq!(attempt_no, 1);
    assert_eq!(
        reservation_id,
        budget_reservation_id(
            OWNER_USER,
            env.profile_id.as_str(),
            TRUST_METHOD_USE,
            &op.op_key
        )
    );
    let rsv_mid = svc
        .reservation_status(env.lookup(&op.op_key))
        .expect("status")
        .expect("present");
    assert_eq!(rsv_mid.state, ReservationState::PossibleSend);

    let ack = captured.expect("ack");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 10,
        )
        .expect("settle"),
        AckDecision::Settled
    );
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    shutdown(svc);

    assert_eq!(
        env.atomic_delivery_states(&op.op_key, &op.event_id),
        ("acked".to_owned(), "acked".to_owned())
    );

    // Restart both sender and receiver SQLCipher profiles.
    receiver.close();
    let mut receiver = ControlledReceiver::open(&env.recv_db, env.recv_profile_id.clone());
    env.clock.set(T0 + 20);
    let svc = env.start_service();
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 20,
        )
        .expect("dup ack after restart"),
        AckDecision::DuplicateSettled
    );
    assert_eq!(
        svc.register_event(env.ctx(), clone_spec(&spec))
            .expect("re-register acked"),
        RegistrationOutcome::Refused("already_acked")
    );
    assert_eq!(
        svc.advance_generation(env.ctx(), 1, 2, T0 + 25)
            .expect("advance gen"),
        EpochDecision::Advanced
    );
    assert_eq!(
        svc.advance_generation(env.ctx(), 2, 1, T0 + 30)
            .expect("rollback gen"),
        EpochDecision::Refused("invalid_generation")
    );
    let rsv_done = svc
        .reservation_status(env.lookup(&op.op_key))
        .expect("status")
        .expect("present");
    assert_eq!(rsv_done.state, ReservationState::Settled);
    assert_eq!(rsv_done.actual, Some(actual_usage(2)));
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("balance")
        .expect("present");
    assert_eq!(bal.spent.usd_micros, 2);
    assert_eq!(bal.reserved.usd_micros, 0);
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_denies_without_admission_after_revoke_or_bad_coverage() {
    let env = IntEnv::new(
        "deny",
        &[
            "op-deny-budget",
            "op-deny-nobarrier",
            "op-deny-postrev",
            "op-deny-afterrev",
        ],
        budget(5, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    // Exceeded binding limit refuses before first byte with zero reservation held.
    let op_b = &env.ops[0];
    let req_b = env.request(&op_b.op_key, 9);
    let spec_b = env.event_spec(op_b, "chain-b", 1, "eff-deny-b", &req_b, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec_b))
        .expect("reg b");
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec_b, "exec-1", 0, 1, 500, T0),
            req_b,
            env.freshness(),
            None,
            None,
            true,
            |_| panic!("must not transmit on exceeded budget"),
        ),
        RealDeliveryOutcome::Denied(FinalDenyCode::BudgetExceeded)
    ));
    assert!(svc
        .reservation_status(env.lookup(&op_b.op_key))
        .expect("status")
        .is_none());

    // Unavailable receiver epoch barrier blocks automatic transfer before first byte.
    let op_nb = &env.ops[1];
    let req_nb = env.request(&op_nb.op_key, 2);
    let spec_nb = env.event_spec(op_nb, "chain-nb", 1, "eff-deny-nb", &req_nb, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec_nb))
        .expect("reg nb");
    let RealDeliveryOutcome::BarrierDenied { proof, reason } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_nb, "exec-1", 0, 1, 500, T0),
        req_nb,
        env.freshness(),
        None,
        None,
        false,
        |_| panic!("must not transmit without receiver epoch barrier"),
    ) else {
        panic!("expected barrier denial");
    };
    assert_eq!(reason, "receiver_epoch_barrier_unavailable");
    assert_eq!(
        svc.abort_confirmed_not_sent(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op_nb.op_key.clone(),
            proof,
            T0 + 5,
        )
        .expect("abort"),
        AbortDecision::Cancelled
    );
    assert_eq!(
        svc.reservation_status(env.lookup(&op_nb.op_key))
            .expect("status")
            .expect("present")
            .state,
        ReservationState::Cancelled
    );
    shutdown(svc);

    // Revocation between COMMIT and first byte denies via FinalFirstByteBarrier (0 bytes sent).
    let slot: Arc<OnceLock<Weak<RealDispatchService>>> = Arc::new(OnceLock::new());
    let slot_hook = Arc::clone(&slot);
    let profile_hook = env.profile_id.clone();
    let policy_hook = env.policy.clone();
    let svc = env.start_service_with_post_hook(Arc::new(move || {
        if let Some(weak) = slot_hook.get() {
            if let Some(s) = weak.upgrade() {
                let ctx_hook =
                    TrustedContext::new(OWNER_USER, profile_hook.clone(), 1).expect("ctx");
                let _ = s
                    .revoke_grant(
                        ctx_hook,
                        OperationKey::new("op-rvk-post-commit-0001").expect("op key"),
                        TrustedAuthority::bind(profile_hook.as_str()).expect("auth"),
                        RevokeGrantRequest {
                            grant_id: ROOT_GRANT_ID.to_owned(),
                            expected_version: 1,
                            kind: RevocationKind::Revoked,
                            reason_code: "POST_COMMIT_REVOKE".to_owned(),
                        },
                        policy_hook.clone(),
                        T0 + 10,
                    )
                    .expect("revoke grant");
            }
        }
    }));
    let _ = slot.set(Arc::downgrade(&svc));

    let op_pr = &env.ops[2];
    let req_pr = env.request(&op_pr.op_key, 2);
    let spec_pr = env.event_spec(op_pr, "chain-pr", 1, "eff-deny-pr", &req_pr, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec_pr))
        .expect("reg pr");
    env.clock.set(T0 + 10);
    let RealDeliveryOutcome::BarrierDenied { proof, reason } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_pr, "exec-1", 0, 1, 500, T0 + 10),
        req_pr,
        env.freshness(),
        None,
        None,
        true,
        |_| panic!("must not transmit after post-commit grant revoke"),
    ) else {
        panic!("expected post-commit barrier denial");
    };
    assert_eq!(reason, FinalDenyCode::Revoked.as_tag());
    assert_eq!(
        svc.abort_confirmed_not_sent(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op_pr.op_key.clone(),
            proof,
            T0 + 15,
        )
        .expect("abort post-commit"),
        AbortDecision::Cancelled
    );

    // Subsequent send after revoke is refused before any reserve or first byte.
    let op_ar = &env.ops[3];
    let req_ar = env.request(&op_ar.op_key, 2);
    let spec_ar = env.event_spec(op_ar, "chain-ar", 1, "eff-deny-ar", &req_ar, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec_ar))
        .expect("reg ar");
    env.clock.set(T0 + 20);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec_ar, "exec-1", 0, 1, 500, T0 + 20),
            req_ar,
            env.freshness(),
            None,
            None,
            true,
            |_| panic!("must not transmit after revoke"),
        ),
        RealDeliveryOutcome::Refused(_) | RealDeliveryOutcome::Denied(_)
    ));
    assert_eq!(receiver.counters(), (1, 0, 0, 0));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_ambiguous_ack_loss_blocks_unconfirmed_retry_and_settles_late_ack_after_revoke()
{
    let env = IntEnv::new("ambig", &["op-int-ambig-1"], budget(10, 100, 60_000, 10));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    let op = &env.ops[0];
    let req = env.request(&op.op_key, 3);
    let spec = env.event_spec(op, "chain-a", 1, "eff-ambig-1", &req, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec))
        .expect("reg");

    let mut lost_ack: Option<RecvAck> = None;
    let RealDeliveryOutcome::Observed {
        attempt_id,
        reservation_id,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-1", 0, 1, 500, T0),
        req.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0, spec.dedup_window_ms, 3, false) {
            RecvResult::Applied(ack) => {
                lost_ack = Some(ack);
                SendObservation::Ambiguous { code: "ack_lost" }
            }
            _ => panic!("expected applied"),
        },
    )
    else {
        panic!("expected observed");
    };
    assert_eq!(
        svc.record_outcome(
            env.ctx(),
            OwnedOutcomeReport {
                method: spec.method.clone(),
                operation_key: spec.operation_key.clone(),
                event_id: spec.event_id.clone(),
                attempt_id: attempt_id.clone(),
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                observation: SendObservation::Ambiguous { code: "ack_lost" },
            },
            None,
            T0 + 5,
        )
        .expect("record ambiguous"),
        OutcomeDecision::Recorded
    );

    // Retry without confirmed idempotency is refused and retains held reservation.
    env.clock.set(T0 + 10);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 10),
            req,
            env.freshness(),
            Some(OutboxRetryFacts {
                idempotency_confirmed: false,
                budget_envelope: Some(budget(3, 10, 1_000, 1)),
                budget_expires_at_ms: Some(T0 + 5_000),
            }),
            Some(T0 + 5_000),
            true,
            |_| panic!("unconfirmed retry must not transmit"),
        ),
        RealDeliveryOutcome::Refused("retry_not_idempotent")
    ));
    let st = env.status(&svc, &op.event_id);
    assert_eq!(st.state, "manual_reconcile");
    assert_eq!(st.reservation_state, "held");
    assert_eq!(
        svc.reservation_status(env.lookup(&op.op_key))
            .expect("status")
            .expect("present")
            .state,
        ReservationState::PossibleSend
    );

    // Revoke grant, binding, and authority; late ACK still settles once without restoring access.
    svc.revoke_grant(
        env.ctx(),
        OperationKey::new("op-rvk-late-ack-0000001").expect("op key"),
        TrustedAuthority::bind(env.profile_id.as_str()).expect("auth"),
        RevokeGrantRequest {
            grant_id: ROOT_GRANT_ID.to_owned(),
            expected_version: 1,
            kind: RevocationKind::Revoked,
            reason_code: "LATE_ACK_TEST".to_owned(),
        },
        env.policy.clone(),
        T0 + 15,
    )
    .expect("revoke grant");
    svc.revoke_binding(
        env.ctx(),
        owner_ctx(env.profile_id.as_str()),
        OperationKey::new("rvk-binding-ambig").expect("op key"),
        BINDING_ID.to_owned(),
        env.binding_version,
        T0 + 16,
    )
    .expect("revoke binding");
    svc.set_authority(OWNER_USER.to_owned(), TRUST_METHOD_USE.to_owned(), 2, true)
        .expect("revoke authority");

    let ack = lost_ack.expect("lost ack");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(3),
            T0 + 20,
        )
        .expect("late ack"),
        AckDecision::Settled
    );
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(3),
            T0 + 25,
        )
        .expect("duplicate late ack"),
        AckDecision::DuplicateSettled
    );
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert_eq!(bal.spent.usd_micros, 3);
    assert_eq!(bal.reserved.usd_micros, 0);
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_confirmed_idempotent_retry_deduplicates_and_settles_once() {
    let env = IntEnv::new("retry-ok", &["op-int-retry-1"], budget(10, 100, 60_000, 10));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    let op = &env.ops[0];
    let req1 = env.request(&op.op_key, 2);
    let spec = env.event_spec(op, "chain-r", 1, "eff-retry-1", &req1, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec))
        .expect("reg");

    let RealDeliveryOutcome::Observed {
        attempt_id: att1,
        reservation_id,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-1", 0, 1, 500, T0),
        req1.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| {
            let _ = receiver.receive(view, T0, spec.dedup_window_ms, 2, false);
            SendObservation::Ambiguous { code: "ack_lost" }
        },
    )
    else {
        panic!("expected observed 1");
    };
    svc.record_outcome(
        env.ctx(),
        OwnedOutcomeReport {
            method: spec.method.clone(),
            operation_key: spec.operation_key.clone(),
            event_id: spec.event_id.clone(),
            attempt_id: att1,
            attempt_no: 1,
            executor_id: "exec-1".to_owned(),
            fencing_epoch: 1,
            observation: SendObservation::Ambiguous { code: "ack_lost" },
        },
        None,
        T0 + 5,
    )
    .expect("record ambiguous");

    env.clock.set(T0 + 10);
    let mut dup_ack: Option<RecvAck> = None;
    let RealDeliveryOutcome::Observed {
        attempt_id: att2,
        attempt_no,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 10),
        req1,
        env.freshness(),
        Some(OutboxRetryFacts {
            idempotency_confirmed: true,
            budget_envelope: Some(budget(2, 10, 1_000, 1)),
            budget_expires_at_ms: Some(T0 + 5_000),
        }),
        Some(T0 + 5_000),
        true,
        |view| match receiver.receive(view, T0 + 10, spec.dedup_window_ms, 2, false) {
            RecvResult::Duplicate(ack) => {
                dup_ack = Some(ack);
                SendObservation::Ambiguous { code: "dup_ack" }
            }
            _ => panic!("expected deduplicated duplicate ack"),
        },
    )
    else {
        panic!("expected observed 2");
    };
    assert_eq!(attempt_no, 2);
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(
                &spec,
                &reservation_id,
                &att2,
                2,
                "exec-2",
                &dup_ack.expect("dup ack"),
            ),
            actual_usage(2),
            T0 + 15,
        )
        .expect("settle retry"),
        AckDecision::Settled
    );
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert_eq!(bal.spent.usd_micros, 2);
    assert_eq!(bal.reserved.usd_micros, 0);
    assert_eq!(receiver.counters(), (1, 1, 1, 2));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_epoch_handoff_window_and_negative_control() {
    let env = IntEnv::new(
        "epoch-win",
        &["op-int-ep-1", "op-int-ep-2"],
        budget(10, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 7);
    let svc = env.start_service();

    let op = &env.ops[0];
    let req = env.request(&op.op_key, 2);
    let spec = env.event_spec(op, "chain-ep", 1, "eff-ep-1", &req, 7, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec))
        .expect("reg");

    // Persist epoch 8 at receiver before owner B sends its first request.
    receiver.set_epoch(8);

    let mut stale_seen = false;
    let RealDeliveryOutcome::Observed {
        attempt_id,
        reservation_id,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-a", 0, 1, 500, T0),
        req.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| {
            // With receiver barrier enabled, stale epoch-7 request is rejected (0 effects).
            assert!(matches!(
                receiver.receive(view, T0, spec.dedup_window_ms, 2, false),
                RecvResult::StaleEpoch
            ));
            assert_eq!(receiver.counters(), (8, 0, 0, 1));
            // Negative control: disabling receiver barrier allows stale apply (catches regression).
            receiver.enforce_epoch_barrier = false;
            assert!(matches!(
                receiver.receive(view, T0, spec.dedup_window_ms, 2, false),
                RecvResult::Applied(_)
            ));
            receiver.enforce_epoch_barrier = true;
            stale_seen = true;
            SendObservation::Ambiguous {
                code: "epoch_probe",
            }
        },
    )
    else {
        panic!("expected observed");
    };
    assert!(stale_seen);
    assert_eq!(receiver.counters(), (8, 1, 1, 2));
    assert_eq!(
        svc.record_outcome(
            env.ctx(),
            OwnedOutcomeReport {
                method: spec.method.clone(),
                operation_key: spec.operation_key.clone(),
                event_id: spec.event_id.clone(),
                attempt_id: attempt_id.clone(),
                attempt_no: 1,
                executor_id: "exec-a".to_owned(),
                fencing_epoch: 7,
                observation: SendObservation::Ambiguous {
                    code: "epoch_probe",
                },
            },
            None,
            T0 + 5,
        )
        .expect("outcome"),
        OutcomeDecision::Recorded
    );
    // Epoch advance is refused while reservation is held.
    assert_eq!(
        svc.advance_epoch(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op.op_key.clone(),
            op.event_id.clone(),
            7,
            8,
            T0 + 10,
        )
        .expect("refuse epoch"),
        EpochDecision::Refused("unresolved_attempt")
    );
    // Reservation stays held until explicit reconciliation.
    assert_eq!(
        svc.reconcile_no_effect(
            env.ctx(),
            OwnedNoEffectReconciliation {
                method: spec.method.clone(),
                operation_key: spec.operation_key.clone(),
                event_id: spec.event_id.clone(),
                attempt_id,
                attempt_no: 1,
                executor_id: "exec-a".to_owned(),
                fencing_epoch: 7,
                reservation_id,
                recipient: spec.recipient.clone(),
                action_sha256: spec.action_sha256,
                effect_key: spec.effect_key.clone(),
                billing_key: spec.billing_key.clone(),
                reconciliation_id: "rec-ep-7".to_owned(),
            },
            T0 + 15,
        )
        .expect("reconcile"),
        ReconcileDecision::Reconciled
    );
    // Terminal event after reconcile_no_effect must never advance its epoch.
    assert_eq!(
        svc.advance_epoch(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op.op_key.clone(),
            op.event_id.clone(),
            7,
            8,
            T0 + 20,
        )
        .expect("refuse epoch on terminal event"),
        EpochDecision::Refused("terminal")
    );

    // An independent non-terminal event advances epoch cleanly and rejects stale epoch 7.
    let op2 = &env.ops[1];
    let req2 = env.request(&op2.op_key, 2);
    let mut spec2 = env.event_spec(op2, "chain-ep-2", 1, "eff-ep-2", &req2, 7, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec2))
        .expect("reg ep2");
    env.clock.set(T0 + 25);
    assert_eq!(
        svc.advance_epoch(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op2.op_key.clone(),
            op2.event_id.clone(),
            7,
            8,
            T0 + 25,
        )
        .expect("advance epoch op2"),
        EpochDecision::Advanced
    );
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec2, "exec-a", 0, 1, 500, T0 + 25),
            req2.clone(),
            env.freshness(),
            None,
            None,
            true,
            |_| panic!("stale epoch 7 must not transmit after handoff"),
        ),
        RealDeliveryOutcome::Refused("stale_epoch")
    ));
    assert_eq!(receiver.counters(), (8, 1, 1, 2));

    spec2.fencing_epoch = 8;
    env.clock.set(T0 + 30);
    let mut ep8_ack: Option<RecvAck> = None;
    let RealDeliveryOutcome::Observed {
        attempt_id: att2,
        reservation_id: rsv2,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec2, "exec-b", 0, 1, 500, T0 + 30),
        req2,
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0 + 30, spec2.dedup_window_ms, 2, false) {
            RecvResult::Applied(ack) => {
                ep8_ack = Some(ack);
                SendObservation::Ambiguous { code: "ep8_ok" }
            }
            _ => panic!("expected epoch 8 applied"),
        },
    )
    else {
        panic!("expected observed epoch 8");
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(
                &spec2,
                &rsv2,
                &att2,
                1,
                "exec-b",
                &ep8_ack.expect("ep8 ack")
            ),
            actual_usage(2),
            T0 + 35,
        )
        .expect("settle epoch 8"),
        AckDecision::Settled
    );
    assert_eq!(receiver.counters(), (8, 2, 2, 3));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_overrun_ack_disputes_and_locks_without_false_settlement() {
    let env = IntEnv::new("overrun", &["op-int-ovr-1"], budget(10, 100, 60_000, 10));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    let op = &env.ops[0];
    let req = env.request(&op.op_key, 2);
    let spec = env.event_spec(op, "chain-o", 1, "eff-ovr-1", &req, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec))
        .expect("reg");

    let mut ovr_ack: Option<RecvAck> = None;
    let RealDeliveryOutcome::Observed {
        attempt_id,
        reservation_id,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-1", 0, 1, 500, T0),
        req,
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0, spec.dedup_window_ms, 5, false) {
            RecvResult::Applied(ack) => {
                ovr_ack = Some(ack);
                SendObservation::Ambiguous { code: "ovr" }
            }
            _ => panic!("expected applied"),
        },
    )
    else {
        panic!("expected observed");
    };
    let ack = ovr_ack.expect("ack");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(5),
            T0 + 10,
        )
        .expect("overrun dispute"),
        AckDecision::Disputed("budget_disputed")
    );
    let st = env.status(&svc, &op.event_id);
    assert_eq!(st.state, "manual_reconcile");
    assert_eq!(st.reservation_state, "held");
    assert_eq!(st.last_error_code, "budget_disputed");
    assert_eq!(st.current_attempt_state.as_deref(), Some("disputed"));
    let rsv = svc
        .reservation_status(env.lookup(&op.op_key))
        .expect("status")
        .expect("present");
    assert_eq!(rsv.state, ReservationState::Disputed);
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert!(bal.locked);
    assert_eq!(bal.spent.usd_micros, 5);
    // Subsequent reconciliation or smaller ACK cannot desynchronize dispatch from the lock.
    assert_eq!(
        svc.reconcile_no_effect(
            env.ctx(),
            OwnedNoEffectReconciliation {
                method: spec.method.clone(),
                operation_key: spec.operation_key.clone(),
                event_id: spec.event_id.clone(),
                attempt_id: attempt_id.clone(),
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                reservation_id: reservation_id.clone(),
                recipient: spec.recipient.clone(),
                action_sha256: spec.action_sha256,
                effect_key: spec.effect_key.clone(),
                billing_key: spec.billing_key.clone(),
                reconciliation_id: "rec-after-ovr".to_owned(),
            },
            T0 + 15,
        )
        .expect("reconcile after dispute"),
        ReconcileDecision::Disputed("attempt_state_conflict")
    );
    let smaller_ack = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: 1,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(
                &spec,
                &reservation_id,
                &attempt_id,
                1,
                "exec-1",
                &smaller_ack
            ),
            actual_usage(1),
            T0 + 20,
        )
        .expect("smaller ack after dispute"),
        AckDecision::Disputed("attempt_disputed")
    );
    shutdown(svc);
    assert_eq!(
        env.atomic_delivery_states(&op.op_key, &op.event_id),
        ("not_sent".to_owned(), "not_sent".to_owned())
    );

    let svc = env.start_service();
    let st_after = env.status(&svc, &op.event_id);
    assert_eq!(st_after.state, "manual_reconcile");
    assert_eq!(st_after.reservation_state, "held");
    assert_eq!(st_after.current_attempt_state.as_deref(), Some("disputed"));
    let rsv_after = svc
        .reservation_status(env.lookup(&op.op_key))
        .expect("status after restart")
        .expect("present");
    assert_eq!(rsv_after.state, ReservationState::Disputed);
    let bal_after = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal after restart")
        .expect("present");
    assert!(bal_after.locked);
    assert_eq!(bal_after.spent.usd_micros, 5);
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_inline_expiry_recovery_syncs_lease_barrier_on_clock_rollback() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    fn make_mark(spec: &OwnedEventSpec, executor: &str, now_ms: u64) -> OwnedMarkRequest {
        OwnedMarkRequest {
            method: spec.method.clone(),
            operation_key: spec.operation_key.clone(),
            event_id: spec.event_id.clone(),
            executor_id: executor.to_owned(),
            fencing_epoch: spec.fencing_epoch,
            authority_revision: spec.authority_revision,
            policy_revision: spec.policy_revision,
            expected_generation: 1,
            expected_attempt: 1,
            expected_deadline_ms: spec.deadline_ms,
            recipient: spec.recipient.clone(),
            action_sha256: spec.action_sha256,
            effect_key: spec.effect_key.clone(),
            billing_key: spec.billing_key.clone(),
            lease_ms: 400,
            now_ms,
        }
    }

    let env = IntEnv::new(
        "inline-rec",
        &["op-int-inline-noidem", "op-int-inline-exh"],
        budget(10, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    env.clock.set(T0 + 100);

    // Case 1: inline expired-lease recovery followed by retry_not_idempotent refusal.
    let op1 = &env.ops[0];
    let req1 = env.request(&op1.op_key, 2);
    let spec1 = env.event_spec(op1, "chain-ir-1", 1, "eff-ir-1", &req1, 1, 1, 10_000);
    let fired1 = Arc::new(AtomicBool::new(false));
    let slot1: Arc<OnceLock<Weak<RealDispatchService>>> = Arc::new(OnceLock::new());
    let req1_slot = Arc::new(Mutex::new(Some(req1.clone())));
    let fired1_h = Arc::clone(&fired1);
    let slot1_h = Arc::clone(&slot1);
    let req1_h = Arc::clone(&req1_slot);
    let clock1_h = Arc::clone(&env.clock);
    let ctx1_h = env.ctx();
    let spec1_h = clone_spec(&spec1);
    let profile1_h = env.profile_id.as_str().to_owned();
    let bver1_h = env.binding_version;
    let bseq1_h = env.binding_row_seq;
    let svc = env.start_service_with_post_hook(Arc::new(move || {
        if fired1_h.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(s) = slot1_h.get().and_then(Weak::upgrade) {
            let req = req1_h
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("req1");
            let freshness = TrustFreshness::Independent(
                IndependentTrustFreshness::from_independent_source(
                    OWNER_USER,
                    &profile1_h,
                    BINDING_ID,
                    bver1_h,
                    bseq1_h,
                    false,
                    None,
                )
                .expect("freshness1"),
            );
            clock1_h.set(T0 + 600);
            assert!(matches!(
                s.mark_and_deliver(
                    ctx1_h.clone(),
                    make_mark(&spec1_h, "exec-2", T0 + 600),
                    req,
                    freshness,
                    Some(OutboxRetryFacts {
                        idempotency_confirmed: false,
                        budget_envelope: Some(budget(2, 10, 1_000, 1)),
                        budget_expires_at_ms: Some(T0 + 5_000),
                    }),
                    Some(T0 + 5_000),
                    true,
                    |_| panic!("unconfirmed retry must not transmit"),
                ),
                RealDeliveryOutcome::Refused("retry_not_idempotent")
            ));
            clock1_h.set(T0 + 100);
        }
    }));
    let _ = slot1.set(Arc::downgrade(&svc));
    svc.register_event(env.ctx(), clone_spec(&spec1))
        .expect("reg ir1");
    let RealDeliveryOutcome::BarrierDenied { proof, reason } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec1, "exec-1", 0, 1, 400, T0 + 100),
        req1,
        env.freshness(),
        None,
        None,
        true,
        |_| panic!("must not transmit after inline expiry recovery and clock rollback"),
    ) else {
        panic!("expected barrier denial on retry_not_idempotent inline recovery");
    };
    assert!(fired1.load(Ordering::SeqCst));
    assert_eq!(reason, "lease_ownership_lost");
    let st1 = env.status(&svc, &op1.event_id);
    assert_eq!(st1.state, "manual_reconcile");
    assert_eq!(st1.reservation_state, "held");
    assert_eq!(st1.current_attempt, 1);
    assert_eq!(st1.current_attempt_state.as_deref(), Some("maybe_sent"));
    assert_eq!(st1.last_error_code, "retry_not_idempotent");
    assert_eq!(
        svc.abort_confirmed_not_sent(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op1.op_key.clone(),
            proof,
            T0 + 120,
        )
        .expect("abort after inline recovery"),
        AbortDecision::Refused("not_cancellable")
    );
    assert_eq!(
        svc.reservation_status(env.lookup(&op1.op_key))
            .expect("status1")
            .expect("present1")
            .state,
        ReservationState::PossibleSend
    );
    assert_eq!(receiver.counters(), (1, 0, 0, 0));
    shutdown(svc);

    // Case 2: inline expired-lease recovery followed by attempts_exhausted refusal.
    let op2 = &env.ops[1];
    let req2 = env.request(&op2.op_key, 2);
    let mut spec2 = env.event_spec(op2, "chain-ir-2", 1, "eff-ir-2", &req2, 1, 1, 10_000);
    spec2.max_attempts = 1;
    let fired2 = Arc::new(AtomicBool::new(false));
    let slot2: Arc<OnceLock<Weak<RealDispatchService>>> = Arc::new(OnceLock::new());
    let req2_slot = Arc::new(Mutex::new(Some(req2.clone())));
    let fired2_h = Arc::clone(&fired2);
    let slot2_h = Arc::clone(&slot2);
    let req2_h = Arc::clone(&req2_slot);
    let clock2_h = Arc::clone(&env.clock);
    let ctx2_h = env.ctx();
    let spec2_h = clone_spec(&spec2);
    let profile2_h = env.profile_id.as_str().to_owned();
    let bver2_h = env.binding_version;
    let bseq2_h = env.binding_row_seq;
    let svc = env.start_service_with_post_hook(Arc::new(move || {
        if fired2_h.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(s) = slot2_h.get().and_then(Weak::upgrade) {
            let req = req2_h
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("req2");
            let freshness = TrustFreshness::Independent(
                IndependentTrustFreshness::from_independent_source(
                    OWNER_USER,
                    &profile2_h,
                    BINDING_ID,
                    bver2_h,
                    bseq2_h,
                    false,
                    None,
                )
                .expect("freshness2"),
            );
            clock2_h.set(T0 + 600);
            assert!(matches!(
                s.mark_and_deliver(
                    ctx2_h.clone(),
                    make_mark(&spec2_h, "exec-2", T0 + 600),
                    req,
                    freshness,
                    None,
                    None,
                    true,
                    |_| panic!("exhausted retry must not transmit"),
                ),
                RealDeliveryOutcome::Refused("attempts_exhausted")
            ));
            clock2_h.set(T0 + 100);
        }
    }));
    let _ = slot2.set(Arc::downgrade(&svc));
    env.clock.set(T0 + 100);
    svc.register_event(env.ctx(), clone_spec(&spec2))
        .expect("reg ir2");
    let RealDeliveryOutcome::BarrierDenied { proof, reason } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec2, "exec-1", 0, 1, 400, T0 + 100),
        req2,
        env.freshness(),
        None,
        None,
        true,
        |_| panic!("must not transmit after exhausted inline recovery and clock rollback"),
    ) else {
        panic!("expected barrier denial on attempts_exhausted inline recovery");
    };
    assert!(fired2.load(Ordering::SeqCst));
    assert_eq!(reason, "lease_ownership_lost");
    let st2 = env.status(&svc, &op2.event_id);
    assert_eq!(st2.state, "manual_reconcile");
    assert_eq!(st2.reservation_state, "held");
    assert_eq!(st2.current_attempt, 1);
    assert_eq!(st2.current_attempt_state.as_deref(), Some("maybe_sent"));
    assert_eq!(st2.last_error_code, "attempts_exhausted");
    assert_eq!(
        svc.abort_confirmed_not_sent(
            env.ctx(),
            TRUST_METHOD_USE.to_owned(),
            op2.op_key.clone(),
            proof,
            T0 + 120,
        )
        .expect("abort after exhausted inline recovery"),
        AbortDecision::Refused("not_cancellable")
    );
    assert_eq!(
        svc.reservation_status(env.lookup(&op2.op_key))
            .expect("status2")
            .expect("present2")
            .state,
        ReservationState::PossibleSend
    );
    assert_eq!(receiver.counters(), (1, 0, 0, 0));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_barrier_denies_when_attempt_completed_before_first_byte() {
    use std::sync::atomic::AtomicBool;

    let env = IntEnv::new(
        "race-close",
        &["op-int-race-outcome", "op-int-race-ack"],
        budget(10, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);

    // Case 1: outcome (Ambiguous) commits between Mark commit and FinalFirstByteBarrier.
    let op_out = &env.ops[0];
    let req_out = env.request(&op_out.op_key, 2);
    let spec_out = env.event_spec(op_out, "chain-ro", 1, "eff-ro-1", &req_out, 1, 1, 10_000);
    let fired_out = Arc::new(AtomicBool::new(false));
    let slot_out: Arc<OnceLock<Weak<RealDispatchService>>> = Arc::new(OnceLock::new());
    let fired_out_h = Arc::clone(&fired_out);
    let slot_out_h = Arc::clone(&slot_out);
    let ctx_out = env.ctx();
    let spec_out_h = clone_spec(&spec_out);
    let svc = env.start_service_with_post_hook(Arc::new(move || {
        if fired_out_h.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(s) = slot_out_h.get().and_then(Weak::upgrade) {
            let attempt_id = format!("att:{}:1", spec_out_h.event_id);
            assert_eq!(
                s.record_outcome(
                    ctx_out.clone(),
                    OwnedOutcomeReport {
                        method: spec_out_h.method.clone(),
                        operation_key: spec_out_h.operation_key.clone(),
                        event_id: spec_out_h.event_id.clone(),
                        attempt_id,
                        attempt_no: 1,
                        executor_id: "exec-1".to_owned(),
                        fencing_epoch: 1,
                        observation: SendObservation::Ambiguous {
                            code: "interleaved"
                        },
                    },
                    None,
                    T0 + 2,
                )
                .expect("interleaved outcome"),
                OutcomeDecision::Recorded
            );
        }
    }));
    let _ = slot_out.set(Arc::downgrade(&svc));
    svc.register_event(env.ctx(), clone_spec(&spec_out))
        .expect("reg out");
    let RealDeliveryOutcome::BarrierDenied { reason, .. } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_out, "exec-1", 0, 1, 500, T0),
        req_out,
        env.freshness(),
        None,
        None,
        true,
        |_| panic!("must not transmit after interleaved Ambiguous outcome"),
    ) else {
        panic!("expected barrier denial on interleaved outcome");
    };
    assert_eq!(reason, "lease_ownership_lost");
    assert_eq!(env.status(&svc, &op_out.event_id).state, "unknown");
    assert_eq!(receiver.counters(), (1, 0, 0, 0));
    shutdown(svc);

    // Case 2: settle_ack commits between Mark commit and FinalFirstByteBarrier.
    let op_ack = &env.ops[1];
    let req_ack = env.request(&op_ack.op_key, 2);
    let spec_ack = env.event_spec(op_ack, "chain-ra", 1, "eff-ra-1", &req_ack, 1, 1, 10_000);
    let fired_ack = Arc::new(AtomicBool::new(false));
    let slot_ack: Arc<OnceLock<Weak<RealDispatchService>>> = Arc::new(OnceLock::new());
    let fired_ack_h = Arc::clone(&fired_ack);
    let slot_ack_h = Arc::clone(&slot_ack);
    let ctx_ack = env.ctx();
    let spec_ack_h = clone_spec(&spec_ack);
    let rsv_ack_h = budget_reservation_id(
        OWNER_USER,
        env.profile_id.as_str(),
        TRUST_METHOD_USE,
        &op_ack.op_key,
    );
    let svc = env.start_service_with_post_hook(Arc::new(move || {
        if fired_ack_h.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(s) = slot_ack_h.get().and_then(Weak::upgrade) {
            let attempt_id = format!("att:{}:1", spec_ack_h.event_id);
            let hook_ack = RecvAck {
                confirmation_id: "conf-hook-ack".to_owned(),
                result_sha256: sha256_bytes(b"res-hook-ack"),
                actual_units: 2,
            };
            assert_eq!(
                s.settle_ack(
                    ctx_ack.clone(),
                    make_ack(&spec_ack_h, &rsv_ack_h, &attempt_id, 1, "exec-1", &hook_ack),
                    actual_usage(2),
                    T0 + 5,
                )
                .expect("interleaved settle_ack"),
                AckDecision::Settled
            );
        }
    }));
    let _ = slot_ack.set(Arc::downgrade(&svc));
    svc.register_event(env.ctx(), clone_spec(&spec_ack))
        .expect("reg ack");
    env.clock.set(T0 + 3);
    let RealDeliveryOutcome::BarrierDenied { reason, .. } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_ack, "exec-1", 0, 1, 500, T0 + 3),
        req_ack,
        env.freshness(),
        None,
        None,
        true,
        |_| panic!("must not transmit after interleaved settle_ack"),
    ) else {
        panic!("expected barrier denial on interleaved settle_ack");
    };
    assert_eq!(reason, "lease_ownership_lost");
    assert_eq!(env.status(&svc, &op_ack.event_id).state, "acknowledged");
    assert_eq!(receiver.counters(), (1, 0, 0, 0));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_confirmed_not_sent_retries_within_limits_and_settles_once() {
    let env = IntEnv::new(
        "cns-retry",
        &["op-int-cns-1", "op-int-cns-2"],
        budget(10, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();
    let mut t = T0;

    for (idx, (chain, effect, evidence)) in [
        ("chain-cns-1", "eff-cns-1", None),
        ("chain-cns-2", "eff-cns-2", Some("ev-cns-2".to_owned())),
    ]
    .into_iter()
    .enumerate()
    {
        env.clock.set(t);
        let op = &env.ops[idx];
        let req = env.request(&op.op_key, 2);
        let spec = env.event_spec(op, chain, 1, effect, &req, 1, 1, 10_000);
        svc.register_event(env.ctx(), clone_spec(&spec))
            .expect("reg cns");

        let RealDeliveryOutcome::Observed {
            attempt_id: att1, ..
        } = svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-1", 0, 1, 500, t),
            req.clone(),
            env.freshness(),
            None,
            None,
            true,
            |_| SendObservation::ConfirmedNotSent {
                code: "conn_refused",
                retry_after_ms: 50,
            },
        )
        else {
            panic!("expected observed cns 1");
        };
        assert_eq!(
            svc.record_outcome(
                env.ctx(),
                OwnedOutcomeReport {
                    method: spec.method.clone(),
                    operation_key: spec.operation_key.clone(),
                    event_id: spec.event_id.clone(),
                    attempt_id: att1,
                    attempt_no: 1,
                    executor_id: "exec-1".to_owned(),
                    fencing_epoch: 1,
                    observation: SendObservation::ConfirmedNotSent {
                        code: "conn_refused",
                        retry_after_ms: 50,
                    },
                },
                evidence,
                t + 5,
            )
            .expect("record cns"),
            OutcomeDecision::Recorded
        );
        let st_wait = env.status(&svc, &op.event_id);
        assert_eq!(st_wait.state, "retry_wait");
        assert_eq!(st_wait.reservation_state, "held");
        assert_eq!(st_wait.current_attempt_state.as_deref(), Some("cancelled"));
        assert_eq!(
            svc.reservation_status(env.lookup(&op.op_key))
                .expect("status")
                .expect("present")
                .state,
            ReservationState::PossibleSend
        );

        let retry_at = st_wait.next_attempt_ms;
        env.clock.set(retry_at);
        let mut ack_slot = None;
        let RealDeliveryOutcome::Observed {
            attempt_id: att2,
            attempt_no,
            reservation_id,
            ..
        } = svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-2", 1, 1, 500, retry_at),
            req,
            env.freshness(),
            None,
            None,
            true,
            |view| match receiver.receive(view, retry_at, spec.dedup_window_ms, 2, false) {
                RecvResult::Applied(ack) => {
                    ack_slot = Some(ack);
                    SendObservation::Ambiguous { code: "ok" }
                }
                _ => panic!("expected applied on retry after ConfirmedNotSent"),
            },
        )
        else {
            panic!("expected observed cns 2");
        };
        assert_eq!(attempt_no, 2);
        assert_eq!(
            svc.settle_ack(
                env.ctx(),
                make_ack(
                    &spec,
                    &reservation_id,
                    &att2,
                    2,
                    "exec-2",
                    &ack_slot.expect("ack"),
                ),
                actual_usage(2),
                retry_at + 5,
            )
            .expect("settle cns retry"),
            AckDecision::Settled
        );
        t = retry_at + 20;
    }

    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert_eq!(bal.spent.usd_micros, 4);
    assert_eq!(bal.reserved.usd_micros, 0);
    assert_eq!(receiver.counters(), (1, 2, 2, 2));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_ordered_stream_2_1_1_3_and_independent_chain_isolation() {
    let env = IntEnv::new(
        "order",
        &["op-ord-1", "op-ord-2", "op-ord-3", "op-ord-b1", "op-ord-c1"],
        budget(50, 500, 60_000, 50),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    let req1 = env.request(&env.ops[0].op_key, 1);
    let req2 = env.request(&env.ops[1].op_key, 1);
    let req3 = env.request(&env.ops[2].op_key, 1);
    let req_b = env.request(&env.ops[3].op_key, 1);
    let req_c = env.request(&env.ops[4].op_key, 1);

    let s1 = env.event_spec(&env.ops[0], "chain-A", 1, "eff-a-1", &req1, 1, 1, 10_000);
    let s2 = env.event_spec(&env.ops[1], "chain-A", 2, "eff-a-2", &req2, 1, 1, 10_000);
    let s3 = env.event_spec(&env.ops[2], "chain-A", 3, "eff-a-3", &req3, 1, 1, 10_000);
    let sb = env.event_spec(&env.ops[3], "chain-B", 1, "eff-b-1", &req_b, 1, 1, 10_000);
    let sc = env.event_spec(&env.ops[4], "chain-C", 1, "eff-c-1", &req_c, 1, 1, 10_000);

    // Input order for chain A: 2, 1, 1, 3.
    svc.register_event(env.ctx(), clone_spec(&s2))
        .expect("reg 2");
    svc.register_event(env.ctx(), clone_spec(&s1))
        .expect("reg 1");
    assert_eq!(
        svc.register_event(env.ctx(), clone_spec(&s1))
            .expect("reg 1 dup"),
        RegistrationOutcome::AlreadyRegistered
    );
    svc.register_event(env.ctx(), clone_spec(&s3))
        .expect("reg 3");
    svc.register_event(env.ctx(), clone_spec(&sb))
        .expect("reg b");
    svc.register_event(env.ctx(), clone_spec(&sc))
        .expect("reg c");

    // Sequence 2 waits for sequence 1.
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&s2, "exec-1", 0, 1, 500, T0),
            req2.clone(),
            env.freshness(),
            None,
            None,
            true,
            |_| panic!("seq 2 must wait for seq 1"),
        ),
        RealDeliveryOutcome::Refused("waiting_dependency")
    ));

    // Deliver sequence 1, 2, 3 in order.
    let mut t = T0;
    for (spec, req) in [(&s1, req1), (&s2, req2), (&s3, req3), (&sb, req_b)] {
        env.clock.set(t);
        let mut ack_slot = None;
        let RealDeliveryOutcome::Observed {
            attempt_id,
            reservation_id,
            ..
        } = svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(spec, "exec-1", 0, 1, 500, t),
            req,
            env.freshness(),
            None,
            None,
            true,
            |view| match receiver.receive(view, t, spec.dedup_window_ms, 1, false) {
                RecvResult::Applied(ack) => {
                    ack_slot = Some(ack);
                    SendObservation::Ambiguous { code: "ok" }
                }
                _ => panic!("expected applied"),
            },
        )
        else {
            panic!("expected observed for {}", spec.effect_key);
        };
        assert_eq!(
            svc.settle_ack(
                env.ctx(),
                make_ack(
                    spec,
                    &reservation_id,
                    &attempt_id,
                    1,
                    "exec-1",
                    &ack_slot.expect("ack"),
                ),
                actual_usage(1),
                t + 2,
            )
            .expect("settle"),
            AckDecision::Settled
        );
        t += 5;
    }

    // Chain C permanent rejection does not affect chain A or chain B.
    env.clock.set(t);
    let RealDeliveryOutcome::Observed {
        attempt_id: cid, ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&sc, "exec-1", 0, 1, 500, t),
        req_c,
        env.freshness(),
        None,
        None,
        true,
        |view| {
            assert!(matches!(
                receiver.receive(view, t, sc.dedup_window_ms, 1, true),
                RecvResult::Rejected {
                    retryable: false,
                    ..
                }
            ));
            SendObservation::RejectedNoEffect {
                code: "permanent_error",
                retryable: false,
                retry_after_ms: 0,
            }
        },
    )
    else {
        panic!("expected observed c");
    };
    assert_eq!(
        svc.record_outcome(
            env.ctx(),
            OwnedOutcomeReport {
                method: sc.method.clone(),
                operation_key: sc.operation_key.clone(),
                event_id: sc.event_id.clone(),
                attempt_id: cid,
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                observation: SendObservation::RejectedNoEffect {
                    code: "permanent_error",
                    retryable: false,
                    retry_after_ms: 0,
                },
            },
            Some("perm-reject-ev-c".to_owned()),
            t + 2,
        )
        .expect("record perm reject"),
        OutcomeDecision::Recorded
    );
    assert_eq!(env.status(&svc, &sc.event_id).state, "blocked");
    assert_eq!(
        receiver.applied_order(),
        vec!["eff-a-1", "eff-a-2", "eff-a-3", "eff-b-1"]
    );
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_reconcile_no_effect_after_expiry_and_restart() {
    let env = IntEnv::new("reconcile", &["op-int-rec-1"], budget(10, 100, 60_000, 10));
    let svc = env.start_service();

    let op = &env.ops[0];
    let req = env.request(&op.op_key, 3);
    let spec = env.event_spec(op, "chain-rc", 1, "eff-rc-1", &req, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec))
        .expect("reg");

    let RealDeliveryOutcome::Observed {
        attempt_id,
        reservation_id,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-1", 0, 1, 200, T0),
        req,
        env.freshness(),
        None,
        None,
        true,
        |_| SendObservation::Ambiguous { code: "crash" },
    )
    else {
        panic!("expected observed");
    };

    // Lease expiry alone must NOT release the #105 reservation.
    env.clock.set(T0 + 250);
    assert_eq!(svc.recover(env.ctx(), T0 + 250, 10).expect("recover"), 1);
    assert_eq!(
        svc.reservation_status(env.lookup(&op.op_key))
            .expect("status")
            .expect("present")
            .state,
        ReservationState::PossibleSend
    );
    shutdown(svc);

    // After restart, trusted reconciliation releases both dispatch and #105 reservations.
    env.clock.set(T0 + 300);
    let svc = env.start_service();
    assert_eq!(
        svc.reconcile_no_effect(
            env.ctx(),
            OwnedNoEffectReconciliation {
                method: spec.method.clone(),
                operation_key: spec.operation_key.clone(),
                event_id: spec.event_id.clone(),
                attempt_id,
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                reservation_id,
                recipient: spec.recipient.clone(),
                action_sha256: spec.action_sha256,
                effect_key: spec.effect_key.clone(),
                billing_key: spec.billing_key.clone(),
                reconciliation_id: "rec-no-effect-1".to_owned(),
            },
            T0 + 300,
        )
        .expect("reconcile"),
        ReconcileDecision::Reconciled
    );
    let st = env.status(&svc, &op.event_id);
    assert_eq!(st.state, "reconciled_no_effect");
    assert_eq!(st.reservation_state, "released");
    assert_eq!(
        svc.reservation_status(env.lookup(&op.op_key))
            .expect("status")
            .expect("present")
            .state,
        ReservationState::Cancelled
    );
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert_eq!(bal.reserved.usd_micros, 0);
    assert_eq!(bal.spent.usd_micros, 0);
    shutdown(svc);
}

#[test]
fn real_integration_snapshot_rollback_does_not_resurrect_confirmed_op() {
    let env = IntEnv::new("snapshot", &["op-int-snap-1"], budget(10, 100, 60_000, 10));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    let op = &env.ops[0];
    let req = env.request(&op.op_key, 2);
    let spec = env.event_spec(op, "chain-sn", 1, "eff-sn-1", &req, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec))
        .expect("reg");

    let mut captured: Option<RecvAck> = None;
    let RealDeliveryOutcome::Observed {
        attempt_id,
        reservation_id,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec, "exec-1", 0, 1, 200, T0),
        req.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0, spec.dedup_window_ms, 2, false) {
            RecvResult::Applied(ack) => {
                captured = Some(ack);
                SendObservation::Ambiguous { code: "snap" }
            }
            _ => panic!("expected applied"),
        },
    )
    else {
        panic!("expected observed");
    };
    shutdown(svc);

    // Take an old SQLCipher snapshot (including -wal if present) before ACK settlement.
    let old_snap = env.dir.join("sender-old.db");
    let wal_path = env.dir.join("sender.db-wal");
    let old_wal = env.dir.join("sender-old.db-wal");
    let shm_path = env.dir.join("sender.db-shm");
    fs::copy(&env.sender_db, &old_snap).expect("copy snapshot");
    let had_wal = wal_path.exists();
    if had_wal {
        fs::copy(&wal_path, &old_wal).expect("copy wal snapshot");
    }

    // Settle in current DB and advance generation.
    let svc = env.start_service();
    let ack = captured.expect("ack");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 10,
        )
        .expect("settle"),
        AckDecision::Settled
    );
    assert_eq!(
        svc.advance_generation(env.ctx(), 1, 2, T0 + 15)
            .expect("gen 2"),
        EpochDecision::Advanced
    );
    assert_eq!(
        svc.advance_generation(env.ctx(), 2, 1, T0 + 20)
            .expect("reject rollback"),
        EpochDecision::Refused("invalid_generation")
    );
    shutdown(svc);

    // Restore old snapshot cleanly; recover keeps reserve held and blocks unconfirmed retry.
    fs::copy(&old_snap, &env.sender_db).expect("restore snapshot");
    if shm_path.exists() {
        let _ = fs::remove_file(&shm_path);
    }
    if had_wal {
        fs::copy(&old_wal, &wal_path).expect("restore wal snapshot");
    } else if wal_path.exists() {
        let _ = fs::remove_file(&wal_path);
    }
    env.clock.set(T0 + 250);
    let svc = env.start_service();
    assert_eq!(svc.recover(env.ctx(), T0 + 250, 10).expect("recover"), 1);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 250),
            req,
            env.freshness(),
            Some(OutboxRetryFacts {
                idempotency_confirmed: false,
                budget_envelope: Some(budget(2, 10, 1_000, 1)),
                budget_expires_at_ms: Some(T0 + 5_000),
            }),
            Some(T0 + 5_000),
            true,
            |_| panic!("restored snapshot must not re-apply confirmed op"),
        ),
        RealDeliveryOutcome::Refused("retry_not_idempotent")
    ));
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &reservation_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 260,
        )
        .expect("re-settle"),
        AckDecision::Settled
    );
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_retry_facts_budget_expiry_caps_deadline() {
    let env = IntEnv::new(
        "retry-cap",
        &["op-rcap-amb", "op-rcap-cns"],
        budget(10, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();

    // Case 1: prior_outcome_ambiguous == true with request.retry == None.
    let op_amb = &env.ops[0];
    let req_amb = env.request(&op_amb.op_key, 2);
    let spec_amb = env.event_spec(op_amb, "chain-rc-a", 1, "eff-rc-a", &req_amb, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec_amb))
        .expect("reg amb");
    let RealDeliveryOutcome::Observed {
        attempt_id: att_amb,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_amb, "exec-1", 0, 1, 500, T0),
        req_amb.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| {
            let _ = receiver.receive(view, T0, spec_amb.dedup_window_ms, 2, false);
            SendObservation::Ambiguous { code: "ack_lost" }
        },
    )
    else {
        panic!("expected observed amb");
    };
    assert_eq!(
        svc.record_outcome(
            env.ctx(),
            OwnedOutcomeReport {
                method: spec_amb.method.clone(),
                operation_key: spec_amb.operation_key.clone(),
                event_id: spec_amb.event_id.clone(),
                attempt_id: att_amb,
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                observation: SendObservation::Ambiguous { code: "ack_lost" },
            },
            None,
            T0 + 5,
        )
        .expect("record amb"),
        OutcomeDecision::Recorded
    );
    env.clock.set(T0 + 100);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec_amb, "exec-2", 1, 1, 500, T0 + 100),
            req_amb,
            env.freshness(),
            Some(OutboxRetryFacts {
                idempotency_confirmed: true,
                budget_envelope: Some(budget(2, 10, 1_000, 1)),
                budget_expires_at_ms: Some(T0 + 500),
            }),
            Some(T0 + 500),
            true,
            |_| panic!("retry past retry_facts.budget_expires_at_ms must be denied"),
        ),
        RealDeliveryOutcome::Refused("deadline_expired")
    ));
    let st_amb = env.status(&svc, &op_amb.event_id);
    assert_eq!(st_amb.state, "manual_reconcile");
    assert_eq!(st_amb.last_error_code, "deadline_expired");
    assert_eq!(st_amb.reservation_state, "held");
    assert_eq!(st_amb.attempts_recorded, 1);

    // Case 2: prior_outcome_ambiguous == false with request.retry == None.
    env.clock.set(T0 + 10);
    let op_cns = &env.ops[1];
    let req_cns = env.request(&op_cns.op_key, 2);
    let spec_cns = env.event_spec(op_cns, "chain-rc-c", 1, "eff-rc-c", &req_cns, 1, 1, 10_000);
    svc.register_event(env.ctx(), clone_spec(&spec_cns))
        .expect("reg cns");
    let RealDeliveryOutcome::Observed {
        attempt_id: att_cns,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_cns, "exec-1", 0, 1, 500, T0 + 10),
        req_cns.clone(),
        env.freshness(),
        None,
        None,
        true,
        |_| SendObservation::ConfirmedNotSent {
            code: "conn_refused",
            retry_after_ms: 50,
        },
    )
    else {
        panic!("expected observed cns");
    };
    assert_eq!(
        svc.record_outcome(
            env.ctx(),
            OwnedOutcomeReport {
                method: spec_cns.method.clone(),
                operation_key: spec_cns.operation_key.clone(),
                event_id: spec_cns.event_id.clone(),
                attempt_id: att_cns,
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                observation: SendObservation::ConfirmedNotSent {
                    code: "conn_refused",
                    retry_after_ms: 50,
                },
            },
            None,
            T0 + 15,
        )
        .expect("record cns"),
        OutcomeDecision::Recorded
    );
    let st_wait = env.status(&svc, &op_cns.event_id);
    assert_eq!(st_wait.state, "retry_wait");
    let retry_at = st_wait.next_attempt_ms;
    assert!(retry_at < T0 + 500);
    env.clock.set(retry_at);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec_cns, "exec-2", 1, 1, 500, retry_at),
            req_cns,
            env.freshness(),
            Some(OutboxRetryFacts {
                idempotency_confirmed: true,
                budget_envelope: Some(budget(2, 10, 1_000, 1)),
                budget_expires_at_ms: Some(T0 + 500),
            }),
            None,
            true,
            |_| panic!("non-ambiguous retry past budget_expires_at_ms must be denied"),
        ),
        RealDeliveryOutcome::Refused("deadline_expired")
    ));
    let st_cns = env.status(&svc, &op_cns.event_id);
    assert_eq!(st_cns.state, "manual_reconcile");
    assert_eq!(st_cns.last_error_code, "deadline_expired");
    assert_eq!(st_cns.reservation_state, "held");
    assert_eq!(st_cns.attempts_recorded, 1);
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_rejects_future_mark_time_and_clock_rollback_without_revoking_lease() {
    struct RollbackClock {
        now_ms: AtomicU64,
        high_reads_left: AtomicU64,
        fallback_ms: AtomicU64,
    }

    impl RollbackClock {
        fn new(now_ms: u64) -> Self {
            Self {
                now_ms: AtomicU64::new(now_ms),
                high_reads_left: AtomicU64::new(0),
                fallback_ms: AtomicU64::new(now_ms),
            }
        }

        fn arm_rollback(&self, high_ms: u64, high_reads: u64, fallback_ms: u64) {
            self.fallback_ms.store(fallback_ms, Ordering::SeqCst);
            self.now_ms.store(high_ms, Ordering::SeqCst);
            self.high_reads_left.store(high_reads, Ordering::SeqCst);
        }

        fn reset(&self, now_ms: u64) {
            self.high_reads_left.store(0, Ordering::SeqCst);
            self.fallback_ms.store(now_ms, Ordering::SeqCst);
            self.now_ms.store(now_ms, Ordering::SeqCst);
        }
    }

    impl PolicyClock for RollbackClock {
        fn now_ms(&self) -> u64 {
            loop {
                let left = self.high_reads_left.load(Ordering::SeqCst);
                if left == 0 {
                    return self.fallback_ms.load(Ordering::SeqCst);
                }
                if self
                    .high_reads_left
                    .compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return self.now_ms.load(Ordering::SeqCst);
                }
            }
        }
    }

    let env = IntEnv::new(
        "mark-time",
        &["op-mtime-out", "op-mtime-ack", "op-mtime-pend"],
        budget(10, 100, 60_000, 10),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let clock = Arc::new(RollbackClock::new(T0 + 100));
    let storage = open_db(
        &env.sender_db,
        &env.profile_id,
        OpenMode::OpenExisting,
        SENDER_KEY,
    );
    let svc = Arc::new(
        RealDispatchService::new(
            storage,
            AdmissionGate::new(),
            WriterConfig::default(),
            Arc::clone(&env.policy_store),
            Arc::new(InMemoryAuditSink::new(64)),
            Arc::new(StaticHmacResolver { key_byte: HMAC_KEY }),
            clock.clone(),
        )
        .expect("start service with rollback clock"),
    );

    // 1. Active in_flight lease owned by exec-1 (expires at T0 + 500, clock at T0 + 100).
    let op_out = &env.ops[0];
    let req_out = env.request(&op_out.op_key, 2);
    let spec_out = env.event_spec(op_out, "chain-mt-1", 1, "eff-mt-1", &req_out, 1, 1, 10_000);
    assert_eq!(
        svc.register_event(env.ctx(), clone_spec(&spec_out))
            .expect("reg out"),
        RegistrationOutcome::Registered
    );
    let RealDeliveryOutcome::Observed {
        attempt_id: att_out,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_out, "exec-1", 0, 1, 400, T0 + 100),
        req_out.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0 + 100, spec_out.dedup_window_ms, 2, false) {
            RecvResult::Applied(_) => SendObservation::Ambiguous {
                code: "in_flight_active",
            },
            _ => panic!("expected applied for op_out"),
        },
    )
    else {
        panic!("expected observed op_out");
    };

    // Reject caller mark.now_ms > PolicyClock across pre-tx, execute_tx entry, verify_attempt,
    // and verify_retry_in_tx (before retry_not_idempotent) without revoking exec-1's lease.
    for (high_reads, retry_facts) in [
        (0, None),
        (
            0,
            Some(OutboxRetryFacts {
                idempotency_confirmed: true,
                budget_envelope: Some(budget(2, 10, 1_000, 1)),
                budget_expires_at_ms: Some(T0 + 5_000),
            }),
        ),
        (1, None),
        (2, None),
        (3, None),
    ] {
        clock.arm_rollback(T0 + 600, high_reads, T0 + 100);
        let declared_until = retry_facts.as_ref().map(|_| T0 + 5_000);
        assert!(
            matches!(
                svc.mark_and_deliver(
                    env.ctx(),
                    env.mark_req(&spec_out, "exec-2", 1, 1, 500, T0 + 600),
                    req_out.clone(),
                    env.freshness(),
                    retry_facts,
                    declared_until,
                    true,
                    |_| panic!("future mark.now_ms must not transmit (reads={high_reads})"),
                ),
                RealDeliveryOutcome::Denied(FinalDenyCode::DeadlineExpired)
            ),
            "expected rollback denial for high_reads={high_reads}"
        );
        clock.reset(T0 + 100);
        let st = env.status(&svc, &op_out.event_id);
        assert_eq!(st.state, "in_flight", "reads={high_reads}");
        assert_eq!(st.current_attempt, 1, "reads={high_reads}");
        assert_eq!(
            st.current_attempt_state.as_deref(),
            Some("marked"),
            "reads={high_reads}"
        );
        assert_eq!(st.reservation_state, "held", "reads={high_reads}");
        assert_eq!(st.last_error_code, "", "reads={high_reads}");
    }

    // exec-1 still owns the lease and can record its outcome cleanly.
    assert_eq!(
        svc.record_outcome(
            env.ctx(),
            OwnedOutcomeReport {
                method: spec_out.method.clone(),
                operation_key: spec_out.operation_key.clone(),
                event_id: spec_out.event_id.clone(),
                attempt_id: att_out,
                attempt_no: 1,
                executor_id: "exec-1".to_owned(),
                fencing_epoch: 1,
                observation: SendObservation::Ambiguous {
                    code: "still_alive"
                },
            },
            None,
            T0 + 120,
        )
        .expect("exec-1 record_outcome after rejected exec-2"),
        OutcomeDecision::Recorded
    );

    // 2. Second active in_flight lease remains settleable by exec-1 after rejected exec-2.
    let op_ack = &env.ops[1];
    let req_ack = env.request(&op_ack.op_key, 2);
    let spec_ack = env.event_spec(op_ack, "chain-mt-2", 1, "eff-mt-2", &req_ack, 1, 1, 10_000);
    assert_eq!(
        svc.register_event(env.ctx(), clone_spec(&spec_ack))
            .expect("reg ack"),
        RegistrationOutcome::Registered
    );
    let mut captured_ack: Option<RecvAck> = None;
    let RealDeliveryOutcome::Observed {
        attempt_id: att_ack,
        reservation_id: rsv_ack,
        ..
    } = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec_ack, "exec-1", 0, 1, 400, T0 + 100),
        req_ack.clone(),
        env.freshness(),
        None,
        None,
        true,
        |view| match receiver.receive(view, T0 + 100, spec_ack.dedup_window_ms, 2, false) {
            RecvResult::Applied(ack) => {
                captured_ack = Some(ack);
                SendObservation::Ambiguous {
                    code: "in_flight_ack",
                }
            }
            _ => panic!("expected applied for op_ack"),
        },
    )
    else {
        panic!("expected observed op_ack");
    };
    clock.arm_rollback(T0 + 600, 3, T0 + 100);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec_ack, "exec-2", 1, 1, 500, T0 + 600),
            req_ack,
            env.freshness(),
            None,
            None,
            true,
            |_| panic!("future mark.now_ms must not transmit on op_ack"),
        ),
        RealDeliveryOutcome::Denied(FinalDenyCode::DeadlineExpired)
    ));
    clock.reset(T0 + 100);
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(
                &spec_ack,
                &rsv_ack,
                &att_ack,
                1,
                "exec-1",
                &captured_ack.expect("captured ack"),
            ),
            actual_usage(2),
            T0 + 130,
        )
        .expect("exec-1 settle_ack after rejected exec-2"),
        AckDecision::Settled
    );

    // 3. Pending event with deadline_ms = T0 + 500 must not commit EV_BLOCKED
    // when mark.now_ms = T0 + 600 exceeds PolicyClock.
    let op_pend = &env.ops[2];
    let mut req_pend = env.request(&op_pend.op_key, 2);
    req_pend.deadline_ms = T0 + 500;
    let spec_pend = env.event_spec(
        op_pend,
        "chain-mt-3",
        1,
        "eff-mt-3",
        &req_pend,
        1,
        1,
        10_000,
    );
    assert_eq!(
        svc.register_event(env.ctx(), clone_spec(&spec_pend))
            .expect("reg pend"),
        RegistrationOutcome::Registered
    );
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec_pend, "exec-2", 0, 1, 500, T0 + 600),
            req_pend,
            env.freshness(),
            None,
            None,
            true,
            |_| panic!("future mark.now_ms must not transmit on pending event"),
        ),
        RealDeliveryOutcome::Denied(FinalDenyCode::DeadlineExpired)
    ));
    let st_pend = env.status(&svc, &op_pend.event_id);
    assert_eq!(st_pend.state, "pending");
    assert_eq!(st_pend.current_attempt, 0);
    assert_eq!(st_pend.attempts_recorded, 0);
    assert_eq!(st_pend.reservation_state, "none");
    assert_eq!(st_pend.last_error_code, "");
    assert_eq!(receiver.counters(), (1, 2, 2, 2));
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_conflicting_and_duplicate_acks_invoke_budget_confirm_usage() {
    fn deliver_and_capture(
        env: &IntEnv,
        svc: &RealDispatchService,
        receiver: &mut ControlledReceiver,
        chain_id: &str,
        effect_key: &str,
    ) -> (OwnedEventSpec, String, String, RecvAck) {
        let op = &env.ops[0];
        let req = env.request(&op.op_key, 2);
        let spec = env.event_spec(op, chain_id, 1, effect_key, &req, 1, 1, 10_000);
        assert_eq!(
            svc.register_event(env.ctx(), clone_spec(&spec))
                .expect("register"),
            RegistrationOutcome::Registered
        );
        let mut captured = None;
        let RealDeliveryOutcome::Observed {
            attempt_id,
            reservation_id,
            ..
        } = svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-1", 0, 1, 500, T0),
            req,
            env.freshness(),
            None,
            None,
            true,
            |view| match receiver.receive(view, T0, spec.dedup_window_ms, 2, false) {
                RecvResult::Applied(ack) => {
                    captured = Some(ack);
                    SendObservation::Ambiguous { code: "captured" }
                }
                _ => panic!("expected applied"),
            },
        )
        else {
            panic!("expected observed");
        };
        (spec, attempt_id, reservation_id, captured.expect("ack"))
    }

    // 1a. Conflicting usd_micros after Settled (forged scope ignored; valid scope disputes/locks).
    let env = IntEnv::new("ack-c1a", &["op-ack-c1a"], budget(10, 1_000, 60_000, 20));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();
    let (spec, attempt_id, rsv_id, ack) =
        deliver_and_capture(&env, &svc, &mut receiver, "chain-c1a", "eff-c1a");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 10,
        )
        .expect("initial settle"),
        AckDecision::Settled
    );
    let forged_ack = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: 9,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-forged", &forged_ack),
            actual_usage(9),
            T0 + 12,
        )
        .expect("forged scope ack"),
        AckDecision::Disputed("conflicting_settlement")
    );
    let rsv_mid = svc
        .reservation_status(env.lookup(&env.ops[0].op_key))
        .expect("status")
        .expect("present");
    assert_eq!(rsv_mid.state, ReservationState::Settled);
    assert_eq!(rsv_mid.actual, Some(actual_usage(2)));
    let bal_mid = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert!(!bal_mid.locked);
    assert_eq!(bal_mid.spent.usd_micros, 2);

    let higher_usd = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: 5,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &higher_usd),
            actual_usage(5),
            T0 + 15,
        )
        .expect("conflicting usd ack"),
        AckDecision::Disputed("budget_disputed")
    );
    shutdown(svc);
    let svc = env.start_service();
    let rsv = svc
        .reservation_status(env.lookup(&env.ops[0].op_key))
        .expect("status after restart")
        .expect("present");
    assert_eq!(rsv.state, ReservationState::Disputed);
    assert_eq!(rsv.dispute, Some(DisputeReason::ConflictingConfirmation));
    assert_eq!(rsv.actual, Some(actual_usage(5)));
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal after restart")
        .expect("present");
    assert!(bal.locked);
    assert_eq!(bal.spent.usd_micros, 5);
    assert_eq!(bal.reserved.usd_micros, 0);
    let st = env.status(&svc, &spec.event_id);
    assert_eq!(st.state, "acknowledged");
    assert!(st.settled);
    assert_eq!(st.last_error_code, "budget_disputed");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 20,
        )
        .expect("replay lower ack after dispute"),
        AckDecision::Disputed("budget_disputed")
    );
    assert_eq!(
        svc.account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present")
        .spent
        .usd_micros,
        5
    );
    receiver.close();
    shutdown(svc);

    // 1b. Conflicting confirmation_id after Settled locks accounts without extra charge.
    let env = IntEnv::new("ack-c1b", &["op-ack-c1b"], budget(10, 1_000, 60_000, 20));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();
    let (spec, attempt_id, rsv_id, ack) =
        deliver_and_capture(&env, &svc, &mut receiver, "chain-c1b", "eff-c1b");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 10,
        )
        .expect("settle"),
        AckDecision::Settled
    );
    let other_conf = RecvAck {
        confirmation_id: "conf-other".to_owned(),
        result_sha256: ack.result_sha256,
        actual_units: 2,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &other_conf),
            actual_usage(2),
            T0 + 15,
        )
        .expect("conflicting confirmation_id"),
        AckDecision::Disputed("budget_disputed")
    );
    let rsv = svc
        .reservation_status(env.lookup(&env.ops[0].op_key))
        .expect("status")
        .expect("present");
    assert_eq!(rsv.state, ReservationState::Disputed);
    assert_eq!(rsv.dispute, Some(DisputeReason::ConflictingConfirmation));
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert!(bal.locked);
    assert_eq!(bal.spent.usd_micros, 2);
    assert_eq!(
        env.status(&svc, &spec.event_id).last_error_code,
        "budget_disputed"
    );
    receiver.close();
    shutdown(svc);

    // 2. Same actual_units/confirmation_id/result_sha256 with higher tokens/steps/wall_time_ms.
    let env = IntEnv::new("ack-c2", &["op-ack-c2"], budget(10, 1_000, 60_000, 20));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();
    let (spec, attempt_id, rsv_id, ack) =
        deliver_and_capture(&env, &svc, &mut receiver, "chain-c2", "eff-c2");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 10,
        )
        .expect("settle"),
        AckDecision::Settled
    );
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 12,
        )
        .expect("exact duplicate"),
        AckDecision::DuplicateSettled
    );
    let higher_dims = BudgetUsage {
        usd_micros: 2,
        tokens: 500,
        wall_time_ms: 100,
        steps: 5,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            higher_dims,
            T0 + 15,
        )
        .expect("tokens/steps conflict"),
        AckDecision::Disputed("budget_disputed")
    );
    let rsv = svc
        .reservation_status(env.lookup(&env.ops[0].op_key))
        .expect("status")
        .expect("present");
    assert_eq!(rsv.state, ReservationState::Disputed);
    assert_eq!(rsv.dispute, Some(DisputeReason::ConflictingConfirmation));
    assert_eq!(rsv.actual, Some(higher_dims));
    let bal = svc
        .account_balance(BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        })
        .expect("bal")
        .expect("present");
    assert!(bal.locked);
    assert_eq!(
        bal.spent,
        BudgetUsage {
            usd_micros: 2,
            tokens: 500,
            wall_time_ms: 0,
            steps: 5,
        }
    );
    assert_eq!(
        env.status(&svc, &spec.event_id).last_error_code,
        "budget_disputed"
    );
    let higher_wall = BudgetUsage {
        usd_micros: 2,
        tokens: 500,
        wall_time_ms: 250,
        steps: 5,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            higher_wall,
            T0 + 20,
        )
        .expect("wall_time conflict"),
        AckDecision::Disputed("budget_disputed")
    );
    assert_eq!(
        svc.reservation_status(env.lookup(&env.ops[0].op_key))
            .expect("status")
            .expect("present")
            .actual,
        Some(higher_wall)
    );
    receiver.close();
    shutdown(svc);

    // 2b. result_sha256-only conflict returns conflicting_settlement without false DuplicateSettled.
    let env = IntEnv::new("ack-sha", &["op-ack-sha"], budget(10, 1_000, 60_000, 20));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();
    let (spec, attempt_id, rsv_id, ack) =
        deliver_and_capture(&env, &svc, &mut receiver, "chain-sha", "eff-sha");
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &ack),
            actual_usage(2),
            T0 + 10,
        )
        .expect("settle"),
        AckDecision::Settled
    );
    let bad_sha = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: sha256_bytes(b"different-result"),
        actual_units: 2,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &bad_sha),
            actual_usage(2),
            T0 + 15,
        )
        .expect("result_sha256 conflict"),
        AckDecision::Disputed("conflicting_settlement")
    );
    assert_eq!(
        env.status(&svc, &spec.event_id).last_error_code,
        "conflicting_settlement"
    );
    assert_eq!(
        svc.reservation_status(env.lookup(&env.ops[0].op_key))
            .expect("status")
            .expect("present")
            .state,
        ReservationState::Settled
    );
    receiver.close();
    shutdown(svc);

    // 3. More expensive conflicting ACK after Disputed raises conservative max and charges delta.
    let env = IntEnv::new("ack-c3", &["op-ack-c3"], budget(10, 1_000, 60_000, 20));
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    let svc = env.start_service();
    let (spec, attempt_id, rsv_id, ack) =
        deliver_and_capture(&env, &svc, &mut receiver, "chain-c3", "eff-c3");
    let overrun_ack = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: 5,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &overrun_ack),
            actual_usage(5),
            T0 + 10,
        )
        .expect("overrun"),
        AckDecision::Disputed("budget_disputed")
    );
    let smaller_ack = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: 1,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &smaller_ack),
            actual_usage(1),
            T0 + 15,
        )
        .expect("smaller ack after dispute"),
        AckDecision::Disputed("attempt_disputed")
    );
    let higher_ack = RecvAck {
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: 9,
    };
    let higher_usage = BudgetUsage {
        usd_micros: 9,
        tokens: 50,
        wall_time_ms: 100,
        steps: 3,
    };
    assert_eq!(
        svc.settle_ack(
            env.ctx(),
            make_ack(&spec, &rsv_id, &attempt_id, 1, "exec-1", &higher_ack),
            higher_usage,
            T0 + 20,
        )
        .expect("higher ack after dispute"),
        AckDecision::Disputed("attempt_disputed")
    );
    shutdown(svc);
    let svc = env.start_service();
    let rsv = svc
        .reservation_status(env.lookup(&env.ops[0].op_key))
        .expect("status after restart")
        .expect("present");
    assert_eq!(rsv.state, ReservationState::Disputed);
    assert_eq!(rsv.dispute, Some(DisputeReason::Overrun));
    assert_eq!(rsv.actual, Some(higher_usage));
    for account in [
        BudgetAccountRef {
            kind: AccountKind::Binding,
            account_id: BINDING_ID.to_owned(),
        },
        BudgetAccountRef {
            kind: AccountKind::Grant,
            account_id: ROOT_GRANT_ID.to_owned(),
        },
    ] {
        let bal = svc
            .account_balance(account)
            .expect("balance after restart")
            .expect("present");
        assert!(bal.locked);
        assert_eq!(
            bal.spent,
            BudgetUsage {
                usd_micros: 9,
                tokens: 50,
                wall_time_ms: 0,
                steps: 3,
            }
        );
    }
    receiver.close();
    shutdown(svc);
}

#[test]
fn real_integration_expired_lease_retry_denials_commit_manual_reconcile() {
    fn seed_expired_in_flight(
        tag: &str,
        op_key: &str,
        chain_id: &str,
        effect_key: &str,
    ) -> (
        IntEnv,
        ControlledReceiver,
        Arc<RealDispatchService>,
        OwnedEventSpec,
        FinalAdmissionRequest,
        String,
        String,
    ) {
        let env = IntEnv::new(tag, &[op_key], budget(10, 100, 60_000, 10));
        let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
        env.clock.set(T0 + 100);
        let svc = env.start_service();
        let op = &env.ops[0];
        let req = env.request(&op.op_key, 2);
        let spec = env.event_spec(op, chain_id, 1, effect_key, &req, 1, 1, 10_000);
        assert_eq!(
            svc.register_event(env.ctx(), clone_spec(&spec))
                .expect("reg"),
            RegistrationOutcome::Registered
        );
        let RealDeliveryOutcome::Observed {
            attempt_id,
            reservation_id,
            ..
        } = svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-1", 0, 1, 400, T0 + 100),
            req.clone(),
            env.freshness(),
            None,
            None,
            true,
            |view| match receiver.receive(view, T0 + 100, spec.dedup_window_ms, 2, false) {
                RecvResult::Applied(_) => SendObservation::Ambiguous {
                    code: "in_flight_active",
                },
                _ => panic!("expected applied"),
            },
        )
        else {
            panic!("expected observed");
        };
        (env, receiver, svc, spec, req, attempt_id, reservation_id)
    }

    fn retry_facts() -> OutboxRetryFacts {
        OutboxRetryFacts {
            idempotency_confirmed: true,
            budget_envelope: Some(budget(2, 10, 1_000, 1)),
            budget_expires_at_ms: Some(T0 + 5_000),
        }
    }

    fn assert_manual_reconcile_persisted(
        env: &IntEnv,
        svc: &RealDispatchService,
        spec: &OwnedEventSpec,
        expected_code: &str,
    ) {
        let st = env.status(svc, &spec.event_id);
        assert_eq!(st.state, "manual_reconcile", "code={expected_code}");
        assert_eq!(st.last_error_code, expected_code);
        assert_eq!(st.reservation_state, "held", "code={expected_code}");
        assert_eq!(st.current_attempt, 1, "code={expected_code}");
        assert_eq!(
            st.current_attempt_state.as_deref(),
            Some("maybe_sent"),
            "code={expected_code}"
        );
        assert_eq!(
            svc.reservation_status(env.lookup(&spec.operation_key))
                .expect("rsv status")
                .expect("rsv present")
                .state,
            ReservationState::PossibleSend,
            "code={expected_code}"
        );
    }

    // 1. Two workers: active lease refuses exec-2; after expiry + authority revocation, exec-2
    //    commits recovery to maybe_sent + manual_reconcile(revoked) and exec-1 cannot overwrite.
    {
        let (env, receiver, svc, spec, req, att1, _rsv1) =
            seed_expired_in_flight("er-auth", "op-er-auth", "chain-er-auth", "eff-er-auth");
        env.clock.set(T0 + 200);
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 200),
                req.clone(),
                env.freshness(),
                Some(retry_facts()),
                Some(T0 + 5_000),
                true,
                |_| panic!("active lease must block exec-2"),
            ),
            RealDeliveryOutcome::Refused("lease_held")
        ));
        svc.set_authority(OWNER_USER.to_owned(), TRUST_METHOD_USE.to_owned(), 2, true)
            .expect("revoke authority");
        env.clock.set(T0 + 600);
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                req,
                env.freshness(),
                Some(retry_facts()),
                Some(T0 + 5_000),
                true,
                |_| panic!("revoked authority must not transmit"),
            ),
            RealDeliveryOutcome::Refused("revoked")
        ));
        assert_manual_reconcile_persisted(&env, &svc, &spec, "revoked");
        assert_eq!(
            svc.record_outcome(
                env.ctx(),
                OwnedOutcomeReport {
                    method: spec.method.clone(),
                    operation_key: spec.operation_key.clone(),
                    event_id: spec.event_id.clone(),
                    attempt_id: att1,
                    attempt_no: 1,
                    executor_id: "exec-1".to_owned(),
                    fencing_epoch: 1,
                    observation: SendObservation::ConfirmedNotSent {
                        code: "late_worker1",
                        retry_after_ms: 0,
                    },
                },
                None,
                T0 + 610,
            )
            .expect("stale worker 1 outcome"),
            OutcomeDecision::Disputed("stale_assignment")
        );
        receiver.close();
        shutdown(svc);
    }

    // 2. Grant revoked in SQLCipher across restart (empty ControlRevocationBarrier).
    {
        let (env, receiver, svc, spec, req, _att1, _rsv1) =
            seed_expired_in_flight("er-grant", "op-er-grant", "chain-er-grant", "eff-er-grant");
        svc.revoke_grant(
            env.ctx(),
            OperationKey::new("op-rvk-exp-lease-000001").expect("op key"),
            TrustedAuthority::bind(env.profile_id.as_str()).expect("auth"),
            RevokeGrantRequest {
                grant_id: ROOT_GRANT_ID.to_owned(),
                expected_version: 1,
                kind: RevocationKind::Revoked,
                reason_code: "EXPIRED_LEASE_REVOKE".to_owned(),
            },
            env.policy.clone(),
            T0 + 550,
        )
        .expect("revoke grant");
        shutdown(svc);
        env.clock.set(T0 + 600);
        let svc = env.start_service();
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                req,
                env.new_consent_freshness("rec-er-grant-1", "appr-er-grant-1", T0 + 600),
                Some(retry_facts()),
                Some(T0 + 5_000),
                true,
                |_| panic!("revoked grant must not transmit"),
            ),
            RealDeliveryOutcome::Refused("revoked")
        ));
        assert_manual_reconcile_persisted(&env, &svc, &spec, "revoked");
        receiver.close();
        shutdown(svc);
        assert_eq!(env.consumed_consent_count(), 0);
    }

    // 3. Tampered binding HMAC across restart transitions to manual_reconcile.
    {
        let (env, receiver, svc, spec, req, _att1, _rsv1) =
            seed_expired_in_flight("er-hmac", "op-er-hmac", "chain-er-hmac", "eff-er-hmac");
        shutdown(svc);
        let mut storage = open_db(
            &env.sender_db,
            &env.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE domain_trust_bindings SET origin = 'https://evil.example.com'
                     WHERE owner_id = ?1 AND profile_id = ?2 AND binding_id = ?3;",
                    &[
                        SqlValue::Text(OWNER_USER.to_owned()),
                        SqlValue::Text(env.profile_id.as_str().to_owned()),
                        SqlValue::Text(BINDING_ID.to_owned()),
                    ],
                )?;
                Ok(())
            })
            .expect("tamper binding origin");
        storage.close().expect("close");
        env.clock.set(T0 + 600);
        let svc = env.start_service();
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                req,
                env.freshness(),
                Some(retry_facts()),
                Some(T0 + 5_000),
                true,
                |_| panic!("tampered binding must not transmit"),
            ),
            RealDeliveryOutcome::Refused("hmac_or_binding_invalid")
        ));
        assert_manual_reconcile_persisted(&env, &svc, &spec, "hmac_or_binding_invalid");
        receiver.close();
        shutdown(svc);
    }

    // 4. Revoked binding across restart bumps version 1->2; stale expected_binding_version=1
    //    hits version conflict (preflight_mismatch) before revocation check (a rewritten version
    //    would fail action_sha256 parity as params_mismatch).
    {
        let (env, receiver, svc, spec, req, _att1, _rsv1) =
            seed_expired_in_flight("er-bver", "op-er-bver", "chain-er-bver", "eff-er-bver");
        let revoked_b = svc
            .revoke_binding(
                env.ctx(),
                owner_ctx(env.profile_id.as_str()),
                OperationKey::new("rvk-binding-er-bver").expect("op key"),
                BINDING_ID.to_owned(),
                env.binding_version,
                T0 + 550,
            )
            .expect("revoke binding");
        shutdown(svc);
        env.clock.set(T0 + 600);
        let svc = env.start_service();
        let fresh_v2 = TrustFreshness::Independent(
            IndependentTrustFreshness::from_independent_source(
                OWNER_USER,
                env.profile_id.as_str(),
                BINDING_ID,
                revoked_b.version,
                revoked_b.row_sequence,
                true,
                Some(T0 + 550),
            )
            .expect("freshness v2"),
        );
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                req,
                fresh_v2,
                Some(retry_facts()),
                Some(T0 + 5_000),
                true,
                |_| panic!("version-bumped revoked binding must not transmit"),
            ),
            RealDeliveryOutcome::Refused("preflight_mismatch")
        ));
        assert_manual_reconcile_persisted(&env, &svc, &spec, "preflight_mismatch");
        receiver.close();
        shutdown(svc);
    }

    // 5. Locked budget account transitions to manual_reconcile(account_locked).
    {
        let (env, receiver, svc, spec, req, _att1, _rsv1) =
            seed_expired_in_flight("er-lock", "op-er-lock", "chain-er-lock", "eff-er-lock");
        shutdown(svc);
        let mut storage = open_db(
            &env.sender_db,
            &env.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_budget_accounts SET locked = 1, lock_reason = 'disputed'
                     WHERE profile_id = ?1 AND account_kind = 'binding' AND account_id = ?2;",
                    &[
                        SqlValue::Text(env.profile_id.as_str().to_owned()),
                        SqlValue::Text(BINDING_ID.to_owned()),
                    ],
                )?;
                Ok(())
            })
            .expect("lock binding budget account");
        storage.close().expect("close");
        env.clock.set(T0 + 600);
        let svc = env.start_service();
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                req,
                env.freshness(),
                Some(retry_facts()),
                Some(T0 + 5_000),
                true,
                |_| panic!("locked budget account must not transmit"),
            ),
            RealDeliveryOutcome::Refused("account_locked")
        ));
        assert_manual_reconcile_persisted(&env, &svc, &spec, "account_locked");
        receiver.close();
        shutdown(svc);
    }

    // 6. Negative controls: budget clock rollback and DB schema error MUST roll back SQL.
    for (tag, sql, val) in [
        (
            "er-bclk",
            "UPDATE _guanxi_budget_profile SET last_time_ms = ?1 WHERE profile_id = ?2;",
            SqlValue::Integer((T0 + 9_000) as i64),
        ),
        (
            "er-db",
            "UPDATE _guanxi_budget_profile SET schema_version = ?1 WHERE profile_id = ?2;",
            SqlValue::Integer(99),
        ),
    ] {
        let (env, receiver, svc, spec, req, _att1, _rsv1) =
            seed_expired_in_flight(tag, &format!("op-{tag}"), &format!("ch-{tag}"), tag);
        shutdown(svc);
        let mut storage = open_db(
            &env.sender_db,
            &env.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        storage
            .with_transaction(|tx| {
                tx.execute(
                    sql,
                    &[val, SqlValue::Text(env.profile_id.as_str().to_owned())],
                )?;
                Ok(())
            })
            .expect("inject fault");
        storage.close().expect("close");
        env.clock.set(T0 + 600);
        let svc = env.start_service();
        assert!(
            matches!(
                svc.mark_and_deliver(
                    env.ctx(),
                    env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                    req,
                    env.freshness(),
                    Some(retry_facts()),
                    Some(T0 + 5_000),
                    true,
                    |_| panic!("fault must not transmit ({tag})"),
                ),
                RealDeliveryOutcome::Denied(FinalDenyCode::StorageError)
            ),
            "expected StorageError rollback for {tag}"
        );
        let st = env.status(&svc, &spec.event_id);
        assert_eq!(st.state, "in_flight", "rollback required for {tag}");
        assert_eq!(
            st.current_attempt_state.as_deref(),
            Some("marked"),
            "rollback required for {tag}"
        );
        assert_eq!(st.last_error_code, "", "rollback required for {tag}");
        assert_eq!(st.reservation_state, "held", "tag={tag}");
        receiver.close();
        shutdown(svc);
    }
}

#[test]
fn real_integration_expired_lease_new_consent_deferred_until_marked() {
    fn seed_op(
        env: &IntEnv,
        svc: &RealDispatchService,
        receiver: &mut ControlledReceiver,
        op_idx: usize,
        chain_id: &str,
        effect_key: &str,
        dedup_window_ms: u64,
    ) -> (OwnedEventSpec, FinalAdmissionRequest) {
        let op = &env.ops[op_idx];
        let req = env.request(&op.op_key, 2);
        let spec = env.event_spec(op, chain_id, 1, effect_key, &req, 1, 1, dedup_window_ms);
        assert_eq!(
            svc.register_event(env.ctx(), clone_spec(&spec))
                .expect("reg"),
            RegistrationOutcome::Registered
        );
        let outcome = svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec, "exec-1", 0, 1, 400, T0 + 100),
            req.clone(),
            env.freshness(),
            None,
            None,
            true,
            |view| match receiver.receive(view, T0 + 100, spec.dedup_window_ms, 2, false) {
                RecvResult::Applied(_) => SendObservation::Ambiguous {
                    code: "in_flight_active",
                },
                _ => panic!("expected applied"),
            },
        );
        assert!(matches!(outcome, RealDeliveryOutcome::Observed { .. }));
        (spec, req)
    }

    let retry = || OutboxRetryFacts {
        idempotency_confirmed: true,
        budget_envelope: Some(budget(2, 10, 1_000, 1)),
        budget_expires_at_ms: Some(T0 + 5_000),
    };

    // 1. Locked budget account denial after expired lease keeps NewConsent unconsumed across reopen.
    {
        let env = IntEnv::new("nc-lock", &["op-nc-lock-1"], budget(10, 100, 60_000, 10));
        let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
        env.clock.set(T0 + 100);
        let svc = env.start_service();
        let (spec, req) = seed_op(
            &env,
            &svc,
            &mut receiver,
            0,
            "ch-nc-lock",
            "eff-nc-lock",
            10_000,
        );
        shutdown(svc);
        let mut storage = open_db(
            &env.sender_db,
            &env.profile_id,
            OpenMode::OpenExisting,
            SENDER_KEY,
        );
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE _guanxi_budget_accounts SET locked = 1, lock_reason = 'disputed'
                     WHERE profile_id = ?1 AND account_kind = 'binding' AND account_id = ?2;",
                    &[
                        SqlValue::Text(env.profile_id.as_str().to_owned()),
                        SqlValue::Text(BINDING_ID.to_owned()),
                    ],
                )?;
                Ok(())
            })
            .expect("lock binding budget account");
        storage.close().expect("close");
        env.clock.set(T0 + 600);
        let svc = env.start_service();
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 600),
                req,
                env.new_consent_freshness("rec-nc-lock-1", "appr-nc-lock-1", T0 + 600),
                Some(retry()),
                Some(T0 + 5_000),
                true,
                |_| panic!("locked budget account must not transmit"),
            ),
            RealDeliveryOutcome::Refused("account_locked")
        ));
        let st = env.status(&svc, &spec.event_id);
        assert_eq!(st.state, "manual_reconcile");
        assert_eq!(st.last_error_code, "account_locked");
        assert_eq!(st.reservation_state, "held");
        assert_eq!(st.current_attempt_state.as_deref(), Some("maybe_sent"));
        receiver.close();
        shutdown(svc);
        assert_eq!(env.consumed_consent_count(), 0);
    }

    // 2. Post-check_coverage dedup denial leaves NewConsent unconsumed across reopen; the exact
    //    same pair then succeeds on an eligible retry and cannot be replayed after Marked commits.
    let env = IntEnv::new(
        "nc-lifecycle",
        &["op-nc-1", "op-nc-2", "op-nc-3", "op-nc-4"],
        budget(20, 200, 60_000, 20),
    );
    let mut receiver = ControlledReceiver::create(&env.recv_db, env.recv_profile_id.clone(), 1);
    env.clock.set(T0 + 100);
    let svc = env.start_service();
    let (spec1, req1) = seed_op(&env, &svc, &mut receiver, 0, "ch-nc-1", "eff-nc-1", 2_000);
    let (spec2, req2) = seed_op(&env, &svc, &mut receiver, 1, "ch-nc-2", "eff-nc-2", 10_000);
    let (spec3, req3) = seed_op(&env, &svc, &mut receiver, 2, "ch-nc-3", "eff-nc-3", 10_000);
    let (spec4, req4) = seed_op(&env, &svc, &mut receiver, 3, "ch-nc-4", "eff-nc-4", 10_000);
    let deliveries_after_seed = receiver.counters().3;
    assert_eq!(deliveries_after_seed, 4);

    // Trigger post-check_coverage `coverage_expired` in dispatch::mark_attempt_tx
    // (`dedup_until_ms = T0 + 5_000 > created_ms + dedup_window_ms = T0 + 2_000`).
    env.clock.set(T0 + 600);
    assert!(matches!(
        svc.mark_and_deliver(
            env.ctx(),
            env.mark_req(&spec1, "exec-2", 1, 1, 500, T0 + 600),
            req1,
            env.new_consent_freshness("rec-shared-1", "appr-shared-1", T0 + 600),
            Some(retry()),
            Some(T0 + 5_000),
            true,
            |_| panic!("coverage_expired must not transmit"),
        ),
        RealDeliveryOutcome::Refused("coverage_expired")
    ));
    let st1 = env.status(&svc, &spec1.event_id);
    assert_eq!(st1.state, "manual_reconcile");
    assert_eq!(st1.last_error_code, "coverage_expired");
    assert_eq!(st1.reservation_state, "held");
    assert_eq!(st1.current_attempt_state.as_deref(), Some("maybe_sent"));
    shutdown(svc);
    assert_eq!(env.consumed_consent_count(), 0);

    // Reopen service and reuse the exact same (recovery_id, approval_id) on an eligible retry.
    let svc = env.start_service();
    let ok_outcome = svc.mark_and_deliver(
        env.ctx(),
        env.mark_req(&spec2, "exec-2", 1, 1, 500, T0 + 600),
        req2,
        env.new_consent_freshness("rec-shared-1", "appr-shared-1", T0 + 600),
        Some(retry()),
        Some(T0 + 5_000),
        true,
        |view| match receiver.receive(view, T0 + 600, spec2.dedup_window_ms, 2, false) {
            RecvResult::Duplicate(_) => SendObservation::Ambiguous { code: "dup_ack" },
            _ => panic!("expected idempotent duplicate"),
        },
    );
    assert!(matches!(
        ok_outcome,
        RealDeliveryOutcome::Observed { attempt_no: 2, .. }
    ));
    assert_eq!(receiver.counters().1, 4);
    assert_eq!(receiver.counters().3, 5);
    shutdown(svc);
    assert_eq!(env.consumed_consent_count(), 2);

    // Reopen again: reusing either recovery_id or approval_id must fail without sending.
    env.clock.set(T0 + 650);
    let svc = env.start_service();
    for (spec, req, rec_id, appr_id) in [
        (spec3, req3, "rec-shared-1", "appr-fresh-3"),
        (spec4, req4, "rec-fresh-4", "appr-shared-1"),
    ] {
        assert!(matches!(
            svc.mark_and_deliver(
                env.ctx(),
                env.mark_req(&spec, "exec-2", 1, 1, 500, T0 + 650),
                req,
                env.new_consent_freshness(rec_id, appr_id, T0 + 600),
                Some(retry()),
                Some(T0 + 5_000),
                true,
                |_| panic!("reused NewConsent must not transmit"),
            ),
            RealDeliveryOutcome::Refused("hmac_or_binding_invalid")
        ));
        let st = env.status(&svc, &spec.event_id);
        assert_eq!(st.state, "manual_reconcile");
        assert_eq!(st.last_error_code, "hmac_or_binding_invalid");
        assert_eq!(st.reservation_state, "held");
        assert_eq!(st.current_attempt_state.as_deref(), Some("maybe_sent"));
    }
    assert_eq!(receiver.counters().3, 5);
    receiver.close();
    shutdown(svc);
    assert_eq!(env.consumed_consent_count(), 2);
}

#[test]
fn real_integration_set_authority_barrier_monotonic_until_on_committed() {
    let env = IntEnv::new("auth-bar", &["op-auth-bar-1"], budget(10, 100, 60_000, 10));
    let mut storage = open_db(
        &env.sender_db,
        &env.profile_id,
        OpenMode::OpenExisting,
        SENDER_KEY,
    );
    let mut driver = TestAuthorityDriver::new(
        env.profile_id.clone(),
        Arc::clone(&env.policy_store),
        Arc::new(InMemoryAuditSink::new(16)),
        env.clock.clone(),
    );
    let p = env.profile_id.as_str();

    // Pre-COMMIT SetAuthority(rev=2, revoked=false) from None denies conservatively.
    storage
        .with_transaction(|tx| {
            driver.exec_set_authority_without_commit(
                tx,
                OWNER_USER.to_owned(),
                TRUST_METHOD_USE.to_owned(),
                2,
                false,
            )
        })
        .expect("set rev=2 false pre-commit");
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 1),
        Err("authority_revoked")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );

    // Uncertain/failed COMMIT simulated by running another command without confirming rev=2:
    // stale pending_authority_commit must be cleared so rev=2 stays denied.
    let ctx = env.ctx();
    storage
        .with_transaction(|tx| driver.exec_inspect_and_commit_control(tx, ctx.clone()))
        .expect("inspect");
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 1),
        Err("authority_revoked")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );

    // Confirmed COMMIT via on_committed enables rev=2 while rev=1 stays denied.
    storage
        .with_transaction(|tx| {
            driver.exec_set_authority_without_commit(
                tx,
                OWNER_USER.to_owned(),
                TRUST_METHOD_USE.to_owned(),
                2,
                false,
            )
        })
        .expect("retry rev=2 false");
    driver.confirm_control_commit();
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 1),
        Err("stale_authority_revision")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Ok(())
    );

    // Revoke at rev=2 takes effect monotonically even before on_committed.
    storage
        .with_transaction(|tx| {
            driver.exec_set_authority_without_commit(
                tx,
                OWNER_USER.to_owned(),
                TRUST_METHOD_USE.to_owned(),
                2,
                true,
            )
        })
        .expect("revoke rev=2");
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );

    // Reopening revoked rev=2 fails in DB and cannot clear barrier even on direct commit call.
    assert!(storage
        .with_transaction(|tx| {
            driver.exec_set_authority_without_commit(
                tx,
                OWNER_USER.to_owned(),
                TRUST_METHOD_USE.to_owned(),
                2,
                false,
            )
        })
        .is_err());
    driver.commit_authority_direct(OWNER_USER, p, TRUST_METHOD_USE, 2, false);
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );

    // SetAuthority(rev=3, revoked=false) before on_committed MUST NOT widen revoked rev=2.
    storage
        .with_transaction(|tx| {
            driver.exec_set_authority_without_commit(
                tx,
                OWNER_USER.to_owned(),
                TRUST_METHOD_USE.to_owned(),
                3,
                false,
            )
        })
        .expect("set rev=3 false pre-commit");
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 3),
        Err("authority_revoked")
    );

    // Another command clears the unconfirmed pending update without widening.
    storage
        .with_transaction(|tx| driver.exec_inspect_and_commit_control(tx, ctx))
        .expect("inspect 2");
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 3),
        Err("authority_revoked")
    );

    // Confirmed COMMIT of rev=3 enables rev=3 while rev=2 remains revoked.
    storage
        .with_transaction(|tx| {
            driver.exec_set_authority_without_commit(
                tx,
                OWNER_USER.to_owned(),
                TRUST_METHOD_USE.to_owned(),
                3,
                false,
            )
        })
        .expect("retry rev=3 false");
    driver.confirm_control_commit();
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 3),
        Ok(())
    );
    // Stale commit_authority(rev=2, false) cannot regress rev=3 or reopen rev=2.
    driver.commit_authority_direct(OWNER_USER, p, TRUST_METHOD_USE, 2, false);
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 2),
        Err("authority_revoked")
    );
    assert_eq!(
        driver.check_authority(OWNER_USER, p, TRUST_METHOD_USE, 3),
        Ok(())
    );
    storage.close().expect("close");
}

#[test]
fn real_integration_revoke_grant_atomic_replay_conflict_and_restart() {
    let env = IntEnv::new("rvk-atomic", &[], budget(10, 100, 60_000, 10));
    let svc = env.start_service();
    let authority = TrustedAuthority::bind(env.profile_id.as_str()).expect("auth");
    let key1 = OperationKey::new("op-rvk-int-atomic-0001").expect("op key");
    let key2 = OperationKey::new("op-rvk-int-atomic-0002").expect("op key");
    let req = RevokeGrantRequest {
        grant_id: ROOT_GRANT_ID.to_owned(),
        expected_version: 1,
        kind: RevocationKind::Revoked,
        reason_code: "OWNER_REVOKED".to_owned(),
    };

    let wrong_profile = ProfileId::new("prof-dint-foreign-1").expect("foreign profile");
    let wrong_ctx = TrustedContext::new(OWNER_USER, wrong_profile, 1).expect("wrong ctx");
    assert_eq!(
        svc.revoke_grant(
            wrong_ctx,
            key1.clone(),
            authority.clone(),
            req.clone(),
            env.policy.clone(),
            T0 + 5,
        )
        .expect_err("profile mismatch must fail"),
        StorageError::ProfileMismatch
    );

    let first = svc
        .revoke_grant(
            env.ctx(),
            key1.clone(),
            authority.clone(),
            req.clone(),
            env.policy.clone(),
            T0 + 10,
        )
        .expect("fresh revoke");
    assert!(!first.replayed);
    assert!(!first.value.already_revoked);
    shutdown(svc);

    let svc = env.start_service();
    let replayed = svc
        .revoke_grant(
            env.ctx(),
            key1.clone(),
            authority.clone(),
            req.clone(),
            env.policy.clone(),
            T0 + 20,
        )
        .expect("replay revoke after restart");
    assert!(replayed.replayed);
    assert!(replayed.value.already_revoked);
    assert_eq!(replayed.value.audit_seq, first.value.audit_seq);
    assert_eq!(replayed.value.revoked_at_ms, T0 + 10);

    let mut mutated = req.clone();
    mutated.reason_code = "OTHER_REASON".to_owned();
    let conflict = svc
        .revoke_grant(
            env.ctx(),
            key1,
            authority.clone(),
            mutated,
            env.policy.clone(),
            T0 + 25,
        )
        .expect_err("mutated payload must conflict");
    assert!(conflict.to_string().contains("idempotency_conflict"));

    let mut alt = req;
    alt.kind = RevocationKind::Cancelled;
    alt.reason_code = "LATE_CANCEL".to_owned();
    let second_key = svc
        .revoke_grant(env.ctx(), key2, authority, alt, env.policy.clone(), T0 + 30)
        .expect("distinct key on already-revoked grant");
    assert!(!second_key.replayed);
    assert!(second_key.value.already_revoked);
    assert!(second_key.value.audit_seq.is_none());
    shutdown(svc);

    let mut storage = open_db(
        &env.sender_db,
        &env.profile_id,
        OpenMode::OpenExisting,
        SENDER_KEY,
    );
    let counts = storage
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
            let dispatch_outbox = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_outbox WHERE topic = 'domain_trust.dispatch_requested';",
                    &[],
                )?
                .get_i64(0)?;
            Ok((
                rev_rows,
                audit_rows,
                receipt_rows,
                outbox_rows,
                dispatch_outbox,
            ))
        })
        .expect("inspect revoke counts");
    storage.close().expect("close");
    assert_eq!(counts, (1, 1, 2, 1, 0));
}

fn clone_spec(spec: &OwnedEventSpec) -> OwnedEventSpec {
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
    }
}
