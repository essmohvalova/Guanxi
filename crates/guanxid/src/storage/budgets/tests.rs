//! Stage-2 unit tests binding real `#104` admissions and `#102` command primitives with `#105`
//! budget accounting inside a single SQLCipher transaction (no second writer).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};
use guanxi_contract::MAX_SAFE_JS_INT;

use crate::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    CedarAuthorizer, DomainBindingRecord, DomainDispatchFacts, FileAccessIntent, InMemoryAuditSink,
    PolicyStore, SecretKey,
};
use crate::storage::atomic::{self, AtomicLimits, CommandRequest, CommandStart, TrustedContext};
use crate::storage::grants::{
    self, AdmittedGrant, ChildGrantRequest, GrantConstraints, PolicyBinding, RevocationKind,
    RevokeGrantRequest, RootGrantRequest, TrustedActionRequest, TrustedAuthority,
};
use crate::storage::{
    OpenMode, OperationKey, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile,
    StorageConfig, StorageError, StorageKey, StorageTx,
};

use super::model;
use super::{
    account_balance, bind_admitted_grant, binding_usage_excluding_self, check_coverage,
    confirm_usage, ensure_budget_schema, mark_possible_send, reservation_status, reserve_budget,
    AccountKind, BudgetAccountRef, BudgetUsage, ConfirmOutcome, ConfirmUsageRequest,
    MarkPossibleSendRequest, OperationLookup, ReservationState, ReserveBudgetRequest,
    ReserveOutcome, SendOutcome, TrustedActorBinding, TrustedAdmittedAction, TrustedBinding,
    TrustedBudgetContext, TrustedGrant, TrustedSource, TrustedTariff,
};

const NOW_MS: u64 = 1_766_500_000_000;
const HOUR_MS: u64 = 3_600_000;
const ISSUER: &str = "budgets-stage2-issuer";
const KEY_ID: &str = "budgets-stage2-key";
const OWNER_ID: &str = "user-stage2";
const PROFILE_ID: &str = "profile-budgets-stage2";
const METHOD: &str = "task.append_journal";
const AUTHORITY_REV: u64 = 7;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "gx-budgets-stage2-{}-{seq}-{tag}",
                std::process::id()
            ));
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
        panic!("exhausted temp dir attempts");
    }

    fn path(&self) -> &Path {
        &self.path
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
            key: StorageKey::from_raw_bytes([0x6c; 32])?,
        })
    }
}

struct PolicyFixture {
    authorizer: Arc<CedarAuthorizer>,
    binding: PolicyBinding,
}

impl PolicyFixture {
    fn new() -> Self {
        let secret = SecretKey::new(b"synthetic-budget-stage2-key-32b!".to_vec()).unwrap();
        let store = Arc::new(PolicyStore::new_in_memory());
        let candidate = standard_policy_bundle_candidate(
            "budgets-stage2-v1",
            1,
            ISSUER,
            KEY_ID,
            &secret,
            NOW_MS - 1_000,
            NOW_MS + HOUR_MS,
        );
        let config = standard_trusted_policy_config(ISSUER, KEY_ID, secret, NOW_MS, 24 * HOUR_MS);
        let validated = stage_and_validate(&config, candidate).expect("valid policy bundle");
        let generation = store.publish(validated, NOW_MS).expect("publish policy");
        let binding = PolicyBinding {
            generation: generation.generation,
            bundle_sha256: generation.bundle_sha256.clone(),
        };
        let authorizer = Arc::new(CedarAuthorizer::new(
            Arc::clone(&store),
            Arc::new(InMemoryAuditSink::new(64)),
        ));
        Self {
            authorizer,
            binding,
        }
    }
}

struct Stage2Env {
    tmp: TempDir,
    work: PathBuf,
    target: PathBuf,
    store: Option<ProfileStorage>,
    policy: PolicyFixture,
}

impl Stage2Env {
    fn new(tag: &str) -> Self {
        let tmp = TempDir::new(tag);
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let target = work.join("target.txt");
        fs::write(&target, b"synthetic-stage2-data").unwrap();
        let work = fs::canonicalize(&work).unwrap();
        let target = fs::canonicalize(&target).unwrap();
        let mut store = open_storage(&tmp, OpenMode::CreateNew);
        let profile_id = ProfileId::new(PROFILE_ID).unwrap();
        atomic::migrate(&mut store, AtomicLimits::default()).expect("migrate atomic schema");
        store
            .with_transaction(|tx| {
                atomic::set_authority_tx(tx, OWNER_ID, &profile_id, METHOD, AUTHORITY_REV, false)?;
                ensure_budget_schema(tx, PROFILE_ID)
            })
            .expect("seed authority and budget schema");
        Self {
            tmp,
            work,
            target,
            store: Some(store),
            policy: PolicyFixture::new(),
        }
    }

    fn store_mut(&mut self) -> &mut ProfileStorage {
        self.store.as_mut().expect("storage is open")
    }

    fn reopen(&mut self) {
        if let Some(store) = self.store.take() {
            store.close().expect("close storage");
        }
        self.store = Some(open_storage(&self.tmp, OpenMode::OpenExisting));
    }

    fn work_str(&self) -> String {
        self.work.to_string_lossy().into_owned()
    }
}

impl Drop for Stage2Env {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.close();
        }
    }
}

fn open_storage(tmp: &TempDir, mode: OpenMode) -> ProfileStorage {
    let resolver = StaticResolver {
        path: tmp.db_path(),
    };
    ProfileStorage::open(
        &resolver,
        ProfileId::new(PROFILE_ID).unwrap(),
        mode,
        StorageConfig::default(),
    )
    .expect("open SQLCipher profile")
}

fn hex_char(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn budget(usd: u64, tokens: u64, wall: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd,
        max_tokens: tokens,
        max_wall_time_ms: wall,
        max_steps: steps,
    }
}

fn grant_actor(recipient: &str, ch: char) -> grants::TrustedActorBinding {
    grants::TrustedActorBinding {
        owner_user_id: OWNER_ID.to_owned(),
        profile_id: PROFILE_ID.to_owned(),
        project_id: Some("project-stage2".to_owned()),
        session_id: "session-main".to_owned(),
        task_id: "task-main".to_owned(),
        node_id: "node-local".to_owned(),
        area_id: "area-workspace".to_owned(),
        recipient_id: recipient.to_owned(),
        executor_id: format!("executor-{recipient}"),
        executor_version: "1.0.0".to_owned(),
        artifact_sha256: hex_char(ch),
    }
}

fn file_constraints(can_delegate: bool) -> GrantConstraints {
    GrantConstraints {
        allowed_actions: vec![ActionClass::ReadOnly],
        allowed_egress: vec![EgressZone::ZeroEgress],
        inherited_taint: TaintLevel::CleanUserIntent,
        owner_local_only: true,
        allow_sensitive_transfer: false,
        can_delegate,
    }
}

fn external_constraints() -> GrantConstraints {
    GrantConstraints {
        allowed_actions: vec![ActionClass::ExternalWrite],
        allowed_egress: vec![EgressZone::AllowlistedExternal],
        inherited_taint: TaintLevel::CleanUserIntent,
        owner_local_only: true,
        allow_sensitive_transfer: false,
        can_delegate: true,
    }
}

fn file_action(
    who: &grants::TrustedActorBinding,
    grant_id: &str,
    action_id: &str,
    target: &Path,
    requested_budget: BudgetEnvelope,
) -> TrustedActionRequest {
    TrustedActionRequest {
        binding: who.clone(),
        membership_revision: 1,
        grant_id: grant_id.to_owned(),
        grant_version: 1,
        action_id: action_id.to_owned(),
        action_class: ActionClass::ReadOnly,
        required_trust: TrustLevel::L0,
        target_resource: target.to_string_lossy().into_owned(),
        trusted_target_path: Some(target.to_path_buf()),
        trusted_worktree_root: None,
        file_intent: Some(FileAccessIntent::ReadOnly),
        egress_zone: EgressZone::ZeroEgress,
        taint_level: TaintLevel::CleanUserIntent,
        web_tainted: false,
        sensitivity_class: None,
        target_origin: None,
        vault_refs: vec![],
        is_owner_local: true,
        peer_id: None,
        requested_budget: Some(requested_budget),
        action_sha256: hex_char('a'),
    }
}

fn policy_tag(policy: &PolicyBinding) -> String {
    format!("{}:{}", policy.generation, policy.bundle_sha256)
}

fn context_from_admitted(
    admitted: &AdmittedGrant,
    operation_key: &str,
    source: TrustedSource,
    binding: Option<TrustedBinding>,
    max_price: BudgetEnvelope,
    grants: Vec<TrustedGrant>,
) -> TrustedBudgetContext {
    let actor = admitted.binding();
    TrustedBudgetContext {
        owner_id: actor.owner_user_id.clone(),
        profile_id: actor.profile_id.clone(),
        authority_revision: AUTHORITY_REV,
        method: METHOD.to_owned(),
        operation_key: operation_key.to_owned(),
        params_schema_version: 1,
        canonical_payload_sha256: hex_char('c'),
        action: TrustedAdmittedAction {
            grant_id: admitted.grant_id().to_owned(),
            grant_version: admitted.grant_version(),
            action_id: admitted.action_id().to_owned(),
            action_sha256: admitted.action_sha256().to_owned(),
            target_digest: admitted.target_digest().to_owned(),
            policy: policy_tag(admitted.policy()),
            chain_sha256: admitted.chain_sha256(),
            actor: TrustedActorBinding {
                owner_user_id: actor.owner_user_id.clone(),
                profile_id: actor.profile_id.clone(),
                task_id: actor.task_id.clone(),
                session_id: actor.session_id.clone(),
                executor_id: actor.executor_id.clone(),
                executor_version: actor.executor_version.clone(),
                artifact_sha256: actor.artifact_sha256.clone(),
            },
        },
        source,
        grants,
        binding,
        tariff: TrustedTariff {
            tariff_id: "tariff-stage2".to_owned(),
            tariff_version: 1,
            max_price,
        },
        revoked: false,
    }
}

fn mint_three_level_chain(
    env: &mut Stage2Env,
    parent_budget: BudgetEnvelope,
    child_budget: BudgetEnvelope,
) -> (
    grants::TrustedActorBinding,
    grants::TrustedActorBinding,
    grants::TrustedActorBinding,
) {
    let root_actor = grant_actor("root", '1');
    let parent_actor = grant_actor("parent", '2');
    let child_actor = grant_actor("child-a", '3');
    let work = env.work_str();
    let authority = TrustedAuthority::bind(PROFILE_ID).unwrap();
    let policy = env.policy.binding.clone();
    let authorizer = Arc::clone(&env.policy.authorizer);
    env.store_mut()
        .with_transaction(|tx| {
            grants::mint_root_grant(
                tx,
                &authorizer,
                &authority,
                &RootGrantRequest {
                    grant_id: "grant-root".to_owned(),
                    binding: root_actor.clone(),
                    max_trust: TrustLevel::L3,
                    allowed_paths: vec![work.clone()],
                    budget: budget(1_000_000, 200_000, 600_000, 100),
                    expires_at_ms: Some(NOW_MS + 30 * 60_000),
                    constraints: file_constraints(true),
                },
                &policy,
                NOW_MS,
            )?;
            grants::mint_child_grant(
                tx,
                &authorizer,
                &root_actor,
                &ChildGrantRequest {
                    parent_grant_id: "grant-root".to_owned(),
                    parent_version: 1,
                    requested_grant_id: "grant-parent".to_owned(),
                    recipient: parent_actor.clone(),
                    max_trust: TrustLevel::L2,
                    allowed_paths: vec![work.clone()],
                    budget: parent_budget,
                    expires_at_ms: Some(NOW_MS + 20 * 60_000),
                    constraints: file_constraints(true),
                },
                &policy,
                NOW_MS + 1_000,
            )?;
            grants::mint_child_grant(
                tx,
                &authorizer,
                &parent_actor,
                &ChildGrantRequest {
                    parent_grant_id: "grant-parent".to_owned(),
                    parent_version: 1,
                    requested_grant_id: "grant-child-a".to_owned(),
                    recipient: child_actor.clone(),
                    max_trust: TrustLevel::L1,
                    allowed_paths: vec![work],
                    budget: child_budget,
                    expires_at_ms: Some(NOW_MS + 10 * 60_000),
                    constraints: file_constraints(false),
                },
                &policy,
                NOW_MS + 2_000,
            )?;
            Ok(())
        })
        .expect("mint root -> parent -> child chain");
    (root_actor, parent_actor, child_actor)
}

struct CommandReserve<'a> {
    authorizer: &'a Arc<CedarAuthorizer>,
    policy: &'a PolicyBinding,
    action: &'a TrustedActionRequest,
    operation_key: &'a str,
    source: TrustedSource,
    binding: Option<TrustedBinding>,
    max_price: BudgetEnvelope,
    now_ms: u64,
}

fn reserve_with_command_tx(
    tx: &mut StorageTx<'_>,
    req: CommandReserve<'_>,
) -> Result<ReserveOutcome, StorageError> {
    let profile_id = ProfileId::new(PROFILE_ID)?;
    let atomic_ctx = TrustedContext::new(OWNER_ID, profile_id, AUTHORITY_REV)
        .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
    let op_key = OperationKey::new(req.operation_key)
        .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
    let payload = format!(r#"{{"op":"{}"}}"#, req.operation_key);
    let cmd_req = CommandRequest {
        ctx: &atomic_ctx,
        method: METHOD,
        operation_key: &op_key,
        params_schema_version: 1,
        canonical_payload: payload.as_bytes(),
    };
    let meta = match atomic::begin_command(tx, &cmd_req)? {
        CommandStart::Replay(_) => {
            return Err(StorageError::TransactionFailed(
                "unexpected command replay".to_owned(),
            ));
        }
        CommandStart::Fresh(meta) => meta,
    };
    let admitted =
        grants::admit_grant_action(tx, req.authorizer, req.action, req.policy, req.now_ms)?;
    let context = bind_admitted_grant(
        context_from_admitted(
            &admitted,
            req.operation_key,
            req.source,
            req.binding,
            req.max_price,
            vec![],
        ),
        &admitted,
    )?;
    let outcome = reserve_budget(
        tx,
        &ReserveBudgetRequest {
            context,
            now_ms: req.now_ms,
        },
    )?;
    let result_json = format!(r#"{{"reserved":true,"op":"{}"}}"#, req.operation_key);
    let outbox_payload = format!(r#"{{"op":"{}","state":"reserved"}}"#, req.operation_key);
    let event = atomic::plan_outbox_event(&meta, "budget.reserved", &outbox_payload)?;
    let cost = payload.len() + result_json.len() + event.payload_json.len();
    let usage = atomic::plan_command_usage(&meta, cost)?;
    atomic::write_command_receipt(tx, &cmd_req, &result_json, Some(event.event_id.as_str()))?;
    atomic::write_outbox_event(tx, &atomic_ctx, &event)?;
    atomic::commit_command_usage(tx, &meta, &usage, Some(&event))?;
    Ok(outcome)
}

fn default_source() -> TrustedSource {
    TrustedSource {
        source_id: "source-stage2".to_owned(),
        limit: budget(1_000_000, 200_000, 600_000, 100),
        started_at_ms: NOW_MS,
        expires_at_ms: Some(NOW_MS + 30 * 60_000),
    }
}

fn lookup_for(operation_key: &str) -> OperationLookup {
    OperationLookup {
        owner_id: OWNER_ID.to_owned(),
        profile_id: PROFILE_ID.to_owned(),
        method: METHOD.to_owned(),
        operation_key: operation_key.to_owned(),
    }
}

fn balance_of(env: &mut Stage2Env, kind: AccountKind, id: &str) -> Option<u64> {
    env.store_mut()
        .with_transaction(|tx| {
            account_balance(
                tx,
                PROFILE_ID,
                &BudgetAccountRef {
                    kind,
                    account_id: id.to_owned(),
                },
            )
        })
        .expect("read balance")
        .map(|bal| bal.reserved.usd_micros)
}

#[test]
fn single_tx_admits_binds_reserves_writes_receipt_and_outbox() {
    let mut env = Stage2Env::new("single-tx-ok");
    let (_, _, child_actor) = mint_three_level_chain(
        &mut env,
        budget(100_000, 50_000, 300_000, 50),
        budget(80_000, 20_000, 120_000, 20),
    );
    let action = file_action(
        &child_actor,
        "grant-child-a",
        "action-read-1",
        &env.target,
        budget(60_000, 1_000, 10_000, 2),
    );
    let authorizer = Arc::clone(&env.policy.authorizer);
    let policy = env.policy.binding.clone();
    let op_key = "opk-stage2-ok-0001";
    let outcome = env
        .store_mut()
        .with_transaction(|tx| {
            reserve_with_command_tx(
                tx,
                CommandReserve {
                    authorizer: &authorizer,
                    policy: &policy,
                    action: &action,
                    operation_key: op_key,
                    source: default_source(),
                    binding: None,
                    max_price: budget(60_000, 1_000, 10_000, 2),
                    now_ms: NOW_MS + 2_000,
                },
            )
        })
        .expect("single tx reserve succeeds");
    assert!(matches!(
        outcome,
        ReserveOutcome::Reserved(status) if status.state == ReservationState::Reserved
    ));

    let snap = atomic::snapshot_profile(env.store_mut()).expect("atomic snapshot");
    assert_eq!(snap.receipts.len(), 1);
    assert_eq!(snap.outbox.len(), 1);
    assert_eq!(
        balance_of(&mut env, AccountKind::Source, "source-stage2"),
        Some(60_000)
    );
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-root"),
        Some(60_000)
    );
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-parent"),
        Some(60_000)
    );
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-child-a"),
        Some(60_000)
    );

    env.reopen();
    let status = env
        .store_mut()
        .with_transaction(|tx| reservation_status(tx, &lookup_for(op_key)))
        .expect("read status after restart")
        .expect("persisted reservation");
    assert_eq!(status.state, ReservationState::Reserved);

    let settled = env
        .store_mut()
        .with_transaction(|tx| {
            let admitted =
                grants::admit_grant_action(tx, &authorizer, &action, &policy, NOW_MS + 3_000)?;
            let bound = bind_admitted_grant(
                context_from_admitted(
                    &admitted,
                    op_key,
                    default_source(),
                    None,
                    budget(60_000, 1_000, 10_000, 2),
                    vec![],
                ),
                &admitted,
            )?;
            let cov = check_coverage(
                tx,
                &MarkPossibleSendRequest {
                    context: bound.clone(),
                    now_ms: NOW_MS + 3_000,
                },
            )?;
            assert_eq!(cov.state, ReservationState::Reserved);
            assert_eq!(
                mark_possible_send(
                    tx,
                    &MarkPossibleSendRequest {
                        context: bound,
                        now_ms: NOW_MS + 3_000,
                    },
                )?,
                SendOutcome::Marked
            );
            confirm_usage(
                tx,
                &ConfirmUsageRequest {
                    owner_id: OWNER_ID.to_owned(),
                    profile_id: PROFILE_ID.to_owned(),
                    method: METHOD.to_owned(),
                    operation_key: op_key.to_owned(),
                    confirmation_id: "ack-stage2-1".to_owned(),
                    actual: BudgetUsage {
                        usd_micros: 45_000,
                        tokens: 800,
                        wall_time_ms: 5_000,
                        steps: 2,
                    },
                    now_ms: NOW_MS + 4_000,
                },
            )
        })
        .expect("coverage, send marker, and confirm succeed");
    assert!(matches!(settled, ConfirmOutcome::Settled(_)));
    let parent_bal = env
        .store_mut()
        .with_transaction(|tx| {
            account_balance(
                tx,
                PROFILE_ID,
                &BudgetAccountRef {
                    kind: AccountKind::Grant,
                    account_id: "grant-parent".to_owned(),
                },
            )
        })
        .expect("read parent balance")
        .expect("parent account");
    assert_eq!(parent_bal.spent.usd_micros, 45_000);
    assert_eq!(parent_bal.reserved.usd_micros, 0);
    assert_eq!(parent_bal.available_usd_micros, 55_000);
}

#[test]
fn bind_admitted_grant_rejects_every_substitution_and_accepts_exact_chain() {
    let mut env = Stage2Env::new("bind-tamper");
    let (_, _, child_actor) = mint_three_level_chain(
        &mut env,
        budget(100_000, 50_000, 300_000, 50),
        budget(80_000, 20_000, 120_000, 20),
    );
    let action = file_action(
        &child_actor,
        "grant-child-a",
        "action-read-tamper",
        &env.target,
        budget(50_000, 1_000, 10_000, 2),
    );
    let authorizer = Arc::clone(&env.policy.authorizer);
    let policy = env.policy.binding.clone();
    env.store_mut()
        .with_transaction(|tx| {
            let admitted =
                grants::admit_grant_action(tx, &authorizer, &action, &policy, NOW_MS + 2_000)?;
            let base = context_from_admitted(
                &admitted,
                "opk-stage2-tamper-0001",
                default_source(),
                None,
                budget(50_000, 1_000, 10_000, 2),
                vec![],
            );
            let bound = bind_admitted_grant(base.clone(), &admitted).expect("empty grants binds");
            assert_eq!(bound.grants.len(), 3);
            let exact_again =
                bind_admitted_grant(bound.clone(), &admitted).expect("matching chain binds");
            assert_eq!(exact_again.grants, bound.grants);

            let mut cases: Vec<(&str, TrustedBudgetContext)> = Vec::new();
            let mut c = base.clone();
            c.owner_id = "other-owner".to_owned();
            cases.push(("owner_id", c));
            let mut c = base.clone();
            c.profile_id = "other-profile".to_owned();
            cases.push(("profile_id", c));
            let mut c = base.clone();
            c.action.grant_id = "grant-other".to_owned();
            cases.push(("grant_id", c));
            let mut c = base.clone();
            c.action.grant_version = 2;
            cases.push(("grant_version", c));
            let mut c = base.clone();
            c.action.action_id = "action-other".to_owned();
            cases.push(("action_id", c));
            let mut c = base.clone();
            c.action.action_sha256 = hex_char('f');
            cases.push(("action_sha256", c));
            let mut c = base.clone();
            c.action.target_digest = hex_char('f');
            cases.push(("target_digest", c));
            let mut c = base.clone();
            c.action.policy = format!("{}:{}", policy.generation + 1, policy.bundle_sha256);
            cases.push(("policy_generation", c));
            let mut c = base.clone();
            c.action.policy = format!("{}:{}", policy.generation, hex_char('f'));
            cases.push(("policy_digest", c));
            let mut c = base.clone();
            c.action.chain_sha256 = [0u8; 32];
            cases.push(("chain_zero", c));
            let mut c = base.clone();
            c.action.chain_sha256[0] ^= 0xff;
            cases.push(("chain_flipped", c));
            let mut c = base.clone();
            c.action.actor.task_id = "task-other".to_owned();
            cases.push(("actor_task", c));
            let mut c = base.clone();
            c.action.actor.session_id = "session-other".to_owned();
            cases.push(("actor_session", c));
            let mut c = base.clone();
            c.action.actor.executor_id = "executor-other".to_owned();
            cases.push(("actor_executor", c));
            let mut c = base.clone();
            c.action.actor.executor_version = "9.9.9".to_owned();
            cases.push(("actor_version", c));
            let mut c = base.clone();
            c.action.actor.artifact_sha256 = hex_char('f');
            cases.push(("actor_artifact", c));
            let mut c = bound.clone();
            c.grants[1].limit.max_usd_micros = 900_000;
            cases.push(("tampered_parent_limit", c));
            let mut c = bound.clone();
            c.grants[1].started_at_ms += 1;
            cases.push(("tampered_parent_start", c));
            let mut c = bound.clone();
            c.grants.remove(1);
            cases.push(("dropped_parent", c));
            let mut c = bound;
            c.grants.reverse();
            cases.push(("reordered_chain", c));
            let mut c = base;
            c.source.limit = budget(50_000, 1_000, 10_000, 2);
            cases.push(("source_narrower_than_root", c));

            for (label, tampered) in cases {
                assert!(
                    bind_admitted_grant(tampered, &admitted).is_err(),
                    "tampered {label} must be rejected"
                );
            }
            Ok(())
        })
        .expect("bind tampering suite completes");
}

#[test]
fn narrow_parent_limit_shared_counter_and_atomic_rollback_with_command() {
    let mut env = Stage2Env::new("narrow-parent");
    let (_, parent_actor, child_a) = mint_three_level_chain(
        &mut env,
        budget(100_000, 50_000, 300_000, 50),
        budget(80_000, 20_000, 120_000, 20),
    );
    let child_b = grant_actor("child-b", '4');
    let work = env.work_str();
    let authorizer = Arc::clone(&env.policy.authorizer);
    let policy = env.policy.binding.clone();
    env.store_mut()
        .with_transaction(|tx| {
            grants::mint_child_grant(
                tx,
                &authorizer,
                &parent_actor,
                &ChildGrantRequest {
                    parent_grant_id: "grant-parent".to_owned(),
                    parent_version: 1,
                    requested_grant_id: "grant-child-b".to_owned(),
                    recipient: child_b.clone(),
                    max_trust: TrustLevel::L1,
                    allowed_paths: vec![work],
                    budget: budget(80_000, 20_000, 120_000, 20),
                    expires_at_ms: Some(NOW_MS + 10 * 60_000),
                    constraints: file_constraints(false),
                },
                &policy,
                NOW_MS + 2_000,
            )?;
            Ok(())
        })
        .expect("mint sibling child-b");

    let action_a = file_action(
        &child_a,
        "grant-child-a",
        "action-a",
        &env.target,
        budget(60_000, 1_000, 10_000, 2),
    );
    env.store_mut()
        .with_transaction(|tx| {
            reserve_with_command_tx(
                tx,
                CommandReserve {
                    authorizer: &authorizer,
                    policy: &policy,
                    action: &action_a,
                    operation_key: "opk-stage2-sib-a-0001",
                    source: default_source(),
                    binding: None,
                    max_price: budget(60_000, 1_000, 10_000, 2),
                    now_ms: NOW_MS + 2_000,
                },
            )
        })
        .expect("child-a reserves 60_000");

    let action_b_over = file_action(
        &child_b,
        "grant-child-b",
        "action-b-over",
        &env.target,
        budget(50_000, 1_000, 10_000, 2),
    );
    assert!(env
        .store_mut()
        .with_transaction(|tx| {
            reserve_with_command_tx(
                tx,
                CommandReserve {
                    authorizer: &authorizer,
                    policy: &policy,
                    action: &action_b_over,
                    operation_key: "opk-stage2-sib-b-over",
                    source: default_source(),
                    binding: None,
                    max_price: budget(50_000, 1_000, 10_000, 2),
                    now_ms: NOW_MS + 2_100,
                },
            )
        })
        .is_err());

    let snap = atomic::snapshot_profile(env.store_mut()).expect("snapshot after rollback");
    assert_eq!(snap.receipts.len(), 1);
    assert_eq!(snap.outbox.len(), 1);
    assert_eq!(
        balance_of(&mut env, AccountKind::Source, "source-stage2"),
        Some(60_000)
    );
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-root"),
        Some(60_000)
    );
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-parent"),
        Some(60_000)
    );
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-child-b"),
        None
    );

    let action_b_exact = file_action(
        &child_b,
        "grant-child-b",
        "action-b-exact",
        &env.target,
        budget(40_000, 1_000, 10_000, 2),
    );
    env.store_mut()
        .with_transaction(|tx| {
            reserve_with_command_tx(
                tx,
                CommandReserve {
                    authorizer: &authorizer,
                    policy: &policy,
                    action: &action_b_exact,
                    operation_key: "opk-stage2-sib-b-0001",
                    source: default_source(),
                    binding: None,
                    max_price: budget(40_000, 1_000, 10_000, 2),
                    now_ms: NOW_MS + 2_200,
                },
            )
        })
        .expect("child-b reserves exact remaining 40_000");
    assert_eq!(
        balance_of(&mut env, AccountKind::Grant, "grant-parent"),
        Some(100_000)
    );
}

#[test]
fn revoked_parent_blocks_new_reserve_and_leaves_no_command_artifacts() {
    let mut env = Stage2Env::new("revoked-chain");
    let (_, _, child_actor) = mint_three_level_chain(
        &mut env,
        budget(100_000, 50_000, 300_000, 50),
        budget(80_000, 20_000, 120_000, 20),
    );
    let authority = TrustedAuthority::bind(PROFILE_ID).unwrap();
    let policy = env.policy.binding.clone();
    let authorizer = Arc::clone(&env.policy.authorizer);
    env.store_mut()
        .with_transaction(|tx| {
            grants::revoke_grant(
                tx,
                &authority,
                &RevokeGrantRequest {
                    grant_id: "grant-parent".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "STAGE2_REVOKE_TEST".to_owned(),
                },
                &policy,
                NOW_MS + 2_100,
            )
        })
        .expect("revoke parent");

    let action = file_action(
        &child_actor,
        "grant-child-a",
        "action-after-revoke",
        &env.target,
        budget(10_000, 1_000, 10_000, 2),
    );
    assert!(env
        .store_mut()
        .with_transaction(|tx| {
            reserve_with_command_tx(
                tx,
                CommandReserve {
                    authorizer: &authorizer,
                    policy: &policy,
                    action: &action,
                    operation_key: "opk-stage2-revoked-01",
                    source: default_source(),
                    binding: None,
                    max_price: budget(10_000, 1_000, 10_000, 2),
                    now_ms: NOW_MS + 2_200,
                },
            )
        })
        .is_err());
    let snap = atomic::snapshot_profile(env.store_mut()).expect("snapshot after revoke");
    assert!(snap.receipts.is_empty());
    assert!(snap.outbox.is_empty());
    assert_eq!(
        balance_of(&mut env, AccountKind::Source, "source-stage2"),
        None
    );
}

#[test]
fn domain_admission_preserves_binding_usage_excluding_self_and_check_coverage() {
    let mut env = Stage2Env::new("domain-binding");
    let actor = grant_actor("domain-agent", '5');
    let work = env.work_str();
    let authority = TrustedAuthority::bind(PROFILE_ID).unwrap();
    let policy = env.policy.binding.clone();
    let authorizer = Arc::clone(&env.policy.authorizer);
    env.store_mut()
        .with_transaction(|tx| {
            grants::mint_root_grant(
                tx,
                &authorizer,
                &authority,
                &RootGrantRequest {
                    grant_id: "grant-domain".to_owned(),
                    binding: actor.clone(),
                    max_trust: TrustLevel::L3,
                    allowed_paths: vec![work],
                    budget: budget(1_000_000, 200_000, 600_000, 100),
                    expires_at_ms: Some(NOW_MS + 30 * 60_000),
                    constraints: external_constraints(),
                },
                &policy,
                NOW_MS,
            )?;
            Ok(())
        })
        .expect("mint domain root grant");

    let domain_record = DomainBindingRecord {
        binding: DomainTrustBinding {
            binding_id: "binding-shop-1".to_owned(),
            origin: "https://shop.example.com".to_owned(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            allowed_classes: vec![DataSensitivityClass::SecretCredential],
            allowed_methods: vec!["POST".to_owned()],
            path_prefixes: vec!["/checkout".to_owned()],
            max_budget: Some(budget(100_000, 10_000, 60_000, 10)),
            approved_by: "owner-secui".to_owned(),
            verified_at_ms: NOW_MS - 10_000,
            expires_at_ms: Some(NOW_MS + HOUR_MS),
            policy_sha256: Some(policy.bundle_sha256.clone()),
            revoked: false,
        },
        cumulative_spent: budget(0, 0, 0, 0),
        owner_user_id: OWNER_ID.to_owned(),
        profile_id: PROFILE_ID.to_owned(),
    };
    let dispatch = DomainDispatchFacts {
        target_origin: "https://shop.example.com".to_owned(),
        method: "POST".to_owned(),
        path: "/checkout/pay".to_owned(),
        sensitivity_class: DataSensitivityClass::SecretCredential,
        policy_sha256: policy.bundle_sha256.clone(),
        request_budget: budget(60_000, 1_000, 10_000, 2),
        peer_scope: PeerTrustScope::OwnerLocalOnly,
    };
    let action = TrustedActionRequest {
        binding: actor,
        membership_revision: 1,
        grant_id: "grant-domain".to_owned(),
        grant_version: 1,
        action_id: "domain-send-1".to_owned(),
        action_class: ActionClass::ExternalWrite,
        required_trust: TrustLevel::L3,
        target_resource: "https://shop.example.com/checkout/pay".to_owned(),
        trusted_target_path: None,
        trusted_worktree_root: None,
        file_intent: None,
        egress_zone: EgressZone::AllowlistedExternal,
        taint_level: TaintLevel::CleanUserIntent,
        web_tainted: false,
        sensitivity_class: Some(DataSensitivityClass::SecretCredential),
        target_origin: Some("https://shop.example.com".to_owned()),
        vault_refs: vec![],
        is_owner_local: true,
        peer_id: None,
        requested_budget: Some(dispatch.request_budget),
        action_sha256: hex_char('b'),
    };
    let trusted_binding = TrustedBinding {
        binding_id: "binding-shop-1".to_owned(),
        binding_version: 1,
        limit: budget(100_000, 10_000, 60_000, 10),
        verified_at_ms: NOW_MS - 10_000,
        expires_at_ms: Some(NOW_MS + HOUR_MS),
        revoked: false,
    };
    let op_key = "opk-stage2-domain-0001";
    env.store_mut()
        .with_transaction(|tx| {
            let admitted = grants::admit_grant_action_with_domain(
                tx,
                &authorizer,
                &action,
                &policy,
                NOW_MS + 1_000,
                Some((&domain_record, &dispatch)),
            )?;
            let bound = bind_admitted_grant(
                context_from_admitted(
                    &admitted,
                    op_key,
                    default_source(),
                    Some(trusted_binding),
                    dispatch.request_budget,
                    vec![],
                ),
                &admitted,
            )?;
            expect_reserved(reserve_budget(
                tx,
                &ReserveBudgetRequest {
                    context: bound.clone(),
                    now_ms: NOW_MS + 1_000,
                },
            )?);
            let self_usage =
                binding_usage_excluding_self(tx, &lookup_for(op_key), "binding-shop-1")?;
            assert_eq!(self_usage, BudgetUsage::default());
            let other_usage = binding_usage_excluding_self(
                tx,
                &lookup_for("opk-stage2-domain-other"),
                "binding-shop-1",
            )?;
            assert_eq!(other_usage.usd_micros, 60_000);
            let coverage = check_coverage(
                tx,
                &MarkPossibleSendRequest {
                    context: bound,
                    now_ms: NOW_MS + 1_000,
                },
            )?;
            assert_eq!(coverage.state, ReservationState::Reserved);
            assert_eq!(
                coverage.binding_usage_excluding_self,
                Some(BudgetUsage::default())
            );
            assert_eq!(coverage.binding_deadline_ms, Some(NOW_MS + 50_000));
            Ok(())
        })
        .expect("domain bind, reserve, and preflight succeed");
}

#[test]
fn overflow_is_rejected_without_partial_reserve() {
    let mut env = Stage2Env::new("overflow");
    let (_, _, child_actor) = mint_three_level_chain(
        &mut env,
        budget(100_000, 50_000, 300_000, 50),
        budget(80_000, 20_000, 120_000, 20),
    );
    let overflow = model::cumulative_fits(
        BudgetUsage {
            usd_micros: u64::MAX - 5,
            tokens: 0,
            wall_time_ms: 0,
            steps: 0,
        },
        BudgetUsage::default(),
        BudgetUsage {
            usd_micros: 10,
            tokens: 0,
            wall_time_ms: 0,
            steps: 0,
        },
        BudgetUsage {
            usd_micros: u64::MAX,
            tokens: 0,
            wall_time_ms: 0,
            steps: 0,
        },
    );
    assert!(overflow.is_err());

    let action = file_action(
        &child_actor,
        "grant-child-a",
        "action-overflow",
        &env.target,
        budget(1_000, 100, 10_000, 1),
    );
    let authorizer = Arc::clone(&env.policy.authorizer);
    let policy = env.policy.binding.clone();
    assert!(env
        .store_mut()
        .with_transaction(|tx| {
            let admitted =
                grants::admit_grant_action(tx, &authorizer, &action, &policy, NOW_MS + 2_000)?;
            let unsafe_price = budget(MAX_SAFE_JS_INT + 1, 100, 10_000, 1);
            bind_admitted_grant(
                context_from_admitted(
                    &admitted,
                    "opk-stage2-overflow-1",
                    default_source(),
                    None,
                    unsafe_price,
                    vec![],
                ),
                &admitted,
            )
        })
        .is_err());
    assert_eq!(
        balance_of(&mut env, AccountKind::Source, "source-stage2"),
        None
    );
}

fn expect_reserved(outcome: ReserveOutcome) {
    assert!(matches!(outcome, ReserveOutcome::Reserved(_)));
}
