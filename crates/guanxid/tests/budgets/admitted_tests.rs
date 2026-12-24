//! Public-boundary integration examples pairing real `#104` grant admission, `#102` single-writer
//! `ProfileWriter`, and `#105` `bind_admitted_grant` (without weakening `#104`'s sealed digest).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxid::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    CedarAuthorizer, FileAccessIntent, InMemoryAuditSink, PolicyStore, SecretKey,
};
use guanxid::storage::budgets::{
    account_balance, bind_admitted_grant, ensure_budget_schema, AccountKind, BudgetAccountRef,
    TrustedActorBinding, TrustedAdmittedAction, TrustedBudgetContext, TrustedSource, TrustedTariff,
};
use guanxid::storage::grants::{
    self, AdmittedGrant, ChildGrantRequest, GrantConstraints, PolicyBinding, RevocationKind,
    RevokeGrantRequest, RootGrantRequest, TrustedActionRequest, TrustedAuthority,
};
use guanxid::storage::{
    AdmissionGate, CoalescePolicy, OpenMode, OperationKey, OrderingKey, ProfileId, ProfileResolver,
    ProfileStorage, ProfileTxHandler, ProfileWriter, ResolvedProfile, SourceId, StorageConfig,
    StorageError, StorageKey, StorageTx, SubmitOutcome, WorkClass, WorkSpec, WriterCommand,
    WriterConfig,
};

const NOW_MS: u64 = 1_766_500_000_000;
const HOUR_MS: u64 = 3_600_000;
const ISSUER: &str = "budgets-it-issuer";
const KEY_ID: &str = "budgets-it-key";
const OWNER_ID: &str = "user-it";
const PROFILE_ID: &str = "profile-budgets-it";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("gx-budgets-it-{}-{seq}-{tag}", std::process::id()));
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
            key: StorageKey::from_raw_bytes([0x6d; 32])?,
        })
    }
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

fn actor(recipient: &str, ch: char) -> grants::TrustedActorBinding {
    grants::TrustedActorBinding {
        owner_user_id: OWNER_ID.to_owned(),
        profile_id: PROFILE_ID.to_owned(),
        project_id: Some("project-it".to_owned()),
        session_id: "session-it".to_owned(),
        task_id: "task-it".to_owned(),
        node_id: "node-it".to_owned(),
        area_id: "area-it".to_owned(),
        recipient_id: recipient.to_owned(),
        executor_id: format!("executor-{recipient}"),
        executor_version: "1.0.0".to_owned(),
        artifact_sha256: hex_char(ch),
    }
}

fn constraints(can_delegate: bool) -> GrantConstraints {
    GrantConstraints {
        allowed_actions: vec![ActionClass::ReadOnly],
        allowed_egress: vec![EgressZone::ZeroEgress],
        inherited_taint: TaintLevel::CleanUserIntent,
        owner_local_only: true,
        allow_sensitive_transfer: false,
        can_delegate,
    }
}

fn policy_fixture() -> (Arc<CedarAuthorizer>, PolicyBinding) {
    let secret = SecretKey::new(b"synthetic-budgets-it-key-32byte!".to_vec()).unwrap();
    let store = Arc::new(PolicyStore::new_in_memory());
    let candidate = standard_policy_bundle_candidate(
        "budgets-it-v1",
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
    (authorizer, binding)
}

fn forged_context_from_admitted(
    admitted: &AdmittedGrant,
    chain_sha256: [u8; 32],
) -> TrustedBudgetContext {
    let who = admitted.binding();
    let policy = admitted.policy();
    TrustedBudgetContext {
        owner_id: who.owner_user_id.clone(),
        profile_id: who.profile_id.clone(),
        authority_revision: 1,
        method: "tool.call".to_owned(),
        operation_key: "opk-it-forged-0001".to_owned(),
        params_schema_version: 1,
        canonical_payload_sha256: hex_char('c'),
        action: TrustedAdmittedAction {
            grant_id: admitted.grant_id().to_owned(),
            grant_version: admitted.grant_version(),
            action_id: admitted.action_id().to_owned(),
            action_sha256: admitted.action_sha256().to_owned(),
            target_digest: admitted.target_digest().to_owned(),
            policy: format!("{}:{}", policy.generation, policy.bundle_sha256),
            chain_sha256,
            actor: TrustedActorBinding {
                owner_user_id: who.owner_user_id.clone(),
                profile_id: who.profile_id.clone(),
                task_id: who.task_id.clone(),
                session_id: who.session_id.clone(),
                executor_id: who.executor_id.clone(),
                executor_version: who.executor_version.clone(),
                artifact_sha256: who.artifact_sha256.clone(),
            },
        },
        source: TrustedSource {
            source_id: "source-it".to_owned(),
            limit: budget(1_000_000, 200_000, 600_000, 100),
            started_at_ms: NOW_MS,
            expires_at_ms: Some(NOW_MS + 30 * 60_000),
        },
        grants: vec![],
        binding: None,
        tariff: TrustedTariff {
            tariff_id: "tariff-it".to_owned(),
            tariff_version: 1,
            max_price: budget(50_000, 1_000, 10_000, 2),
        },
        revoked: false,
    }
}

struct AdmitAndBindCmd {
    action: TrustedActionRequest,
    forged_chain_sha256: [u8; 32],
    now_ms: u64,
}

impl WriterCommand for AdmitAndBindCmd {
    fn payload_bytes(&self) -> usize {
        self.action.action_id.len()
    }
}

struct AdmitAndBindHandler {
    authorizer: Arc<CedarAuthorizer>,
    policy: PolicyBinding,
}

impl ProfileTxHandler for AdmitAndBindHandler {
    type Command = AdmitAndBindCmd;
    type Output = ();

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: Self::Command,
    ) -> Result<Self::Output, StorageError> {
        ensure_budget_schema(tx, PROFILE_ID)?;
        let admitted = grants::admit_grant_action(
            tx,
            &self.authorizer,
            &cmd.action,
            &self.policy,
            cmd.now_ms,
        )?;
        let _bound = bind_admitted_grant(
            forged_context_from_admitted(&admitted, cmd.forged_chain_sha256),
            &admitted,
        )?;
        Ok(())
    }
}

#[test]
fn single_writer_rejects_forged_chain_digest_and_revoked_parent_against_real_admission() {
    let tmp = TempDir::new("admit-it");
    let work = tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let target = work.join("target.txt");
    fs::write(&target, b"synthetic-it-data").unwrap();
    let work = fs::canonicalize(&work).unwrap();
    let target = fs::canonicalize(&target).unwrap();
    let work_str = work.to_string_lossy().into_owned();

    let (authorizer, policy) = policy_fixture();
    let resolver = StaticResolver {
        path: tmp.db_path(),
    };
    let profile_id = ProfileId::new(PROFILE_ID).unwrap();
    let mut store = ProfileStorage::open(
        &resolver,
        profile_id.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create SQLCipher profile");

    let root_actor = actor("root", '1');
    let child_actor = actor("child", '2');
    let authority = TrustedAuthority::bind(PROFILE_ID).unwrap();
    store
        .with_transaction(|tx| {
            grants::mint_root_grant(
                tx,
                &authorizer,
                &authority,
                &RootGrantRequest {
                    grant_id: "grant-it-root".to_owned(),
                    binding: root_actor.clone(),
                    max_trust: TrustLevel::L3,
                    allowed_paths: vec![work_str.clone()],
                    budget: budget(1_000_000, 200_000, 600_000, 100),
                    expires_at_ms: Some(NOW_MS + 30 * 60_000),
                    constraints: constraints(true),
                },
                &policy,
                NOW_MS,
            )?;
            grants::mint_child_grant(
                tx,
                &authorizer,
                &root_actor,
                &ChildGrantRequest {
                    parent_grant_id: "grant-it-root".to_owned(),
                    parent_version: 1,
                    requested_grant_id: "grant-it-child".to_owned(),
                    recipient: child_actor.clone(),
                    max_trust: TrustLevel::L1,
                    allowed_paths: vec![work_str],
                    budget: budget(80_000, 20_000, 120_000, 20),
                    expires_at_ms: Some(NOW_MS + 10 * 60_000),
                    constraints: constraints(false),
                },
                &policy,
                NOW_MS + 1_000,
            )?;
            Ok(())
        })
        .expect("mint real #104 chain");

    let action = TrustedActionRequest {
        binding: child_actor,
        membership_revision: 1,
        grant_id: "grant-it-child".to_owned(),
        grant_version: 1,
        action_id: "action-it-read".to_owned(),
        action_class: ActionClass::ReadOnly,
        required_trust: TrustLevel::L0,
        target_resource: target.to_string_lossy().into_owned(),
        trusted_target_path: Some(target),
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
        requested_budget: Some(budget(50_000, 1_000, 10_000, 2)),
        action_sha256: hex_char('a'),
    };

    let handler = AdmitAndBindHandler {
        authorizer: Arc::clone(&authorizer),
        policy: policy.clone(),
    };
    let writer = ProfileWriter::spawn(
        store,
        handler,
        AdmissionGate::new(),
        WriterConfig::default(),
    )
    .expect("spawn single ProfileWriter");
    let handle = writer.handle();
    for (label, forged_digest, key_str) in [
        ("zero_digest", [0u8; 32], "opk-it-zero-digest-01"),
        ("fake_digest", [0x41; 32], "opk-it-fake-digest-01"),
    ] {
        let cmd = AdmitAndBindCmd {
            action: action.clone(),
            forged_chain_sha256: forged_digest,
            now_ms: NOW_MS + 2_000,
        };
        let spec = WorkSpec {
            profile_id: profile_id.clone(),
            source_id: SourceId::trusted_core("budget-it").unwrap(),
            work_class: WorkClass::NewCommand,
            operation_key: OperationKey::new(key_str).unwrap(),
            ordering_key: Some(OrderingKey::new("budget-it-order").unwrap()),
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let permit = handle
            .try_reserve(spec, cmd.payload_bytes())
            .expect("permit");
        let outcome = handle.submit_reserved(permit, cmd).expect("submit").wait();
        assert!(
            matches!(outcome, SubmitOutcome::RolledBackBeforeCommit { .. }),
            "{label} must roll back through ProfileWriter"
        );
    }
    writer.shutdown_drain().expect("drain writer");

    let mut reopened = ProfileStorage::open(
        &resolver,
        profile_id,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen after forged attempts");
    reopened
        .with_transaction(|tx| {
            grants::revoke_grant(
                tx,
                &authority,
                &RevokeGrantRequest {
                    grant_id: "grant-it-root".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "IT_REVOKE_ROOT".to_owned(),
                },
                &policy,
                NOW_MS + 3_000,
            )?;
            let err = grants::admit_grant_action(tx, &authorizer, &action, &policy, NOW_MS + 3_000)
                .err()
                .expect("revoked root must block admission");
            assert!(err.to_string().contains("GRANT_REVOKED"));
            ensure_budget_schema(tx, PROFILE_ID)?;
            assert!(account_balance(
                tx,
                PROFILE_ID,
                &BudgetAccountRef {
                    kind: AccountKind::Source,
                    account_id: "source-it".to_owned(),
                },
            )?
            .is_none());
            Ok(())
        })
        .expect("verify rollback and revocation");
    reopened.close().expect("close reopened storage");
}
