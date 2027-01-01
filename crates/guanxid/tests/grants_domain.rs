//! Integration tests for the `#104` stage-1 grant domain core on real temporary SQLCipher.
//! Shared transaction/journal/receipt/Outbox (`#102`), aggregate budget reserve (`#105`), and
//! final pre-effect recheck (`#106`) are intentionally not claimed by these tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::DataSensitivityClass;
use guanxid::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    CedarAuthorizer, FileAccessIntent, InMemoryAuditSink, PolicyStore, RevocationTarget, SecretKey,
};
use guanxid::storage::grants::{
    admit_grant_action, ensure_grant_schema, load_grant_audit_event, mint_child_grant,
    mint_root_grant, revoke_grant, AdmittedGrant, ChildGrantRequest, GrantConstraints,
    PolicyBinding, RevocationKind, RevokeGrantRequest, RootGrantRequest, TrustedActionRequest,
    TrustedActorBinding, TrustedAuthority,
};
use guanxid::storage::{
    OpenMode, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile, StorageConfig,
    StorageError, StorageKey,
};

const NOW_MS: u64 = 1_766_500_000_000;
const HOUR_MS: u64 = 3_600_000;
const TEST_ISSUER: &str = "grants-synthetic-issuer";
const TEST_KEY_ID: &str = "grants-synthetic-key";
const PROFILE_ID: &str = "profile-grants-test";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static PROFILE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn serialize_profile_test() -> MutexGuard<'static, ()> {
    PROFILE_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("gx-grants-{}-{seq}-{tag}", std::process::id()));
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
        panic!("exhausted temp directory attempts");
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
    key: [u8; 31],
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        let mut raw = [0u8; 32];
        raw[..31].copy_from_slice(&self.key);
        raw[31] = 0x51;
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes(raw)?,
        })
    }
}

fn open_storage(dir: &TempDir, mode: OpenMode) -> ProfileStorage {
    let resolver = StaticResolver {
        path: dir.db_path(),
        key: [0x37; 31],
    };
    ProfileStorage::open(
        &resolver,
        ProfileId::new(PROFILE_ID).unwrap(),
        mode,
        StorageConfig::default(),
    )
    .expect("open synthetic SQLCipher profile")
}

struct TestPolicy {
    store: Arc<PolicyStore>,
    authorizer: Arc<CedarAuthorizer>,
    binding: PolicyBinding,
}

impl TestPolicy {
    fn new() -> Self {
        let secret = SecretKey::new(b"synthetic-grants-test-key-32-bytes".to_vec()).unwrap();
        let store = Arc::new(PolicyStore::new_in_memory());
        let candidate = standard_policy_bundle_candidate(
            "grants-v1",
            1,
            TEST_ISSUER,
            TEST_KEY_ID,
            &secret,
            NOW_MS - 1_000,
            NOW_MS + HOUR_MS,
        );
        let config =
            standard_trusted_policy_config(TEST_ISSUER, TEST_KEY_ID, secret, NOW_MS, 24 * HOUR_MS);
        let validated = stage_and_validate(&config, candidate).expect("valid standard bundle");
        let generation = store
            .publish(validated, NOW_MS)
            .expect("publish generation");
        let binding = PolicyBinding {
            generation: generation.generation,
            bundle_sha256: generation.bundle_sha256.clone(),
        };
        let authorizer = Arc::new(CedarAuthorizer::new(
            Arc::clone(&store),
            Arc::new(InMemoryAuditSink::new(64)),
        ));
        Self {
            store,
            authorizer,
            binding,
        }
    }

    fn publish_next_on_same_store(&self) -> PolicyBinding {
        let secret = SecretKey::new(b"synthetic-grants-test-key-32-bytes".to_vec()).unwrap();
        let candidate = standard_policy_bundle_candidate(
            "grants-v2",
            2,
            TEST_ISSUER,
            TEST_KEY_ID,
            &secret,
            NOW_MS - 1_000,
            NOW_MS + HOUR_MS,
        );
        let config =
            standard_trusted_policy_config(TEST_ISSUER, TEST_KEY_ID, secret, NOW_MS, 24 * HOUR_MS);
        let validated = stage_and_validate(&config, candidate).expect("valid next bundle");
        let generation = self
            .store
            .publish(validated, NOW_MS)
            .expect("publish next generation on same store");
        PolicyBinding {
            generation: generation.generation,
            bundle_sha256: generation.bundle_sha256.clone(),
        }
    }

    fn revoke_policy_grant(&self, grant_id: &str) {
        self.store
            .revoke(RevocationTarget::Grant(grant_id.to_owned()))
            .expect("revoke grant in policy store");
    }

    fn publish_next(&self) -> PolicyBinding {
        let secret = SecretKey::new(b"synthetic-grants-test-key-32-bytes".to_vec()).unwrap();
        let store = Arc::new(PolicyStore::new_in_memory());
        let candidate = standard_policy_bundle_candidate(
            "grants-v2",
            2,
            TEST_ISSUER,
            TEST_KEY_ID,
            &secret,
            NOW_MS - 1_000,
            NOW_MS + HOUR_MS,
        );
        let config =
            standard_trusted_policy_config(TEST_ISSUER, TEST_KEY_ID, secret, NOW_MS, 24 * HOUR_MS);
        let validated = stage_and_validate(&config, candidate).expect("valid next bundle");
        let generation = store.publish(validated, NOW_MS).expect("publish next");
        PolicyBinding {
            generation: generation.generation,
            bundle_sha256: generation.bundle_sha256.clone(),
        }
    }
}

fn artifact_hex(byte: u8) -> String {
    let ch = char::from(b'a' + (byte % 6));
    std::iter::repeat_n(ch, 64).collect()
}

fn binding(recipient: &str, artifact_byte: u8) -> TrustedActorBinding {
    TrustedActorBinding {
        owner_user_id: "user-synthetic".to_owned(),
        profile_id: PROFILE_ID.to_owned(),
        project_id: Some("project-synthetic".to_owned()),
        session_id: "session-main".to_owned(),
        task_id: "task-main".to_owned(),
        node_id: "node-local".to_owned(),
        area_id: "area-workspace".to_owned(),
        recipient_id: recipient.to_owned(),
        executor_id: format!("executor-{recipient}"),
        executor_version: "1.0.0".to_owned(),
        artifact_sha256: artifact_hex(artifact_byte),
    }
}

fn authority() -> TrustedAuthority {
    TrustedAuthority::bind(PROFILE_ID).unwrap()
}

fn parent_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: 1_000_000,
        max_tokens: 200_000,
        max_wall_time_ms: 600_000,
        max_steps: 100,
    }
}

fn child_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: 500_000,
        max_tokens: 100_000,
        max_wall_time_ms: 300_000,
        max_steps: 50,
    }
}

fn all_actions() -> Vec<ActionClass> {
    vec![
        ActionClass::ReadOnly,
        ActionClass::DraftLocal,
        ActionClass::ReversibleWorktree,
        ActionClass::BrowserInput,
        ActionClass::ExternalWrite,
        ActionClass::CriticalBiometric,
    ]
}

fn all_egress() -> Vec<EgressZone> {
    vec![
        EgressZone::ZeroEgress,
        EgressZone::LocalOnly,
        EgressZone::AllowlistedExternal,
        EgressZone::PublicWeb,
    ]
}

fn constraints() -> GrantConstraints {
    GrantConstraints {
        allowed_actions: all_actions(),
        allowed_egress: all_egress(),
        inherited_taint: TaintLevel::CleanUserIntent,
        owner_local_only: true,
        allow_sensitive_transfer: false,
        can_delegate: true,
    }
}

fn root_request(
    grant_id: &str,
    who: &TrustedActorBinding,
    paths: &[String],
    max_trust: TrustLevel,
    expires_at_ms: Option<u64>,
    constraints: GrantConstraints,
) -> RootGrantRequest {
    RootGrantRequest {
        grant_id: grant_id.to_owned(),
        binding: who.clone(),
        max_trust,
        allowed_paths: paths.to_vec(),
        budget: parent_budget(),
        expires_at_ms,
        constraints,
    }
}

fn child_request(
    parent_grant_id: &str,
    child_id: &str,
    recipient: &TrustedActorBinding,
    paths: &[String],
    max_trust: TrustLevel,
    expires_at_ms: Option<u64>,
    constraints: GrantConstraints,
) -> ChildGrantRequest {
    ChildGrantRequest {
        parent_grant_id: parent_grant_id.to_owned(),
        parent_version: 1,
        requested_grant_id: child_id.to_owned(),
        recipient: recipient.clone(),
        max_trust,
        allowed_paths: paths.to_vec(),
        budget: child_budget(),
        expires_at_ms,
        constraints,
    }
}

fn read_action(who: &TrustedActorBinding, grant_id: &str, target: &Path) -> TrustedActionRequest {
    TrustedActionRequest {
        binding: who.clone(),
        membership_revision: 1,
        grant_id: grant_id.to_owned(),
        grant_version: 1,
        action_id: "synthetic-read".to_owned(),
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
        requested_budget: Some(child_budget()),
        action_sha256: "a".repeat(64),
    }
}

fn expect_err<T>(result: Result<T, StorageError>, needle: &str) {
    match result {
        Ok(_) => panic!("expected error containing {needle}, got Ok"),
        Err(err) => {
            let text = err.to_string();
            assert!(text.contains(needle), "expected {needle}, got {text}");
        }
    }
}

struct GrantFixture {
    _tmp: TempDir,
    work: PathBuf,
    b_dir: PathBuf,
    c_dir: PathBuf,
    d_dir: PathBuf,
    c_file: PathBuf,
    d_file: PathBuf,
}

fn make_fixture(tag: &str) -> GrantFixture {
    let tmp = TempDir::new(tag);
    let work = tmp.path().join("work");
    let b_dir = work.join("b");
    let c_dir = b_dir.join("c");
    let d_dir = work.join("d");
    fs::create_dir_all(&c_dir).unwrap();
    fs::create_dir_all(&d_dir).unwrap();
    let c_file = c_dir.join("c-target.txt");
    let d_file = d_dir.join("d-target.txt");
    fs::write(&c_file, b"c-synthetic-data").unwrap();
    fs::write(&d_file, b"d-synthetic-data").unwrap();
    let work = fs::canonicalize(&work).unwrap();
    let b_dir = fs::canonicalize(&b_dir).unwrap();
    let c_dir = fs::canonicalize(&c_dir).unwrap();
    let d_dir = fs::canonicalize(&d_dir).unwrap();
    let c_file = fs::canonicalize(&c_file).unwrap();
    let d_file = fs::canonicalize(&d_file).unwrap();
    GrantFixture {
        _tmp: tmp,
        work,
        b_dir,
        c_dir,
        d_dir,
        c_file,
        d_file,
    }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn mint_a_b_c_d(
    tx: &mut guanxid::storage::StorageTx<'_>,
    fixture: &GrantFixture,
    policy: &TestPolicy,
    now_ms: u64,
) {
    let a = binding("agent-a", 1);
    let b = binding("agent-b", 2);
    let c = binding("agent-c", 3);
    let d = binding("agent-d", 4);
    let auth = authority();
    mint_root_grant(
        tx,
        &policy.authorizer,
        &auth,
        &root_request(
            "grant-a",
            &a,
            &[path_string(&fixture.work)],
            TrustLevel::L3,
            Some(NOW_MS + 20 * 60_000),
            constraints(),
        ),
        &policy.binding,
        now_ms,
    )
    .unwrap();
    mint_child_grant(
        tx,
        &policy.authorizer,
        &a,
        &child_request(
            "grant-a",
            "grant-b",
            &b,
            &[path_string(&fixture.b_dir)],
            TrustLevel::L2,
            Some(NOW_MS + 15 * 60_000),
            constraints(),
        ),
        &policy.binding,
        now_ms,
    )
    .unwrap();
    mint_child_grant(
        tx,
        &policy.authorizer,
        &b,
        &child_request(
            "grant-b",
            "grant-c",
            &c,
            &[path_string(&fixture.c_dir)],
            TrustLevel::L1,
            Some(NOW_MS + 10 * 60_000),
            constraints(),
        ),
        &policy.binding,
        now_ms,
    )
    .unwrap();
    mint_child_grant(
        tx,
        &policy.authorizer,
        &a,
        &child_request(
            "grant-a",
            "grant-d",
            &d,
            &[path_string(&fixture.d_dir)],
            TrustLevel::L2,
            Some(NOW_MS + 10 * 60_000),
            constraints(),
        ),
        &policy.binding,
        now_ms,
    )
    .unwrap();
}

fn admit_and_read(
    store: &mut ProfileStorage,
    policy: &TestPolicy,
    action: &TrustedActionRequest,
    now_ms: u64,
) -> AdmittedGrant {
    let mut admitted = store
        .with_transaction(|tx| {
            admit_grant_action(tx, &policy.authorizer, action, &policy.binding, now_ms)
        })
        .expect("admission must succeed");
    let target = admitted
        .take_verified_target()
        .expect("file admission must carry sealed target");
    let bytes = target.read_all().expect("read sealed target");
    assert!(!bytes.is_empty());
    assert!(admitted.take_verified_target().is_none());
    admitted
}

#[test]
fn revoke_mid_chain_after_restart_denies_c_and_preserves_sibling_d() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("revoke-before-admit");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();
    store.close().unwrap();

    let mut reopened = open_storage(&fixture._tmp, OpenMode::OpenExisting);
    reopened
        .with_transaction(|tx| {
            let revoked = revoke_grant(
                tx,
                &authority(),
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "OWNER_REVOKED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            assert!(!revoked.already_revoked);
            let revoke_audit_seq = revoked.audit_seq.expect("revocation audit event");
            let revoke_event = load_grant_audit_event(tx, &authority(), revoke_audit_seq)?;
            assert_eq!(revoke_event.event_kind, "revoke");
            assert_eq!(revoke_event.reason_code, "OWNER_REVOKED");
            assert_eq!(revoke_event.grant_id, "grant-b");
            Ok(())
        })
        .unwrap();

    let c_action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
    let c_res = reopened.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &c_action,
            &policy.binding,
            NOW_MS + 2_000,
        )
    });
    expect_err(c_res, "GRANT_REVOKED");

    let d_action = read_action(&binding("agent-d", 4), "grant-d", &fixture.d_file);
    let admitted = admit_and_read(&mut reopened, &policy, &d_action, NOW_MS + 2_000);
    assert_eq!(admitted.grant_id(), "grant-d");
    reopened.close().unwrap();
}

#[test]
fn admit_before_revoke_stays_recorded_and_new_c_operation_is_denied() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("admit-before-revoke");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();

    let c_action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
    let admitted = admit_and_read(&mut store, &policy, &c_action, NOW_MS + 500);
    let initial_audit_seq = admitted.audit_seq();
    assert_eq!(admitted.grant_id(), "grant-c");
    store.close().unwrap();

    let mut reopened = open_storage(&fixture._tmp, OpenMode::OpenExisting);
    reopened
        .with_transaction(|tx| {
            let cancelled = revoke_grant(
                tx,
                &authority(),
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Cancelled,
                    reason_code: "OWNER_CANCELLED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            let cancel_audit_seq = cancelled.audit_seq.expect("cancellation audit event");
            let cancel_event = load_grant_audit_event(tx, &authority(), cancel_audit_seq)?;
            assert_eq!(cancel_event.event_kind, "cancel");
            assert_eq!(cancel_event.reason_code, "OWNER_CANCELLED");
            Ok(())
        })
        .unwrap();

    let old_audit = reopened
        .with_transaction(|tx| load_grant_audit_event(tx, &authority(), initial_audit_seq))
        .unwrap();
    assert_eq!(old_audit.event_kind, "admit");
    assert_eq!(old_audit.decision, "allow");
    assert_eq!(old_audit.grant_id, "grant-c");

    let new_c_action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
    let c_again = reopened.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &new_c_action,
            &policy.binding,
            NOW_MS + 2_000,
        )
    });
    expect_err(c_again, "GRANT_REVOKED");

    let d_action = read_action(&binding("agent-d", 4), "grant-d", &fixture.d_file);
    let d_admitted = admit_and_read(&mut reopened, &policy, &d_action, NOW_MS + 2_000);
    assert_eq!(d_admitted.grant_id(), "grant-d");

    let c_admit_count: i64 = reopened
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grant_audit
                 WHERE grant_id = 'grant-c' AND event_kind = 'admit'",
                &[],
            )?;
            row.get_i64(0)
        })
        .unwrap();
    assert_eq!(c_admit_count, 1);
    reopened.close().unwrap();
}

#[test]
fn mint_subgrant_enforces_all_trust_pairs_budget_ttl_and_root_scope() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("mint-attenuation");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            let a = binding("agent-a", 1);
            let auth = authority();
            let levels = [
                TrustLevel::L0,
                TrustLevel::L1,
                TrustLevel::L2,
                TrustLevel::L3,
                TrustLevel::L4,
            ];
            for (parent_idx, parent_level) in levels.iter().enumerate() {
                let root_id = format!("root-level-{parent_idx}");
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &auth,
                    &root_request(
                        &root_id,
                        &a,
                        &[path_string(&fixture.work)],
                        *parent_level,
                        Some(NOW_MS + 30 * 60_000),
                        constraints(),
                    ),
                    &policy.binding,
                    NOW_MS,
                )?;
                for (child_idx, child_level) in levels.iter().enumerate() {
                    let child_id = format!("child-{parent_idx}-{child_idx}");
                    let res = mint_child_grant(
                        tx,
                        &policy.authorizer,
                        &a,
                        &child_request(
                            &root_id,
                            &child_id,
                            &a,
                            &[path_string(&fixture.work)],
                            *child_level,
                            Some(NOW_MS + 20 * 60_000),
                            constraints(),
                        ),
                        &policy.binding,
                        NOW_MS,
                    );
                    if child_level <= parent_level {
                        assert!(res.is_ok(), "{parent_level:?}->{child_level:?} must allow");
                    } else {
                        expect_err(res, "GRANT_TRUST_ESCALATION");
                    }
                }
            }

            let root_id = "root-main";
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_request(
                    root_id,
                    &a,
                    &[path_string(&fixture.b_dir)],
                    TrustLevel::L3,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;

            for (field, budget) in [
                (
                    "usd",
                    BudgetEnvelope {
                        max_usd_micros: 1_000_001,
                        ..child_budget()
                    },
                ),
                (
                    "tokens",
                    BudgetEnvelope {
                        max_tokens: 200_001,
                        ..child_budget()
                    },
                ),
                (
                    "wall",
                    BudgetEnvelope {
                        max_wall_time_ms: 600_001,
                        ..child_budget()
                    },
                ),
                (
                    "steps",
                    BudgetEnvelope {
                        max_steps: 101,
                        ..child_budget()
                    },
                ),
            ] {
                let mut req = child_request(
                    root_id,
                    &format!("bad-budget-{field}"),
                    &a,
                    &[path_string(&fixture.c_dir)],
                    TrustLevel::L2,
                    Some(NOW_MS + 20 * 60_000),
                    constraints(),
                );
                req.budget = budget;
                expect_err(
                    mint_child_grant(tx, &policy.authorizer, &a, &req, &policy.binding, NOW_MS),
                    "GRANT_BUDGET_ESCALATION",
                );
            }

            let mut no_ttl = child_request(
                root_id,
                "bad-no-ttl",
                &a,
                &[path_string(&fixture.c_dir)],
                TrustLevel::L2,
                None,
                constraints(),
            );
            no_ttl.expires_at_ms = None;
            expect_err(
                mint_child_grant(tx, &policy.authorizer, &a, &no_ttl, &policy.binding, NOW_MS),
                "GRANT_TTL_ESCALATION",
            );
            no_ttl.requested_grant_id = "bad-later-ttl".to_owned();
            no_ttl.expires_at_ms = Some(NOW_MS + 31 * 60_000);
            expect_err(
                mint_child_grant(tx, &policy.authorizer, &a, &no_ttl, &policy.binding, NOW_MS),
                "GRANT_TTL_ESCALATION",
            );

            let mut root_slash = root_request(
                "bad-root-slash",
                &a,
                &["/".to_owned()],
                TrustLevel::L2,
                None,
                constraints(),
            );
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &auth,
                    &root_slash,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_INVALID_PATH",
            );
            root_slash.grant_id = "bad-root-slashes".to_owned();
            root_slash.allowed_paths = vec!["///".to_owned()];
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &auth,
                    &root_slash,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_INVALID_PATH",
            );

            let mut root_expired = root_request(
                "bad-root-expired",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS),
                constraints(),
            );
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &auth,
                    &root_expired,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_EXPIRED",
            );
            root_expired.expires_at_ms = None;
            root_expired.grant_id = "root-no-ttl".to_owned();
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_expired,
                &policy.binding,
                NOW_MS,
            )?;

            let mut expired_now = child_request(
                "root-no-ttl",
                "bad-expired-now",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L1,
                Some(NOW_MS),
                constraints(),
            );
            expired_now.expires_at_ms = Some(NOW_MS);
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &expired_now,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_EXPIRED",
            );

            let root_a_id = "root-path-a";
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_request(
                    root_a_id,
                    &a,
                    &["/work/a".to_owned()],
                    TrustLevel::L2,
                    None,
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            let inside = child_request(
                root_a_id,
                "child-path-inside",
                &a,
                &["/work/a/b".to_owned()],
                TrustLevel::L2,
                None,
                constraints(),
            );
            mint_child_grant(tx, &policy.authorizer, &a, &inside, &policy.binding, NOW_MS)?;
            let outside = child_request(
                root_a_id,
                "child-path-outside",
                &a,
                &["/work/ab".to_owned()],
                TrustLevel::L2,
                None,
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &outside,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_PATH_OUTSIDE_SCOPE",
            );
            let slash_child = child_request(
                root_a_id,
                "child-path-slash",
                &a,
                &["/".to_owned()],
                TrustLevel::L2,
                None,
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &slash_child,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_INVALID_PATH",
            );
            let unresolved_action = read_action(&a, root_a_id, &fixture.d_file);
            expect_err(
                admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &unresolved_action,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_ROOT_NOT_PINNED",
            );

            let root_empty_id = "root-empty-paths";
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_request(root_empty_id, &a, &[], TrustLevel::L2, None, constraints()),
                &policy.binding,
                NOW_MS,
            )?;
            let empty_child = child_request(
                root_empty_id,
                "child-empty-paths",
                &a,
                &[],
                TrustLevel::L2,
                None,
                constraints(),
            );
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &empty_child,
                &policy.binding,
                NOW_MS,
            )?;
            let empty_action = read_action(&a, root_empty_id, &fixture.d_file);
            expect_err(
                admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &empty_action,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_ROOT_NOT_PINNED",
            );
            let nonempty_child = child_request(
                root_empty_id,
                "child-nonempty-from-empty",
                &a,
                &["/work/a".to_owned()],
                TrustLevel::L2,
                None,
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &nonempty_child,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_PATH_OUTSIDE_SCOPE",
            );
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[test]
fn wrong_actor_recipient_session_node_executor_and_actual_action_caller_are_denied() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("binding");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let b = binding("agent-b", 2);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    let (b_audit_seq, a_audit_seq) = store
        .with_transaction(|tx| {
            let a_audit = mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L3,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            let mut bad_recipient = child_request(
                "grant-a",
                "bad-session",
                &b,
                &[path_string(&fixture.d_dir)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                constraints(),
            );
            bad_recipient.recipient.session_id = "session-neighbor".to_owned();
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &bad_recipient,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_TRUST_BOUNDARY_MISMATCH",
            );
            bad_recipient.requested_grant_id = "bad-node".to_owned();
            bad_recipient.recipient.session_id = "session-main".to_owned();
            bad_recipient.recipient.node_id = "node-foreign".to_owned();
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &bad_recipient,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_TRUST_BOUNDARY_MISMATCH",
            );
            let mut wrong_caller = a.clone();
            wrong_caller.recipient_id = "agent-not-parent".to_owned();
            let valid_req = child_request(
                "grant-a",
                "grant-b",
                &b,
                &[path_string(&fixture.d_dir)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &wrong_caller,
                    &valid_req,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_CALLER_NOT_BOUND_TO_PARENT",
            );
            let mut stale_parent = valid_req.clone();
            stale_parent.parent_version = 2;
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &stale_parent,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_PARENT_NOT_FOUND_OR_STALE_VERSION",
            );
            let b_audit = mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &valid_req,
                &policy.binding,
                NOW_MS,
            )?;
            Ok((b_audit.seq, a_audit.seq))
        })
        .unwrap();

    let base_action = read_action(&b, "grant-b", &fixture.d_file);
    let mutations: [fn(&mut TrustedActorBinding); 7] = [
        |x: &mut TrustedActorBinding| x.recipient_id = "agent-x".to_owned(),
        |x: &mut TrustedActorBinding| x.session_id = "session-neighbor".to_owned(),
        |x: &mut TrustedActorBinding| x.node_id = "node-other".to_owned(),
        |x: &mut TrustedActorBinding| x.task_id = "task-other".to_owned(),
        |x: &mut TrustedActorBinding| x.area_id = "area-other".to_owned(),
        |x: &mut TrustedActorBinding| x.executor_version = "1.0.1".to_owned(),
        |x: &mut TrustedActorBinding| x.artifact_sha256 = artifact_hex(9),
    ];
    for mutate in mutations {
        let mut action = base_action.clone();
        mutate(&mut action.binding);
        let res = store.with_transaction(|tx| {
            admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            )
        });
        expect_err(res, "GRANT_ACTOR_BINDING_MISMATCH");
    }
    let mut other_profile = base_action.clone();
    other_profile.binding.profile_id = "profile-neighbor".to_owned();
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &other_profile,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_PROFILE_MISMATCH");

    let admitted = admit_and_read(&mut store, &policy, &base_action, NOW_MS + 1_000);
    assert_eq!(admitted.grant_id(), "grant-b");
    assert_eq!(admitted.audit_seq(), b_audit_seq + 1);
    assert!(a_audit_seq < b_audit_seq);
    store.close().unwrap();
}

#[test]
fn constraints_inherit_strictest_taint_owner_local_sensitive_and_closure() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("constraints");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let b = binding("agent-b", 2);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            let auth = authority();
            let root_constraints = GrantConstraints {
                allowed_actions: vec![
                    ActionClass::ReadOnly,
                    ActionClass::DraftLocal,
                    ActionClass::ReversibleWorktree,
                    ActionClass::ExternalWrite,
                ],
                allowed_egress: all_egress(),
                inherited_taint: TaintLevel::CleanUserIntent,
                owner_local_only: true,
                allow_sensitive_transfer: false,
                can_delegate: true,
            };
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L3,
                    Some(NOW_MS + 30 * 60_000),
                    root_constraints.clone(),
                ),
                &policy.binding,
                NOW_MS,
            )?;

            let mut lower_taint = child_request(
                "grant-a",
                "bad-taint-lower",
                &b,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                GrantConstraints {
                    inherited_taint: TaintLevel::UntrustedWeb,
                    ..root_constraints.clone()
                },
            );
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &lower_taint,
                &policy.binding,
                NOW_MS,
            )?;
            lower_taint.requested_grant_id = "bad-taint-clean".to_owned();
            lower_taint.parent_grant_id = "bad-taint-lower".to_owned();
            lower_taint.constraints.inherited_taint = TaintLevel::CleanUserIntent;
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &b,
                    &lower_taint,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_TAINT_ESCALATION",
            );

            let mut bad_local = child_request(
                "grant-a",
                "bad-local",
                &b,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                GrantConstraints {
                    owner_local_only: false,
                    ..root_constraints.clone()
                },
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &bad_local,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_OWNER_LOCAL_ESCALATION",
            );
            bad_local.requested_grant_id = "bad-sensitive".to_owned();
            bad_local.constraints = GrantConstraints {
                allow_sensitive_transfer: true,
                ..root_constraints.clone()
            };
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &bad_local,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_SENSITIVE_TRANSFER_ESCALATION",
            );
            bad_local.requested_grant_id = "bad-action".to_owned();
            bad_local.constraints = root_constraints.clone();
            bad_local
                .constraints
                .allowed_actions
                .push(ActionClass::BrowserInput);
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &bad_local,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_ACTION_ESCALATION",
            );
            bad_local.requested_grant_id = "bad-egress".to_owned();
            bad_local.constraints = root_constraints.clone();
            bad_local
                .constraints
                .allowed_egress
                .push(EgressZone::SecretVault);
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &bad_local,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_EGRESS_ESCALATION",
            );

            let child_constraints = GrantConstraints {
                allowed_actions: vec![
                    ActionClass::ReadOnly,
                    ActionClass::DraftLocal,
                    ActionClass::ReversibleWorktree,
                    ActionClass::ExternalWrite,
                ],
                allowed_egress: all_egress(),
                inherited_taint: TaintLevel::UntrustedWeb,
                owner_local_only: true,
                allow_sensitive_transfer: false,
                can_delegate: false,
            };
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &child_request(
                    "grant-a",
                    "grant-tainted",
                    &b,
                    &[path_string(&fixture.work)],
                    TrustLevel::L3,
                    Some(NOW_MS + 20 * 60_000),
                    child_constraints,
                ),
                &policy.binding,
                NOW_MS,
            )?;
            let no_delegate = child_request(
                "grant-tainted",
                "grandchild-denied",
                &b,
                &[path_string(&fixture.work)],
                TrustLevel::L1,
                Some(NOW_MS + 10 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &b,
                    &no_delegate,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_DELEGATION_NOT_ALLOWED",
            );
            Ok(())
        })
        .unwrap();

    // Read-only at L0 is still allowed under inherited UntrustedWeb + zero egress.
    let read = read_action(&b, "grant-tainted", &fixture.d_file);
    let admitted = admit_and_read(&mut store, &policy, &read, NOW_MS + 1_000);
    assert_eq!(admitted.effective_taint(), TaintLevel::UntrustedWeb);

    // OwnerLocalOnly cannot be bypassed by a non-local trusted fact.
    let mut non_local = read.clone();
    non_local.is_owner_local = false;
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &non_local,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_OWNER_LOCAL_ONLY");

    // OwnerLocalOnly also rejects a peer-scoped trusted fact even when is_owner_local is true.
    let count_tainted_admits = |store: &mut ProfileStorage| -> i64 {
        store
            .with_transaction(|tx| {
                let row = tx.query_row(
                    "SELECT COUNT(*) FROM guanxi_grant_audit
                     WHERE grant_id = 'grant-tainted' AND event_kind = 'admit'",
                    &[],
                )?;
                row.get_i64(0)
            })
            .unwrap()
    };
    let admits_before = count_tainted_admits(&mut store);
    let mut with_peer = read.clone();
    with_peer.peer_id = Some("guest-peer".to_owned());
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &with_peer,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_OWNER_LOCAL_ONLY");
    assert_eq!(count_tainted_admits(&mut store), admits_before);

    // Sensitive transfer (BankCard) is blocked by the inherited data constraint.
    let mut bank_card = read.clone();
    bank_card.sensitivity_class = Some(DataSensitivityClass::BankCard);
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &bank_card,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_SENSITIVE_TRANSFER_DENIED");

    // Inherited UntrustedWeb blocks non-zero egress and L3 trust in Cedar (clean baseline allows LocalOnly).
    let mut clean_local = read_action(&a, "grant-a", &fixture.d_file);
    clean_local.egress_zone = EgressZone::LocalOnly;
    let clean_admitted = admit_and_read(&mut store, &policy, &clean_local, NOW_MS + 1_000);
    assert_eq!(
        clean_admitted.effective_taint(),
        TaintLevel::CleanUserIntent
    );
    assert_eq!(clean_admitted.egress_zone(), EgressZone::LocalOnly);

    let mut inherited_local = read.clone();
    inherited_local.egress_zone = EgressZone::LocalOnly;
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &inherited_local,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "CEDAR_EXPLICIT_FORBID");

    let mut inherited_l3 = read;
    inherited_l3.required_trust = TrustLevel::L3;
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &inherited_l3,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "CEDAR_EXPLICIT_FORBID");

    // Legacy web_tainted/clean_user_intent stays active via PolicyRequestContext::effective_taint().
    let mut legacy_web_zero = read_action(&a, "grant-a", &fixture.d_file);
    legacy_web_zero.web_tainted = true;
    legacy_web_zero.taint_level = TaintLevel::CleanUserIntent;
    let legacy_admitted = admit_and_read(&mut store, &policy, &legacy_web_zero, NOW_MS + 1_000);
    assert_eq!(legacy_admitted.effective_taint(), TaintLevel::UntrustedWeb);

    let mut legacy_web_local = legacy_web_zero;
    legacy_web_local.egress_zone = EgressZone::LocalOnly;
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &legacy_web_local,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "CEDAR_EXPLICIT_FORBID");

    // Local adapter without a domain pair always rejects ExternalWrite before Cedar.
    let external = TrustedActionRequest {
        binding: b.clone(),
        membership_revision: 1,
        grant_id: "grant-tainted".to_owned(),
        grant_version: 1,
        action_id: "synthetic-external".to_owned(),
        action_class: ActionClass::ExternalWrite,
        required_trust: TrustLevel::L3,
        target_resource: "https://synthetic.example/upload".to_owned(),
        trusted_target_path: None,
        trusted_worktree_root: None,
        file_intent: None,
        egress_zone: EgressZone::AllowlistedExternal,
        taint_level: TaintLevel::CleanUserIntent,
        web_tainted: false,
        sensitivity_class: None,
        target_origin: None,
        vault_refs: vec![],
        is_owner_local: true,
        peer_id: None,
        requested_budget: Some(child_budget()),
        action_sha256: "b".repeat(64),
    };
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &external,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_DOMAIN_BINDING_REQUIRED");
    store.close().unwrap();
}

#[test]
fn duplicate_issue_and_revocation_do_not_revive_or_reissue() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("duplicates");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    let b_audit_seq = store
        .with_transaction(|tx| {
            let auth = authority();
            let root = root_request(
                "grant-a",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L3,
                Some(NOW_MS + 30 * 60_000),
                constraints(),
            );
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root,
                &policy.binding,
                NOW_MS,
            )?;
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &auth,
                    &root,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_ID_ALREADY_EXISTS",
            );
            let child = child_request(
                "grant-a",
                "grant-b",
                &a,
                &[path_string(&fixture.d_dir)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                constraints(),
            );
            let event =
                mint_child_grant(tx, &policy.authorizer, &a, &child, &policy.binding, NOW_MS)?;
            let first = revoke_grant(
                tx,
                &auth,
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "OWNER_REVOKED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 100,
            )?;
            assert!(!first.already_revoked);
            let second = revoke_grant(
                tx,
                &auth,
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "OWNER_REVOKED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 200,
            )?;
            assert!(second.already_revoked);
            assert!(second.audit_seq.is_none());
            assert_eq!(second.kind, RevocationKind::Revoked);
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &child,
                    &policy.binding,
                    NOW_MS + 300,
                ),
                "GRANT_ID_ALREADY_EXISTS",
            );
            let reopen_child = child_request(
                "grant-a",
                "grant-b",
                &a,
                &[path_string(&fixture.d_dir)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &reopen_child,
                    &policy.binding,
                    NOW_MS + 300,
                ),
                "GRANT_ID_ALREADY_EXISTS",
            );
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &auth,
                    &root,
                    &policy.binding,
                    NOW_MS + 300,
                ),
                "GRANT_ID_ALREADY_EXISTS",
            );
            Ok(event.seq)
        })
        .unwrap();

    let action = read_action(&a, "grant-b", &fixture.d_file);
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &action,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_REVOKED");

    let revoke_count: i64 = store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grant_revocations WHERE grant_id = 'grant-b'",
                &[],
            )?;
            row.get_i64(0)
        })
        .unwrap();
    assert_eq!(revoke_count, 1);
    let audit = store
        .with_transaction(|tx| load_grant_audit_event(tx, &authority(), b_audit_seq))
        .unwrap();
    assert_eq!(audit.event_kind, "mint_subgrant");
    store.close().unwrap();
}

#[test]
fn chain_cycle_missing_parent_row_corruption_and_stale_generation_fail_closed() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("chain-corruption");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();

    let c = binding("agent-c", 3);
    let action = read_action(&c, "grant-c", &fixture.c_file);
    store
        .with_transaction(|tx| {
            // Parent presence/id/version are covered by `record_sha256`, so any direct SQL
            // re-link/removal is rejected as registry corruption before chain traversal.
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants SET parent_grant_id = 'grant-c', parent_version = 1
                 WHERE profile_id = ?1 AND grant_id = 'grant-a' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let res = admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            );
            expect_err(res, "GRANT_REGISTRY_CORRUPT");

            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants SET parent_grant_id = NULL, parent_version = NULL
                 WHERE profile_id = ?1 AND grant_id = 'grant-a' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants SET parent_grant_id = 'missing-ancestor', parent_version = 1
                 WHERE profile_id = ?1 AND grant_id = 'grant-b' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let res = admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            );
            expect_err(res, "GRANT_REGISTRY_CORRUPT");

            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants SET parent_grant_id = 'grant-a', parent_version = 1
                 WHERE profile_id = ?1 AND grant_id = 'grant-b' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants SET max_trust = 4
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let res = admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            );
            expect_err(res, "GRANT_REGISTRY_CORRUPT");

            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants SET max_trust = 1
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            Ok(())
        })
        .unwrap();

    let mut stale_action = action.clone();
    stale_action.grant_version = 2;
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &stale_action,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_NOT_FOUND_OR_STALE_VERSION");

    let next_generation = policy.publish_next();
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &action,
            &next_generation,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_STALE_POLICY_OR_GENERATION");

    let admitted = admit_and_read(&mut store, &policy, &action, NOW_MS + 1_000);
    assert_eq!(admitted.grant_id(), "grant-c");
    store.close().unwrap();
}

#[test]
fn expired_grant_ttl_denies_after_restart_without_sleep() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("expiry");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let b = binding("agent-b", 2);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(NOW_MS + 2_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &child_request(
                    "grant-a",
                    "grant-b",
                    &b,
                    &[path_string(&fixture.d_dir)],
                    TrustLevel::L1,
                    Some(NOW_MS + 1_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            Ok(())
        })
        .unwrap();
    store.close().unwrap();

    let mut reopened = open_storage(&fixture._tmp, OpenMode::OpenExisting);
    let action = read_action(&b, "grant-b", &fixture.d_file);
    let res = reopened.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &action,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(res, "GRANT_EXPIRED");
    reopened.close().unwrap();
}

#[test]
fn failed_transaction_rolls_back_all_partial_grant_state() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("rollback");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    let failed: Result<(), StorageError> = store.with_transaction(|tx| {
        mint_root_grant(
            tx,
            &policy.authorizer,
            &authority(),
            &root_request(
                "grant-a",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 30 * 60_000),
                constraints(),
            ),
            &policy.binding,
            NOW_MS,
        )?;
        let bad = child_request(
            "grant-a",
            "grant-bad",
            &a,
            &["/".to_owned()],
            TrustLevel::L1,
            Some(NOW_MS + 20 * 60_000),
            constraints(),
        );
        mint_child_grant(tx, &policy.authorizer, &a, &bad, &policy.binding, NOW_MS)?;
        Ok(())
    });
    assert!(failed.is_err());

    let failed_manual: Result<(), StorageError> = store.with_transaction(|tx| {
        mint_root_grant(
            tx,
            &policy.authorizer,
            &authority(),
            &root_request(
                "grant-manual",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 30 * 60_000),
                constraints(),
            ),
            &policy.binding,
            NOW_MS,
        )?;
        Err(StorageError::TransactionFailed(
            "FORCED_ROLLBACK".to_owned(),
        ))
    });
    assert!(failed_manual.is_err());

    store
        .with_transaction(|tx| {
            ensure_grant_schema(tx)?;
            let grants = tx.query_row("SELECT COUNT(*) FROM guanxi_grants", &[])?;
            let audit = tx.query_row("SELECT COUNT(*) FROM guanxi_grant_audit", &[])?;
            assert_eq!(grants.get_i64(0)?, 0);
            assert_eq!(audit.get_i64(0)?, 0);
            Ok(())
        })
        .unwrap();

    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[test]
fn admission_checks_real_path_and_rejects_outside_or_symlink_target() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("real-path");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.b_dir)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            Ok(())
        })
        .unwrap();

    let outside = read_action(&a, "grant-a", &fixture.d_file);
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &outside,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    assert!(res.is_err(), "path outside grant scope must be denied");

    let inside = read_action(&a, "grant-a", &fixture.c_file);
    let admitted = admit_and_read(&mut store, &policy, &inside, NOW_MS + 1_000);
    assert_eq!(admitted.grant_id(), "grant-a");

    #[cfg(unix)]
    {
        let link = fixture.c_dir.join("symlink-target.txt");
        std::os::unix::fs::symlink(&fixture.d_file, &link).unwrap();
        let link_action = read_action(&a, "grant-a", &link);
        let res = store.with_transaction(|tx| {
            admit_grant_action(
                tx,
                &policy.authorizer,
                &link_action,
                &policy.binding,
                NOW_MS + 2_000,
            )
        });
        assert!(res.is_err(), "symlink target must be rejected");
    }
    store.close().unwrap();
}

#[test]
fn audit_is_sanitized_and_survives_restart_for_shared_journal_handoff() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("audit");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let b = binding("agent-b-canary", 2);
    let canary_target = fixture.c_dir.join("CANARY_PATH_MARKER.txt");
    fs::write(&canary_target, b"synthetic").unwrap();
    let canary_target = fs::canonicalize(&canary_target).unwrap();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    let admit_seq = store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L3,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &child_request(
                    "grant-a",
                    "grant-b",
                    &b,
                    &[path_string(&fixture.c_dir)],
                    TrustLevel::L2,
                    Some(NOW_MS + 20 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            let mut action = read_action(&b, "grant-b", &canary_target);
            action.action_id = "action-canary".to_owned();
            let mut admitted = admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            let target = admitted.take_verified_target().unwrap();
            assert_eq!(target.read_all().unwrap(), b"synthetic");
            let seq = admitted.audit_seq();
            let event = load_grant_audit_event(tx, &authority(), seq)?;
            assert_eq!(event.event_kind, "admit");
            assert_eq!(event.decision, "allow");
            assert_eq!(event.grant_id, "grant-b");
            let debug = format!("{event:?}");
            assert!(!debug.contains("agent-b-canary"));
            assert!(!debug.contains("CANARY_PATH_MARKER"));
            assert!(!debug.contains("action-canary"));
            assert_lower_hex(&event.actor_digest);
            assert_lower_hex(&event.recipient_digest);
            assert_lower_hex(&event.action_digest);
            Ok(seq)
        })
        .unwrap();
    store.close().unwrap();

    let mut reopened = open_storage(&fixture._tmp, OpenMode::OpenExisting);
    let event = reopened
        .with_transaction(|tx| load_grant_audit_event(tx, &authority(), admit_seq))
        .unwrap();
    assert_eq!(event.seq, admit_seq);
    let debug = format!("{event:?}");
    assert!(!debug.contains("CANARY_PATH_MARKER"));
    assert!(!debug.contains("agent-b-canary"));
    reopened.close().unwrap();
}

#[test]
fn parent_relink_from_b_to_a_does_not_bypass_revoked_ancestor() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("relink");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            revoke_grant(
                tx,
                &authority(),
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "OWNER_REVOKED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 100,
            )?;
            let c_row_before = tx.query_row(
                "SELECT parent_grant_id FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            assert!(matches!(
                c_row_before.get(0),
                Some(guanxid::storage::SqlValue::Text(value)) if value == "grant-b"
            ));
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants
                 SET parent_grant_id = 'grant-a', parent_version = 1
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let c_row_relinked = tx.query_row(
                "SELECT parent_grant_id FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            assert!(matches!(
                c_row_relinked.get(0),
                Some(guanxid::storage::SqlValue::Text(value)) if value == "grant-a"
            ));
            let action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
            let res = admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            );
            expect_err(res, "GRANT_REGISTRY_CORRUPT");
            // Admission re-installs the append-only trigger via `ensure_grant_schema`; the test
            // must re-simulate tampering before the second UPDATE on row C.
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants
                 SET parent_grant_id = NULL, parent_version = NULL
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let c_row_orphaned = tx.query_row(
                "SELECT parent_grant_id FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            assert!(matches!(
                c_row_orphaned.get(0),
                Some(guanxid::storage::SqlValue::Null)
            ));
            let res = admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                NOW_MS + 1_000,
            );
            expect_err(res, "GRANT_REGISTRY_CORRUPT");
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[test]
fn revoked_ancestor_blocks_child_mint_after_restart() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("revoked-mint");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();
    store.close().unwrap();

    let mut reopened = open_storage(&fixture._tmp, OpenMode::OpenExisting);
    reopened
        .with_transaction(|tx| {
            revoke_grant(
                tx,
                &authority(),
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "OWNER_REVOKED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            Ok(())
        })
        .unwrap();
    reopened.close().unwrap();

    let mut restarted = open_storage(&fixture._tmp, OpenMode::OpenExisting);
    restarted
        .with_transaction(|tx| {
            let b_child = child_request(
                "grant-b",
                "grant-b-after-revoke",
                &binding("agent-e", 5),
                &[path_string(&fixture.c_dir)],
                TrustLevel::L1,
                Some(NOW_MS + 5 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &binding("agent-b", 2),
                    &b_child,
                    &policy.binding,
                    NOW_MS + 2_000,
                ),
                "GRANT_REVOKED",
            );
            let c_child = child_request(
                "grant-c",
                "grant-c-after-revoke",
                &binding("agent-f", 6),
                &[path_string(&fixture.c_file)],
                TrustLevel::L1,
                Some(NOW_MS + 5 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &binding("agent-c", 3),
                    &c_child,
                    &policy.binding,
                    NOW_MS + 2_000,
                ),
                "GRANT_REVOKED",
            );
            let new_grants = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants
                 WHERE grant_id IN ('grant-b-after-revoke', 'grant-c-after-revoke')",
                &[],
            )?;
            let new_audit = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grant_audit
                 WHERE grant_id IN ('grant-b-after-revoke', 'grant-c-after-revoke')",
                &[],
            )?;
            assert_eq!(new_grants.get_i64(0)?, 0);
            assert_eq!(new_audit.get_i64(0)?, 0);
            Ok(())
        })
        .unwrap();
    restarted.close().unwrap();
}

#[test]
fn rollback_between_grant_write_and_audit_preserves_previous_state() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("rollback-audit");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            ensure_grant_schema(tx)?;
            Ok(())
        })
        .unwrap();
    let failed: Result<(), StorageError> = store.with_transaction(|tx| {
        tx.execute(
            "CREATE TRIGGER synthetic_fail_audit BEFORE INSERT ON guanxi_grant_audit
             BEGIN SELECT RAISE(ABORT, 'SYNTHETIC_AUDIT_FAIL'); END",
            &[],
        )?;
        mint_root_grant(
            tx,
            &policy.authorizer,
            &authority(),
            &root_request(
                "grant-rolled-back",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 30 * 60_000),
                constraints(),
            ),
            &policy.binding,
            NOW_MS,
        )?;
        Ok(())
    });
    assert!(failed.is_err());
    store
        .with_transaction(|tx| {
            ensure_grant_schema(tx)?;
            let grants = tx.query_row("SELECT COUNT(*) FROM guanxi_grants", &[])?;
            let audit = tx.query_row("SELECT COUNT(*) FROM guanxi_grant_audit", &[])?;
            assert_eq!(grants.get_i64(0)?, 0);
            assert_eq!(audit.get_i64(0)?, 0);
            Ok(())
        })
        .unwrap();
    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-rolled-back",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[cfg(unix)]
#[test]
fn root_symlink_swap_and_directory_replacement_deny_chain_admission() {
    let _guard = serialize_profile_test();
    let tmp = TempDir::new("root-swap");
    let work = tmp.path().join("work");
    let root_a = work.join("a");
    let root_b = work.join("b");
    fs::create_dir_all(root_a.join("sub")).unwrap();
    fs::create_dir_all(root_b.join("sub")).unwrap();
    fs::write(root_a.join("sub").join("target.txt"), b"synthetic-a").unwrap();
    fs::write(
        root_b.join("sub").join("target.txt"),
        b"synthetic-b-foreign",
    )
    .unwrap();
    let work = fs::canonicalize(&work).unwrap();
    let root_a = fs::canonicalize(&root_a).unwrap();
    let root_b = fs::canonicalize(&root_b).unwrap();
    let link_root = work.join("link");
    std::os::unix::fs::symlink(&root_a, &link_root).unwrap();

    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let b = binding("agent-b", 2);
    let c = binding("agent-c", 3);
    let mut store = open_storage(&tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            let auth = authority();
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&link_root)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &child_request(
                    "grant-a",
                    "grant-b",
                    &b,
                    &[path_string(&link_root.join("sub"))],
                    TrustLevel::L1,
                    Some(NOW_MS + 20 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            mint_root_grant(
                tx,
                &policy.authorizer,
                &auth,
                &root_request(
                    "grant-c",
                    &c,
                    &[path_string(&root_a)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            Ok(())
        })
        .unwrap();

    let b_action = read_action(&b, "grant-b", &link_root.join("sub").join("target.txt"));
    let admitted_b = admit_and_read(&mut store, &policy, &b_action, NOW_MS + 1_000);
    assert_eq!(admitted_b.grant_id(), "grant-b");
    let c_action = read_action(&c, "grant-c", &root_a.join("sub").join("target.txt"));
    let admitted_c = admit_and_read(&mut store, &policy, &c_action, NOW_MS + 1_000);
    assert_eq!(admitted_c.grant_id(), "grant-c");

    fs::remove_file(&link_root).unwrap();
    std::os::unix::fs::symlink(&root_b, &link_root).unwrap();
    let swapped_b = read_action(&b, "grant-b", &link_root.join("sub").join("target.txt"));
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &swapped_b,
            &policy.binding,
            NOW_MS + 2_000,
        )
    });
    assert!(
        res.is_err(),
        "swapped root symlink must not grant access to the foreign root"
    );

    let renamed_a = work.join("a-old");
    fs::rename(&root_a, &renamed_a).unwrap();
    std::os::unix::fs::symlink(&root_b, &root_a).unwrap();
    let replaced_c = read_action(&c, "grant-c", &root_a.join("sub").join("target.txt"));
    let res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &replaced_c,
            &policy.binding,
            NOW_MS + 3_000,
        )
    });
    assert!(
        res.is_err(),
        "replaced real directory root must not grant access through a symlink"
    );
    store.close().unwrap();
}

#[test]
fn policy_binding_must_match_active_generation_and_hash_on_same_store() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("active-policy");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();
    let c_action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
    let next_binding = policy.publish_next_on_same_store();
    assert!(next_binding.generation > policy.binding.generation);

    let old_res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &c_action,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(old_res, "GRANT_STALE_POLICY_OR_GENERATION");
    let new_res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &c_action,
            &next_binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(new_res, "GRANT_STALE_POLICY_OR_GENERATION");
    let wrong_hash = PolicyBinding {
        generation: next_binding.generation,
        bundle_sha256: "f".repeat(64),
    };
    let hash_res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &c_action,
            &wrong_hash,
            NOW_MS + 1_000,
        )
    });
    expect_err(hash_res, "GRANT_STALE_POLICY_OR_GENERATION");

    let a = binding("agent-a", 1);
    store
        .with_transaction(|tx| {
            let stale_root = root_request(
                "grant-stale-v1",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                constraints(),
            );
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &authority(),
                    &stale_root,
                    &policy.binding,
                    NOW_MS + 1_000,
                ),
                "GRANT_STALE_POLICY_OR_GENERATION",
            );
            let stale_child = child_request(
                "grant-a",
                "grant-stale-child",
                &binding("agent-b", 2),
                &[path_string(&fixture.b_dir)],
                TrustLevel::L2,
                Some(NOW_MS + 10 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &stale_child,
                    &policy.binding,
                    NOW_MS + 1_000,
                ),
                "GRANT_STALE_POLICY_OR_GENERATION",
            );
            let stale_hash_root = root_request(
                "grant-stale-hash",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 20 * 60_000),
                constraints(),
            );
            expect_err(
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &authority(),
                    &stale_hash_root,
                    &wrong_hash,
                    NOW_MS + 1_000,
                ),
                "GRANT_STALE_POLICY_OR_GENERATION",
            );
            Ok(())
        })
        .unwrap();
    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-active-v2",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(NOW_MS + 20 * 60_000),
                    constraints(),
                ),
                &next_binding,
                NOW_MS + 1_000,
            )?;
            Ok(())
        })
        .unwrap();
    let action = read_action(&a, "grant-active-v2", &fixture.d_file);
    let mut admitted = store
        .with_transaction(|tx| {
            admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &next_binding,
                NOW_MS + 2_000,
            )
        })
        .expect("grant minted under active generation must admit");
    let target = admitted
        .take_verified_target()
        .expect("file admission must carry sealed target");
    assert!(!target.read_all().unwrap().is_empty());
    store.close().unwrap();
}

#[test]
fn cedar_policy_store_ancestor_revocation_denies_descendant_but_not_sibling() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("cedar-revoke");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();
    policy.revoke_policy_grant("grant-b");

    let c_action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
    let c_res = store.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &policy.authorizer,
            &c_action,
            &policy.binding,
            NOW_MS + 1_000,
        )
    });
    expect_err(c_res, "GRANT_REVOKED");

    let d_action = read_action(&binding("agent-d", 4), "grant-d", &fixture.d_file);
    let admitted = admit_and_read(&mut store, &policy, &d_action, NOW_MS + 1_000);
    assert_eq!(admitted.grant_id(), "grant-d");
    store.close().unwrap();
}

#[test]
fn policy_store_ancestor_revocation_blocks_child_mint_from_descendant_not_sibling() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("cedar-revoke-mint");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();
    policy.revoke_policy_grant("grant-b");

    store
        .with_transaction(|tx| {
            let c_child = child_request(
                "grant-c",
                "grant-c-child",
                &binding("agent-e", 5),
                &[path_string(&fixture.c_file)],
                TrustLevel::L0,
                Some(NOW_MS + 5 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &binding("agent-c", 3),
                    &c_child,
                    &policy.binding,
                    NOW_MS + 1_000,
                ),
                "GRANT_REVOKED",
            );
            let c_children = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants WHERE grant_id = 'grant-c-child'",
                &[],
            )?;
            let c_audit = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grant_audit WHERE grant_id = 'grant-c-child'",
                &[],
            )?;
            assert_eq!(c_children.get_i64(0)?, 0);
            assert_eq!(c_audit.get_i64(0)?, 0);

            let d_child = child_request(
                "grant-d",
                "grant-d-child",
                &binding("agent-e", 5),
                &[path_string(&fixture.d_file)],
                TrustLevel::L1,
                Some(NOW_MS + 5 * 60_000),
                constraints(),
            );
            mint_child_grant(
                tx,
                &policy.authorizer,
                &binding("agent-d", 4),
                &d_child,
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            let d_children = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants WHERE grant_id = 'grant-d-child'",
                &[],
            )?;
            assert_eq!(d_children.get_i64(0)?, 1);
            Ok(())
        })
        .unwrap();

    let d_action = read_action(&binding("agent-d", 4), "grant-d", &fixture.d_file);
    let admitted = admit_and_read(&mut store, &policy, &d_action, NOW_MS + 1_500);
    assert_eq!(admitted.grant_id(), "grant-d");
    store.close().unwrap();
}

#[test]
fn missing_ancestor_row_fails_closed_for_admission_and_child_mint() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("missing-ancestor");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_a_b_c_d(tx, &fixture, &policy, NOW_MS);
            Ok(())
        })
        .unwrap();

    let c_action = read_action(&binding("agent-c", 3), "grant-c", &fixture.c_file);
    store
        .with_transaction(|tx| {
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_delete",
                &[],
            )?;
            tx.execute(
                "DELETE FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'grant-b' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let c_row = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'grant-c' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            assert_eq!(c_row.get_i64(0)?, 1);
            expect_err(
                admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &c_action,
                    &policy.binding,
                    NOW_MS + 1_000,
                ),
                "GRANT_ANCESTOR_MISSING",
            );
            let c_child = child_request(
                "grant-c",
                "grant-after-missing",
                &binding("agent-e", 5),
                &[path_string(&fixture.c_file)],
                TrustLevel::L0,
                Some(NOW_MS + 5 * 60_000),
                constraints(),
            );
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &binding("agent-c", 3),
                    &c_child,
                    &policy.binding,
                    NOW_MS + 1_000,
                ),
                "GRANT_ANCESTOR_MISSING",
            );
            let child_rows = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants WHERE grant_id = 'grant-after-missing'",
                &[],
            )?;
            assert_eq!(child_rows.get_i64(0)?, 0);
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[test]
fn real_chain_cycle_with_valid_row_digests_is_rejected() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("real-cycle");
    let policy = TestPolicy::new();
    let x = binding("agent-x", 1);
    let y = binding("agent-y", 2);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            let expiry = Some(NOW_MS + 30 * 60_000);
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "cycle-x",
                    &x,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    expiry,
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "cycle-y",
                    &y,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    expiry,
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            let pins_json = {
                let row = tx.query_row(
                    "SELECT allowed_root_pins_json FROM guanxi_grants
                     WHERE profile_id = ?1 AND grant_id = 'cycle-x' AND version = 1",
                    &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
                )?;
                match row.get(0) {
                    Some(guanxid::storage::SqlValue::Text(value)) => value.clone(),
                    _ => panic!("missing synthetic root pins"),
                }
            };
            let paths_json = serde_json::to_string(&[path_string(&fixture.work)]).unwrap();
            let actions_json = serde_json::to_string(&all_actions()).unwrap();
            let egress_json = serde_json::to_string(&all_egress()).unwrap();
            let expires = format!("some:{}", NOW_MS + 30 * 60_000);
            let x_digest = synthetic_root_row_digest(
                &x,
                "cycle-x",
                "cycle-y",
                &paths_json,
                &actions_json,
                &egress_json,
                &pins_json,
                &policy.binding,
                &expires,
            );
            let y_digest = synthetic_root_row_digest(
                &y,
                "cycle-y",
                "cycle-x",
                &paths_json,
                &actions_json,
                &egress_json,
                &pins_json,
                &policy.binding,
                &expires,
            );
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants
                 SET parent_grant_id = 'cycle-y', parent_version = 1, record_sha256 = ?1
                 WHERE profile_id = ?2 AND grant_id = 'cycle-x' AND version = 1",
                &[
                    guanxid::storage::SqlValue::Text(x_digest),
                    guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned()),
                ],
            )?;
            tx.execute(
                "UPDATE guanxi_grants
                 SET parent_grant_id = 'cycle-x', parent_version = 1, record_sha256 = ?1
                 WHERE profile_id = ?2 AND grant_id = 'cycle-y' AND version = 1",
                &[
                    guanxid::storage::SqlValue::Text(y_digest),
                    guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned()),
                ],
            )?;
            let x_parent = tx.query_row(
                "SELECT parent_grant_id FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'cycle-x' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            let y_parent = tx.query_row(
                "SELECT parent_grant_id FROM guanxi_grants
                 WHERE profile_id = ?1 AND grant_id = 'cycle-y' AND version = 1",
                &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
            )?;
            assert!(matches!(
                x_parent.get(0),
                Some(guanxid::storage::SqlValue::Text(value)) if value == "cycle-y"
            ));
            assert!(matches!(
                y_parent.get(0),
                Some(guanxid::storage::SqlValue::Text(value)) if value == "cycle-x"
            ));
            let action = read_action(&x, "cycle-x", &fixture.d_file);
            expect_err(
                admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &action,
                    &policy.binding,
                    NOW_MS + 1_000,
                ),
                "GRANT_CHAIN_CYCLE",
            );
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[test]
fn clock_rollback_before_issued_at_denies_admit_and_child_mint() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("before-issued");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let b = binding("agent-b", 2);
    let issued_at = NOW_MS + 60_000;
    let expires_at = NOW_MS + 61_000;
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-a",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(expires_at),
                    constraints(),
                ),
                &policy.binding,
                issued_at,
            )?;
            let action = read_action(&a, "grant-a", &fixture.d_file);
            expect_err(
                admit_grant_action(tx, &policy.authorizer, &action, &policy.binding, NOW_MS),
                "GRANT_NOT_YET_VALID",
            );
            expect_err(
                admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &action,
                    &policy.binding,
                    issued_at - 1,
                ),
                "GRANT_NOT_YET_VALID",
            );
            let child = child_request(
                "grant-a",
                "grant-b-early",
                &b,
                &[path_string(&fixture.d_dir)],
                TrustLevel::L1,
                Some(NOW_MS + 60_500),
                constraints(),
            );
            expect_err(
                mint_child_grant(tx, &policy.authorizer, &a, &child, &policy.binding, NOW_MS),
                "GRANT_NOT_YET_VALID",
            );
            let child_rows = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants WHERE grant_id = 'grant-b-early'",
                &[],
            )?;
            let child_audit = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grant_audit WHERE grant_id = 'grant-b-early'",
                &[],
            )?;
            let admit_audit = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grant_audit
                 WHERE grant_id = 'grant-a' AND event_kind = 'admit'",
                &[],
            )?;
            assert_eq!(child_rows.get_i64(0)?, 0);
            assert_eq!(child_audit.get_i64(0)?, 0);
            assert_eq!(admit_audit.get_i64(0)?, 0);
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &child,
                &policy.binding,
                issued_at,
            )?;
            Ok(())
        })
        .unwrap();

    let action = read_action(&a, "grant-a", &fixture.d_file);
    let admitted = admit_and_read(&mut store, &policy, &action, issued_at);
    assert_eq!(admitted.grant_id(), "grant-a");
    let expired = store.with_transaction(|tx| {
        admit_grant_action(tx, &policy.authorizer, &action, &policy.binding, expires_at)
    });
    expect_err(expired, "GRANT_EXPIRED");

    store
        .with_transaction(|tx| {
            let expiry = Some(NOW_MS + 30 * 60_000);
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "grant-p",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    expiry,
                    constraints(),
                ),
                &policy.binding,
                issued_at,
            )?;
            let mut child = child_request(
                "grant-p",
                "grant-c-older",
                &b,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                expiry,
                constraints(),
            );
            child.budget = parent_budget();
            mint_child_grant(
                tx,
                &policy.authorizer,
                &a,
                &child,
                &policy.binding,
                issued_at,
            )?;
            let pins_json = {
                let row = tx.query_row(
                    "SELECT allowed_root_pins_json FROM guanxi_grants
                     WHERE profile_id = ?1 AND grant_id = 'grant-c-older' AND version = 1",
                    &[guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned())],
                )?;
                match row.get(0) {
                    Some(guanxid::storage::SqlValue::Text(value)) => value.clone(),
                    _ => panic!("missing synthetic root pins"),
                }
            };
            let paths_json = serde_json::to_string(&[path_string(&fixture.work)]).unwrap();
            let actions_json = serde_json::to_string(&all_actions()).unwrap();
            let egress_json = serde_json::to_string(&all_egress()).unwrap();
            let expires = format!("some:{}", NOW_MS + 30 * 60_000);
            let older_digest = synthetic_root_row_digest(
                &b,
                "grant-c-older",
                "grant-p",
                &paths_json,
                &actions_json,
                &egress_json,
                &pins_json,
                &policy.binding,
                &expires,
            );
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grants_append_only_update",
                &[],
            )?;
            tx.execute(
                "UPDATE guanxi_grants
                 SET issued_at_ms = ?1, record_sha256 = ?2
                 WHERE profile_id = ?3 AND grant_id = 'grant-c-older' AND version = 1",
                &[
                    guanxid::storage::SqlValue::Integer(i64::try_from(NOW_MS).unwrap()),
                    guanxid::storage::SqlValue::Text(older_digest),
                    guanxid::storage::SqlValue::Text(PROFILE_ID.to_owned()),
                ],
            )?;
            let older_action = read_action(&b, "grant-c-older", &fixture.d_file);
            expect_err(
                admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &older_action,
                    &policy.binding,
                    issued_at,
                ),
                "GRANT_CHAIN_CORRUPT",
            );
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[allow(clippy::too_many_arguments)]
fn synthetic_root_row_digest(
    who: &TrustedActorBinding,
    grant_id: &str,
    parent_id: &str,
    paths_json: &str,
    actions_json: &str,
    egress_json: &str,
    pins_json: &str,
    policy: &PolicyBinding,
    expires: &str,
) -> String {
    let max_trust = (TrustLevel::L2 as u8).to_string();
    let version = "1";
    let budget = parent_budget();
    let max_usd = budget.max_usd_micros.to_string();
    let max_tokens = budget.max_tokens.to_string();
    let max_wall = budget.max_wall_time_ms.to_string();
    let max_steps = budget.max_steps.to_string();
    let taint = guanxid::authorization::taint_rank(TaintLevel::CleanUserIntent).to_string();
    let generation = policy.generation.to_string();
    let issued = NOW_MS.to_string();
    let fields = [
        who.owner_user_id.as_str(),
        who.profile_id.as_str(),
        who.project_id.as_deref().unwrap_or(""),
        who.session_id.as_str(),
        who.task_id.as_str(),
        who.node_id.as_str(),
        who.area_id.as_str(),
        who.recipient_id.as_str(),
        who.executor_id.as_str(),
        who.executor_version.as_str(),
        who.artifact_sha256.as_str(),
        grant_id,
        max_trust.as_str(),
        version,
        paths_json,
        max_usd.as_str(),
        max_tokens.as_str(),
        max_wall.as_str(),
        max_steps.as_str(),
        expires,
        actions_json,
        egress_json,
        taint.as_str(),
        "1",
        "0",
        "1",
        generation.as_str(),
        policy.bundle_sha256.as_str(),
        issued.as_str(),
        "some",
        parent_id,
        "1",
        parent_id,
        pins_json,
    ];
    let mut buf = Vec::new();
    for value in std::iter::once("guanxi.grant.row.v2").chain(fields.iter().copied()) {
        buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
        buf.extend_from_slice(value.as_bytes());
    }
    guanxid::authorization::to_lower_hex(&guanxid::authorization::sha256_bytes(&buf))
}

fn assert_lower_hex(value: &str) {
    assert_eq!(value.len(), 64);
    assert!(value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

#[test]
fn chain_depth_32_admits_and_depth_33_is_denied_without_row() {
    let _guard = serialize_profile_test();
    let fixture = make_fixture("depth-limit");
    let policy = TestPolicy::new();
    let a = binding("agent-a", 1);
    let mut store = open_storage(&fixture._tmp, OpenMode::CreateNew);
    store
        .with_transaction(|tx| {
            mint_root_grant(
                tx,
                &policy.authorizer,
                &authority(),
                &root_request(
                    "depth-0",
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            for i in 1..32usize {
                let mut req = child_request(
                    &format!("depth-{}", i - 1),
                    &format!("depth-{i}"),
                    &a,
                    &[path_string(&fixture.work)],
                    TrustLevel::L2,
                    Some(NOW_MS + 30 * 60_000),
                    constraints(),
                );
                req.budget = parent_budget();
                mint_child_grant(tx, &policy.authorizer, &a, &req, &policy.binding, NOW_MS)?;
            }
            let mut too_deep = child_request(
                "depth-31",
                "depth-32",
                &a,
                &[path_string(&fixture.work)],
                TrustLevel::L2,
                Some(NOW_MS + 30 * 60_000),
                constraints(),
            );
            too_deep.budget = parent_budget();
            expect_err(
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &too_deep,
                    &policy.binding,
                    NOW_MS,
                ),
                "GRANT_CHAIN_TOO_DEEP",
            );
            let extra = tx.query_row(
                "SELECT COUNT(*) FROM guanxi_grants WHERE grant_id = 'depth-32'",
                &[],
            )?;
            assert_eq!(extra.get_i64(0)?, 0);
            Ok(())
        })
        .unwrap();

    let action = read_action(&a, "depth-31", &fixture.d_file);
    let admitted = admit_and_read(&mut store, &policy, &action, NOW_MS + 1_000);
    assert_eq!(admitted.grant_id(), "depth-31");
    store.close().unwrap();
}
