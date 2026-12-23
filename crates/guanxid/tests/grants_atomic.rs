//! Integration tests for stage-2 `#104 × #102` grant mutation/revocation command integration
//! on real temporary SQLCipher profiles.
//!
//! External dependencies intentionally not claimed here:
//! - `#105`: aggregate `BudgetEnvelope` reservation, settlement, and unknown-outcome hold.
//! - `#106`: final pre-effect revocation recheck and post-dispatch late ACK settlement.
//! - `#102`/`#109`: `AtomicProfile` / `operation.get_receipt` routing for grant methods.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxid::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    CedarAuthorizer, FileAccessIntent, InMemoryAuditSink, PolicyStore, RevocationTarget, SecretKey,
};
use guanxid::storage::atomic::{migrate, set_authority_tx, AtomicLimits, TrustedContext};
use guanxid::storage::grants::{
    admit_grant_action, ensure_grant_schema, load_grant_audit_event, mint_child_grant_atomic,
    mint_root_grant_atomic, revoke_grant, revoke_grant_atomic, ChildGrantRequest,
    GrantCommandContext, GrantConstraints, PolicyBinding, RevocationKind, RevokeGrantRequest,
    RootGrantRequest, TrustedActionRequest, TrustedActorBinding, TrustedAuthority,
    GRANT_METHOD_MINT_ROOT, GRANT_METHOD_MINT_SUBGRANT, GRANT_METHOD_REVOKE,
};
use guanxid::storage::{
    OpenMode, OperationKey, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile, SqlValue,
    StorageConfig, StorageError, StorageKey,
};

const NOW_MS: u64 = 1_766_500_000_000;
const HOUR_MS: u64 = 3_600_000;
const TEST_ISSUER: &str = "grants-atomic-issuer";
const TEST_KEY_ID: &str = "grants-atomic-key";
const PROFILE_ID: &str = "profile-grants-atomic";
const OWNER: &str = "user-synthetic";

const KEY_ROOT_A: &str = "opk-grant-root-a-0000000000000001";
const KEY_CHILD_B: &str = "opk-grant-child-b-0000000000000002";
const KEY_CHILD_C: &str = "opk-grant-child-c-0000000000000003";
const KEY_CHILD_D: &str = "opk-grant-child-d-0000000000000004";
const KEY_REVOKE_B: &str = "opk-grant-revoke-b-000000000000005";
const KEY_REVOKE_B2: &str = "opk-grant-revoke-b-000000000000006";
const KEY_REISSUE_B: &str = "opk-grant-reissue-b-00000000000007";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static PROFILE_LOCK: Mutex<()> = Mutex::new(());

fn serialize_test() -> MutexGuard<'static, ()> {
    PROFILE_LOCK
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
            let path = base.join(format!(
                "gx-grants-atomic-{}-{seq}-{tag}",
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
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes([0x47; 32])?,
        })
    }
}

fn open_storage(dir: &TempDir, mode: OpenMode) -> ProfileStorage {
    ProfileStorage::open(
        &StaticResolver {
            path: dir.db_path(),
        },
        ProfileId::new(PROFILE_ID).unwrap(),
        mode,
        StorageConfig::default(),
    )
    .expect("open synthetic SQLCipher profile")
}

fn init_atomic(store: &mut ProfileStorage, limits: AtomicLimits) {
    migrate(store, limits).expect("migrate atomic schema");
    let profile = ProfileId::new(PROFILE_ID).unwrap();
    store
        .with_transaction(|tx| {
            for method in [
                GRANT_METHOD_MINT_ROOT,
                GRANT_METHOD_MINT_SUBGRANT,
                GRANT_METHOD_REVOKE,
            ] {
                set_authority_tx(tx, OWNER, &profile, method, 1, false)?;
            }
            ensure_grant_schema(tx)?;
            Ok(())
        })
        .expect("seed atomic authority");
}

struct TestPolicy {
    store: Arc<PolicyStore>,
    authorizer: Arc<CedarAuthorizer>,
    binding: PolicyBinding,
}

impl TestPolicy {
    fn new() -> Self {
        let secret = SecretKey::new(b"synthetic-grants-atomic-key-32byte".to_vec()).unwrap();
        let store = Arc::new(PolicyStore::new_in_memory());
        let candidate = standard_policy_bundle_candidate(
            "grants-atomic-v1",
            1,
            TEST_ISSUER,
            TEST_KEY_ID,
            &secret,
            NOW_MS - 1_000,
            NOW_MS + HOUR_MS,
        );
        let config =
            standard_trusted_policy_config(TEST_ISSUER, TEST_KEY_ID, secret, NOW_MS, 24 * HOUR_MS);
        let validated = stage_and_validate(&config, candidate).expect("valid bundle");
        let generation = store.publish(validated, NOW_MS).expect("publish v1");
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

    fn publish_next(&self) -> PolicyBinding {
        let secret = SecretKey::new(b"synthetic-grants-atomic-key-32byte".to_vec()).unwrap();
        let candidate = standard_policy_bundle_candidate(
            "grants-atomic-v2",
            2,
            TEST_ISSUER,
            TEST_KEY_ID,
            &secret,
            NOW_MS - 1_000,
            NOW_MS + HOUR_MS,
        );
        let config =
            standard_trusted_policy_config(TEST_ISSUER, TEST_KEY_ID, secret, NOW_MS, 24 * HOUR_MS);
        let validated = stage_and_validate(&config, candidate).expect("valid v2 bundle");
        let generation = self.store.publish(validated, NOW_MS).expect("publish v2");
        PolicyBinding {
            generation: generation.generation,
            bundle_sha256: generation.bundle_sha256.clone(),
        }
    }

    fn revoke_grant_in_policy(&self, grant_id: &str) {
        self.store
            .revoke(RevocationTarget::Grant(grant_id.to_owned()))
            .expect("revoke grant in policy store");
    }
}

struct GrantFixture {
    tmp: TempDir,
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
    let c_file = c_dir.join("c-CANARY_SECRET_PATH.txt");
    let d_file = d_dir.join("d-target.txt");
    fs::write(&c_file, b"c-data").unwrap();
    fs::write(&d_file, b"d-data").unwrap();
    GrantFixture {
        tmp,
        work: fs::canonicalize(&work).unwrap(),
        b_dir: fs::canonicalize(&b_dir).unwrap(),
        c_dir: fs::canonicalize(&c_dir).unwrap(),
        d_dir: fs::canonicalize(&d_dir).unwrap(),
        c_file: fs::canonicalize(&c_file).unwrap(),
        d_file: fs::canonicalize(&d_file).unwrap(),
    }
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn artifact_hex(byte: u8) -> String {
    let ch = char::from(b'a' + (byte % 6));
    std::iter::repeat_n(ch, 64).collect()
}

fn actor(recipient: &str, artifact_byte: u8) -> TrustedActorBinding {
    TrustedActorBinding {
        owner_user_id: OWNER.to_owned(),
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

fn trusted_ctx(owner: &str, revision: u64) -> TrustedContext {
    TrustedContext::new(owner, ProfileId::new(PROFILE_ID).unwrap(), revision).unwrap()
}

fn op_key(raw: &str) -> OperationKey {
    OperationKey::new(raw).unwrap()
}

fn cmd_ctx<'a>(
    trusted: &'a TrustedContext,
    key: &'a OperationKey,
    schema_version: u32,
) -> GrantCommandContext<'a> {
    GrantCommandContext {
        trusted,
        operation_key: key,
        params_schema_version: schema_version,
    }
}

fn budget(usd: u64, tokens: u64, wall: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd,
        max_tokens: tokens,
        max_wall_time_ms: wall,
        max_steps: steps,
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

fn root_req(fixture: &GrantFixture, a: &TrustedActorBinding) -> RootGrantRequest {
    RootGrantRequest {
        grant_id: "grant-a".to_owned(),
        binding: a.clone(),
        max_trust: TrustLevel::L3,
        allowed_paths: vec![path_str(&fixture.work)],
        budget: budget(1_000_000, 200_000, 600_000, 100),
        expires_at_ms: Some(NOW_MS + 20 * 60_000),
        constraints: constraints(true),
    }
}

fn child_req(
    parent_id: &str,
    child_id: &str,
    recipient: &TrustedActorBinding,
    dir: &Path,
    max_trust: TrustLevel,
    expires_at_ms: Option<u64>,
) -> ChildGrantRequest {
    ChildGrantRequest {
        parent_grant_id: parent_id.to_owned(),
        parent_version: 1,
        requested_grant_id: child_id.to_owned(),
        recipient: recipient.clone(),
        max_trust,
        allowed_paths: vec![path_str(dir)],
        budget: budget(500_000, 100_000, 300_000, 50),
        expires_at_ms,
        constraints: constraints(true),
    }
}

fn read_action(who: &TrustedActorBinding, grant_id: &str, target: &Path) -> TrustedActionRequest {
    TrustedActionRequest {
        binding: who.clone(),
        membership_revision: 1,
        grant_id: grant_id.to_owned(),
        grant_version: 1,
        action_id: "atomic-read".to_owned(),
        action_class: ActionClass::ReadOnly,
        required_trust: TrustLevel::L0,
        target_resource: path_str(target),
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
        requested_budget: Some(budget(100_000, 10_000, 10_000, 5)),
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

fn table_count(store: &mut ProfileStorage, table: &str) -> i64 {
    store
        .with_transaction(|tx| {
            let row = tx.query_row(&format!("SELECT COUNT(*) FROM {table}"), &[])?;
            row.get_i64(0)
        })
        .unwrap()
}

fn meta_state(store: &mut ProfileStorage) -> (i64, i64) {
    store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT used_bytes, next_event_seq FROM _guanxi_atomic_meta WHERE singleton_id = 1",
                &[],
            )?;
            Ok((row.get_i64(0)?, row.get_i64(1)?))
        })
        .unwrap()
}

fn mint_a_b_c_d_atomic(
    store: &mut ProfileStorage,
    fixture: &GrantFixture,
    policy: &TestPolicy,
) -> (u64, u64, u64, u64) {
    let trusted = trusted_ctx(OWNER, 1);
    let a = actor("agent-a-CANARY", 1);
    let b = actor("agent-b-CANARY", 2);
    let c = actor("agent-c-CANARY", 3);
    let d = actor("agent-d-CANARY", 4);
    let auth = authority();
    let ka = op_key(KEY_ROOT_A);
    let kb = op_key(KEY_CHILD_B);
    let kc = op_key(KEY_CHILD_C);
    let kd = op_key(KEY_CHILD_D);
    store
        .with_transaction(|tx| {
            let ra = mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &auth,
                &root_req(fixture, &a),
                &policy.binding,
                NOW_MS,
            )?;
            assert!(!ra.replayed);
            let rb = mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kb, 1),
                &policy.authorizer,
                &a,
                &child_req(
                    "grant-a",
                    "grant-b",
                    &b,
                    &fixture.b_dir,
                    TrustLevel::L2,
                    Some(NOW_MS + 15 * 60_000),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            assert!(!rb.replayed);
            let rc = mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &child_req(
                    "grant-b",
                    "grant-c",
                    &c,
                    &fixture.c_dir,
                    TrustLevel::L1,
                    Some(NOW_MS + 10 * 60_000),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            assert!(!rc.replayed);
            let rd = mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kd, 1),
                &policy.authorizer,
                &a,
                &child_req(
                    "grant-a",
                    "grant-d",
                    &d,
                    &fixture.d_dir,
                    TrustLevel::L2,
                    Some(NOW_MS + 10 * 60_000),
                ),
                &policy.binding,
                NOW_MS,
            )?;
            assert!(!rd.replayed);
            Ok((ra.value.seq, rb.value.seq, rc.value.seq, rd.value.seq))
        })
        .unwrap()
}

#[test]
fn atomic_mint_replay_checks_params_sanitizes_records_and_survives_restart() {
    let _guard = serialize_test();
    let fixture = make_fixture("mint-replay");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture.tmp, OpenMode::CreateNew);
    init_atomic(&mut store, AtomicLimits::default());
    let (seq_a, seq_b, seq_c, seq_d) = mint_a_b_c_d_atomic(&mut store, &fixture, &policy);
    assert!(seq_a < seq_b && seq_b < seq_c && seq_c < seq_d);
    assert_eq!(table_count(&mut store, "guanxi_grants"), 4);
    assert_eq!(table_count(&mut store, "atomic_receipts"), 4);
    assert_eq!(table_count(&mut store, "atomic_outbox"), 4);
    let meta_before = meta_state(&mut store);

    // Ensure no raw paths or actor canary strings entered receipts or outbox.
    store
        .with_transaction(|tx| {
            let receipt_row = tx.query_row(
                "SELECT CAST(canonical_payload AS TEXT), result_json FROM atomic_receipts
                 WHERE method = ?1 AND operation_key = ?2",
                &[
                    SqlValue::Text(GRANT_METHOD_MINT_SUBGRANT.to_owned()),
                    SqlValue::Text(KEY_CHILD_C.to_owned()),
                ],
            )?;
            let outbox_row = tx.query_row(
                "SELECT topic, payload_json, delivery_state FROM atomic_outbox
                 WHERE event_seq = 3",
                &[],
            )?;
            let combined = format!(
                "{} {} {}",
                receipt_row.get_text(0)?,
                receipt_row.get_text(1)?,
                outbox_row.get_text(1)?
            );
            assert!(!combined.contains("CANARY"));
            assert!(!combined.contains(&path_str(&fixture.c_dir)));
            assert_eq!(outbox_row.get_text(0)?, "grant.subgrant.minted");
            assert_eq!(outbox_row.get_text(2)?, "not_sent");
            Ok(())
        })
        .unwrap();
    store.close().unwrap();

    // Restart and replay at a later time: exact match returns original receipt with no new writes.
    let mut reopened = open_storage(&fixture.tmp, OpenMode::OpenExisting);
    let trusted = trusted_ctx(OWNER, 1);
    let a = actor("agent-a-CANARY", 1);
    let b = actor("agent-b-CANARY", 2);
    let c = actor("agent-c-CANARY", 3);
    let ka = op_key(KEY_ROOT_A);
    let kc = op_key(KEY_CHILD_C);
    let c_req = child_req(
        "grant-b",
        "grant-c",
        &c,
        &fixture.c_dir,
        TrustLevel::L1,
        Some(NOW_MS + 10 * 60_000),
    );
    reopened
        .with_transaction(|tx| {
            let r_root = mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &root_req(&fixture, &a),
                &policy.binding,
                NOW_MS + 5_000,
            )?;
            assert!(r_root.replayed);
            assert_eq!(r_root.value.seq, seq_a);
            assert_eq!(r_root.value.occurred_at_ms, NOW_MS);
            let r_child = mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &c_req,
                &policy.binding,
                NOW_MS + 5_000,
            )?;
            assert!(r_child.replayed);
            assert_eq!(r_child.value.seq, seq_c);
            assert_eq!(r_child.value.occurred_at_ms, NOW_MS);
            Ok(())
        })
        .unwrap();
    assert_eq!(table_count(&mut reopened, "guanxi_grants"), 4);
    assert_eq!(table_count(&mut reopened, "guanxi_grant_audit"), 4);
    assert_eq!(table_count(&mut reopened, "atomic_receipts"), 4);
    assert_eq!(table_count(&mut reopened, "atomic_outbox"), 4);
    assert_eq!(meta_state(&mut reopened), meta_before);

    // Mutated parameters or schema version under the same key fail with IdempotencyConflict.
    let mut bad_trust = c_req.clone();
    bad_trust.max_trust = TrustLevel::L2;
    expect_err(
        reopened.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &bad_trust,
                &policy.binding,
                NOW_MS + 5_000,
            )
        }),
        "idempotency_conflict",
    );
    let mut bad_path = c_req.clone();
    bad_path.allowed_paths = vec![path_str(&fixture.b_dir)];
    expect_err(
        reopened.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &bad_path,
                &policy.binding,
                NOW_MS + 5_000,
            )
        }),
        "idempotency_conflict",
    );
    expect_err(
        reopened.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 2),
                &policy.authorizer,
                &b,
                &c_req,
                &policy.binding,
                NOW_MS + 5_000,
            )
        }),
        "idempotency_conflict",
    );

    // Clock rollback before issued_at and expiry at/after expires_at fail on replay.
    expect_err(
        reopened.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &c_req,
                &policy.binding,
                NOW_MS - 1,
            )
        }),
        "GRANT_NOT_YET_VALID",
    );
    expect_err(
        reopened.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &c_req,
                &policy.binding,
                NOW_MS + 10 * 60_000,
            )
        }),
        "GRANT_EXPIRED",
    );

    // Short / invalid operation_key and foreign owner fail without writing.
    let short_key = op_key("too-short-key");
    expect_err(
        reopened.with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &short_key, 1),
                &policy.authorizer,
                &authority(),
                &root_req(&fixture, &a),
                &policy.binding,
                NOW_MS + 5_000,
            )
        }),
        "GRANT_INVALID_OPERATION_KEY",
    );
    let foreign_owner = trusted_ctx("user-foreign", 1);
    expect_err(
        reopened.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&foreign_owner, &kc, 1),
                &policy.authorizer,
                &b,
                &c_req,
                &policy.binding,
                NOW_MS + 5_000,
            )
        }),
        "GRANT_ACTOR_BINDING_MISMATCH",
    );
    reopened.close().unwrap();
}

#[test]
fn revoke_closes_receipt_replay_of_descendants_after_restart_and_preserves_sibling() {
    let _guard = serialize_test();
    let fixture = make_fixture("revoke-replay");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture.tmp, OpenMode::CreateNew);
    init_atomic(&mut store, AtomicLimits::default());
    mint_a_b_c_d_atomic(&mut store, &fixture, &policy);
    let trusted = trusted_ctx(OWNER, 1);
    let kr = op_key(KEY_REVOKE_B);
    let revoke_req = RevokeGrantRequest {
        grant_id: "grant-b".to_owned(),
        expected_version: 1,
        kind: RevocationKind::Revoked,
        reason_code: "OWNER_REVOKED".to_owned(),
    };

    // Publish next policy generation: revocation must still succeed with the stored binding.
    let _next_policy = policy.publish_next();
    let revoke_seq = store
        .with_transaction(|tx| {
            let revoked = revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &revoke_req,
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            assert!(!revoked.replayed);
            assert!(!revoked.value.already_revoked);
            let seq = revoked.value.audit_seq.expect("audit seq");
            let event = load_grant_audit_event(tx, &authority(), seq)?;
            assert_eq!(event.event_kind, "revoke");
            Ok(seq)
        })
        .unwrap();
    store.close().unwrap();

    // Reopen and replay revocation: exact match succeeds without extra rows; changed params conflict.
    let mut reopened = open_storage(&fixture.tmp, OpenMode::OpenExisting);
    let meta_after_revoke = meta_state(&mut reopened);
    reopened
        .with_transaction(|tx| {
            let replayed = revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &revoke_req,
                &policy.binding,
                NOW_MS + 2_000,
            )?;
            assert!(replayed.replayed);
            assert!(replayed.value.already_revoked);
            assert_eq!(replayed.value.audit_seq, Some(revoke_seq));
            assert_eq!(replayed.value.revoked_at_ms, NOW_MS + 1_000);
            Ok(())
        })
        .unwrap();
    assert_eq!(meta_state(&mut reopened), meta_after_revoke);
    let mut changed_revoke = revoke_req.clone();
    changed_revoke.reason_code = "OTHER_REASON".to_owned();
    expect_err(
        reopened.with_transaction(|tx| {
            revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &changed_revoke,
                &policy.binding,
                NOW_MS + 2_000,
            )
        }),
        "idempotency_conflict",
    );

    // Separate key revoking an already-revoked grant writes a receipt only (no new audit/outbox).
    let kr2 = op_key(KEY_REVOKE_B2);
    let outbox_before = table_count(&mut reopened, "atomic_outbox");
    let audit_before = table_count(&mut reopened, "guanxi_grant_audit");
    let alt_req = RevokeGrantRequest {
        grant_id: "grant-b".to_owned(),
        expected_version: 1,
        kind: RevocationKind::Cancelled,
        reason_code: "LATE_CANCEL".to_owned(),
    };
    reopened
        .with_transaction(|tx| {
            let res = revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr2, 1),
                &authority(),
                &alt_req,
                &policy.binding,
                NOW_MS + 2_500,
            )?;
            assert!(!res.replayed);
            assert!(res.value.already_revoked);
            assert_eq!(res.value.kind, RevocationKind::Revoked);
            assert!(res.value.audit_seq.is_none());
            Ok(())
        })
        .unwrap();
    assert_eq!(table_count(&mut reopened, "atomic_outbox"), outbox_before);
    assert_eq!(
        table_count(&mut reopened, "guanxi_grant_audit"),
        audit_before
    );
    reopened.close().unwrap();

    // Fresh policy store matching v1 checks DB revocation prevents receipt revival of B/C,
    // while sibling D still replays and admits cleanly.
    let v1_policy = TestPolicy::new();
    let mut restarted = open_storage(&fixture.tmp, OpenMode::OpenExisting);
    let a = actor("agent-a-CANARY", 1);
    let b = actor("agent-b-CANARY", 2);
    let c = actor("agent-c-CANARY", 3);
    let d = actor("agent-d-CANARY", 4);
    let kb = op_key(KEY_CHILD_B);
    let kc = op_key(KEY_CHILD_C);
    let kd = op_key(KEY_CHILD_D);
    let kreissue = op_key(KEY_REISSUE_B);
    let b_req = child_req(
        "grant-a",
        "grant-b",
        &b,
        &fixture.b_dir,
        TrustLevel::L2,
        Some(NOW_MS + 15 * 60_000),
    );
    let c_req = child_req(
        "grant-b",
        "grant-c",
        &c,
        &fixture.c_dir,
        TrustLevel::L1,
        Some(NOW_MS + 10 * 60_000),
    );
    let d_req = child_req(
        "grant-a",
        "grant-d",
        &d,
        &fixture.d_dir,
        TrustLevel::L2,
        Some(NOW_MS + 10 * 60_000),
    );
    expect_err(
        restarted.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kb, 1),
                &v1_policy.authorizer,
                &a,
                &b_req,
                &v1_policy.binding,
                NOW_MS + 3_000,
            )
        }),
        "GRANT_REVOKED",
    );
    expect_err(
        restarted.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &v1_policy.authorizer,
                &b,
                &c_req,
                &v1_policy.binding,
                NOW_MS + 3_000,
            )
        }),
        "GRANT_REVOKED",
    );
    expect_err(
        restarted.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kreissue, 1),
                &v1_policy.authorizer,
                &a,
                &b_req,
                &v1_policy.binding,
                NOW_MS + 3_000,
            )
        }),
        "GRANT_ID_ALREADY_EXISTS",
    );
    let c_admit = restarted.with_transaction(|tx| {
        admit_grant_action(
            tx,
            &v1_policy.authorizer,
            &read_action(&c, "grant-c", &fixture.c_file),
            &v1_policy.binding,
            NOW_MS + 3_000,
        )
    });
    expect_err(c_admit, "GRANT_REVOKED");

    restarted
        .with_transaction(|tx| {
            let d_replay = mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kd, 1),
                &v1_policy.authorizer,
                &a,
                &d_req,
                &v1_policy.binding,
                NOW_MS + 3_000,
            )?;
            assert!(d_replay.replayed);
            let mut admitted = admit_grant_action(
                tx,
                &v1_policy.authorizer,
                &read_action(&d, "grant-d", &fixture.d_file),
                &v1_policy.binding,
                NOW_MS + 3_000,
            )?;
            assert!(admitted.take_verified_target().is_some());
            Ok(())
        })
        .unwrap();
    restarted.close().unwrap();
}

#[test]
fn policy_store_revocation_and_authority_revocation_block_receipt_replay() {
    let _guard = serialize_test();
    let fixture = make_fixture("policy-authority-replay");
    let policy = TestPolicy::new();
    let mut store = open_storage(&fixture.tmp, OpenMode::CreateNew);
    init_atomic(&mut store, AtomicLimits::default());
    mint_a_b_c_d_atomic(&mut store, &fixture, &policy);
    let trusted = trusted_ctx(OWNER, 1);
    let a = actor("agent-a-CANARY", 1);
    let b = actor("agent-b-CANARY", 2);
    let c = actor("agent-c-CANARY", 3);
    let d = actor("agent-d-CANARY", 4);
    let kc = op_key(KEY_CHILD_C);
    let kd = op_key(KEY_CHILD_D);
    let c_req = child_req(
        "grant-b",
        "grant-c",
        &c,
        &fixture.c_dir,
        TrustLevel::L1,
        Some(NOW_MS + 10 * 60_000),
    );
    let d_req = child_req(
        "grant-a",
        "grant-d",
        &d,
        &fixture.d_dir,
        TrustLevel::L2,
        Some(NOW_MS + 10 * 60_000),
    );

    // Ancestor revoked only in PolicyStore #85 must block child receipt replay, leaving D alive.
    policy.revoke_grant_in_policy("grant-b");
    expect_err(
        store.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kc, 1),
                &policy.authorizer,
                &b,
                &c_req,
                &policy.binding,
                NOW_MS + 1_000,
            )
        }),
        "GRANT_REVOKED",
    );
    store
        .with_transaction(|tx| {
            let rd = mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kd, 1),
                &policy.authorizer,
                &a,
                &d_req,
                &policy.binding,
                NOW_MS + 1_000,
            )?;
            assert!(rd.replayed);
            Ok(())
        })
        .unwrap();

    // Revoking atomic_authority for mint_subgrant blocks replay while grant.revoke stays available.
    let profile = ProfileId::new(PROFILE_ID).unwrap();
    store
        .with_transaction(|tx| {
            set_authority_tx(tx, OWNER, &profile, GRANT_METHOD_MINT_SUBGRANT, 2, true)?;
            Ok(())
        })
        .unwrap();
    expect_err(
        store.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kd, 1),
                &policy.authorizer,
                &a,
                &d_req,
                &policy.binding,
                NOW_MS + 2_000,
            )
        }),
        "policy_denied",
    );
    let stale_rev = trusted_ctx(OWNER, 2);
    expect_err(
        store.with_transaction(|tx| {
            mint_child_grant_atomic(
                tx,
                &cmd_ctx(&stale_rev, &kd, 1),
                &policy.authorizer,
                &a,
                &d_req,
                &policy.binding,
                NOW_MS + 2_000,
            )
        }),
        "policy_denied",
    );
    let kr = op_key(KEY_REVOKE_B);
    store
        .with_transaction(|tx| {
            let rev = revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &RevokeGrantRequest {
                    grant_id: "grant-b".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "OWNER_REVOKED".to_owned(),
                },
                &policy.binding,
                NOW_MS + 2_000,
            )?;
            assert!(!rev.replayed);
            Ok(())
        })
        .unwrap();
    store.close().unwrap();
}

#[test]
fn fault_before_receipt_outbox_meta_or_capacity_rolls_back_all_tables() {
    let _guard = serialize_test();
    let fixture = make_fixture("fault-rollback");
    let policy = TestPolicy::new();
    let a = actor("agent-a", 1);
    let trusted = trusted_ctx(OWNER, 1);
    let ka = op_key(KEY_ROOT_A);
    let req = root_req(&fixture, &a);

    // Exhausted logical capacity limit rolls back grant, audit, receipt, outbox, and meta.
    let mut tight = open_storage(&fixture.tmp, OpenMode::CreateNew);
    init_atomic(
        &mut tight,
        AtomicLimits {
            max_logical_bytes: 200,
            completion_reserve_logical_bytes: 50,
            ..AtomicLimits::default()
        },
    );
    expect_err(
        tight.with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &req,
                &policy.binding,
                NOW_MS,
            )
        }),
        "capacity_limit",
    );
    assert_eq!(table_count(&mut tight, "guanxi_grants"), 0);
    assert_eq!(table_count(&mut tight, "guanxi_grant_audit"), 0);
    assert_eq!(table_count(&mut tight, "atomic_receipts"), 0);
    assert_eq!(table_count(&mut tight, "atomic_outbox"), 0);
    assert_eq!(meta_state(&mut tight), (0, 1));
    tight.close().unwrap();

    // Fresh DB with trigger faults on receipt, outbox, and meta commits zero partial state.
    let tmp2 = TempDir::new("fault-triggers");
    let mut store = open_storage(&tmp2, OpenMode::CreateNew);
    init_atomic(&mut store, AtomicLimits::default());
    for (trigger, sql) in [
        (
            "fail_receipt",
            "CREATE TRIGGER fail_receipt BEFORE INSERT ON atomic_receipts
             BEGIN SELECT RAISE(ABORT, 'SYNTHETIC_RECEIPT_FAIL'); END",
        ),
        (
            "fail_outbox",
            "CREATE TRIGGER fail_outbox BEFORE INSERT ON atomic_outbox
             BEGIN SELECT RAISE(ABORT, 'SYNTHETIC_OUTBOX_FAIL'); END",
        ),
        (
            "fail_meta",
            "CREATE TRIGGER fail_meta BEFORE UPDATE ON _guanxi_atomic_meta
             BEGIN SELECT RAISE(ABORT, 'SYNTHETIC_META_FAIL'); END",
        ),
    ] {
        let res = store.with_transaction(|tx| {
            tx.execute(sql, &[])?;
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &req,
                &policy.binding,
                NOW_MS,
            )
        });
        assert!(res.is_err(), "{trigger} must abort transaction");
        assert_eq!(table_count(&mut store, "guanxi_grants"), 0, "{trigger}");
        assert_eq!(
            table_count(&mut store, "guanxi_grant_audit"),
            0,
            "{trigger}"
        );
        assert_eq!(table_count(&mut store, "atomic_receipts"), 0, "{trigger}");
        assert_eq!(table_count(&mut store, "atomic_outbox"), 0, "{trigger}");
        assert_eq!(meta_state(&mut store), (0, 1), "{trigger}");
    }

    // Retry with the same key after faults succeeds cleanly as a fresh commit.
    let ok = store
        .with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &req,
                &policy.binding,
                NOW_MS,
            )
        })
        .expect("retry after rollback must succeed");
    assert!(!ok.replayed);

    // Fault during revoke rolls back revocation, audit, receipt, outbox, and meta.
    let kr = op_key(KEY_REVOKE_B);
    let rev_res = store.with_transaction(|tx| {
        tx.execute(
            "CREATE TRIGGER fail_revoke_outbox BEFORE INSERT ON atomic_outbox
             BEGIN SELECT RAISE(ABORT, 'SYNTHETIC_REVOKE_OUTBOX_FAIL'); END",
            &[],
        )?;
        revoke_grant_atomic(
            tx,
            &cmd_ctx(&trusted, &kr, 1),
            &authority(),
            &RevokeGrantRequest {
                grant_id: "grant-a".to_owned(),
                expected_version: 1,
                kind: RevocationKind::Revoked,
                reason_code: "OWNER_REVOKED".to_owned(),
            },
            &policy.binding,
            NOW_MS + 100,
        )
    });
    assert!(rev_res.is_err());
    assert_eq!(table_count(&mut store, "guanxi_grant_revocations"), 0);
    assert_eq!(table_count(&mut store, "guanxi_grant_audit"), 1);
    assert_eq!(table_count(&mut store, "atomic_receipts"), 1);
    assert_eq!(table_count(&mut store, "atomic_outbox"), 1);

    // Tampered receipt result_json fails closed on replay.
    store
        .with_transaction(|tx| {
            tx.execute(
                "UPDATE atomic_receipts SET result_json = '{\"corrupt\":true}'
                 WHERE method = ?1 AND operation_key = ?2",
                &[
                    SqlValue::Text(GRANT_METHOD_MINT_ROOT.to_owned()),
                    SqlValue::Text(KEY_ROOT_A.to_owned()),
                ],
            )?;
            Ok(())
        })
        .unwrap();
    expect_err(
        store.with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &req,
                &policy.binding,
                NOW_MS + 500,
            )
        }),
        "GRANT_REGISTRY_CORRUPT",
    );
    store.close().unwrap();
}

#[cfg(unix)]
#[test]
fn root_symlink_swap_denies_atomic_mint_replay() {
    let _guard = serialize_test();
    let tmp = TempDir::new("symlink-replay");
    let root_a = tmp.path().join("a");
    let root_b = tmp.path().join("b");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    let root_a = fs::canonicalize(&root_a).unwrap();
    let root_b = fs::canonicalize(&root_b).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&root_a, &link).unwrap();

    let policy = TestPolicy::new();
    let a = actor("agent-a", 1);
    let trusted = trusted_ctx(OWNER, 1);
    let ka = op_key(KEY_ROOT_A);
    let req = RootGrantRequest {
        grant_id: "grant-link".to_owned(),
        binding: a,
        max_trust: TrustLevel::L2,
        allowed_paths: vec![path_str(&link)],
        budget: budget(1_000_000, 100_000, 600_000, 50),
        expires_at_ms: Some(NOW_MS + 20 * 60_000),
        constraints: constraints(false),
    };
    let mut store = open_storage(&tmp, OpenMode::CreateNew);
    init_atomic(&mut store, AtomicLimits::default());
    store
        .with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &req,
                &policy.binding,
                NOW_MS,
            )?;
            Ok(())
        })
        .unwrap();

    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&root_b, &link).unwrap();
    expect_err(
        store.with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &req,
                &policy.binding,
                NOW_MS + 1_000,
            )
        }),
        "GRANT_ROOT_PIN_MISMATCH",
    );
    store.close().unwrap();
}

#[test]
fn revoke_direct_then_atomic_and_tampered_revocation_fail_closed() {
    let _guard = serialize_test();
    let fixture = make_fixture("revoke-direct");
    let policy = TestPolicy::new();
    let a = actor("agent-a", 1);
    let trusted = trusted_ctx(OWNER, 1);
    let ka = op_key(KEY_ROOT_A);
    let kr = op_key(KEY_REVOKE_B);
    let mut store = open_storage(&fixture.tmp, OpenMode::CreateNew);
    init_atomic(&mut store, AtomicLimits::default());
    store
        .with_transaction(|tx| {
            mint_root_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &ka, 1),
                &policy.authorizer,
                &authority(),
                &root_req(&fixture, &a),
                &policy.binding,
                NOW_MS,
            )?;
            let direct = revoke_grant(
                tx,
                &authority(),
                &RevokeGrantRequest {
                    grant_id: "grant-a".to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "DIRECT_REVOKE".to_owned(),
                },
                &policy.binding,
                NOW_MS + 100,
            )?;
            assert!(!direct.already_revoked);
            Ok(())
        })
        .unwrap();

    let req = RevokeGrantRequest {
        grant_id: "grant-a".to_owned(),
        expected_version: 1,
        kind: RevocationKind::Revoked,
        reason_code: "ATOMIC_REVOKE".to_owned(),
    };
    let res = store
        .with_transaction(|tx| {
            revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &req,
                &policy.binding,
                NOW_MS + 200,
            )
        })
        .unwrap();
    assert!(!res.replayed);
    assert!(res.value.already_revoked);
    assert!(res.value.audit_seq.is_none());
    assert_eq!(res.value.reason_code, "DIRECT_REVOKE");

    // Replaying matches canonical payload and observes existing revocation.
    let replayed = store
        .with_transaction(|tx| {
            revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &req,
                &policy.binding,
                NOW_MS + 300,
            )
        })
        .unwrap();
    assert!(replayed.replayed);
    assert!(replayed.value.already_revoked);

    // Deleting persisted revocation row must fail closed on replay.
    store
        .with_transaction(|tx| {
            tx.execute(
                "DROP TRIGGER IF EXISTS guanxi_grant_revocations_append_only_delete",
                &[],
            )?;
            tx.execute(
                "DELETE FROM guanxi_grant_revocations WHERE grant_id = 'grant-a'",
                &[],
            )?;
            Ok(())
        })
        .unwrap();
    expect_err(
        store.with_transaction(|tx| {
            revoke_grant_atomic(
                tx,
                &cmd_ctx(&trusted, &kr, 1),
                &authority(),
                &req,
                &policy.binding,
                NOW_MS + 400,
            )
        }),
        "GRANT_REGISTRY_CORRUPT",
    );
    store.close().unwrap();
}
