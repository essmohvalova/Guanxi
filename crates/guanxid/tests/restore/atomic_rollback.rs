use std::sync::{Arc, Barrier};
use std::thread;

use guanxi_contract::mesh_ops::FencingEpoch;
use guanxi_contract::rpc::MAX_FRAME_BYTES;
use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
use guanxid::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    FileRevocationPersistence, PolicyClock, PolicyStore, RevocationTarget, SecretKey,
    SystemPolicyClock,
};
use guanxid::storage::atomic::{
    migrate as migrate_atomic, prepare_append_journal_frame, seed_task_state_tx, set_authority_tx,
    AtomicLimits, AtomicOutcome, AtomicProfile, TaskSeed, TrustedContext,
    ATOMIC_METHOD_APPEND_JOURNAL,
};
use guanxid::storage::restore::{
    migrate_journal_tx, BootPhase, ConfirmBootRequest, EpochCheckRequest, RestoreCommandError,
    RestoreControlDispatcher, RestoreMode, RestorePolicyGate, RestoreProfile, RollbackCommand,
    RollbackOutcome, TrustedChannel, TrustedRecoveryAuthority, RESTORE_METHOD_SWITCH,
    RESTORE_OUTBOX_TOPIC,
};
use guanxid::storage::{
    AdmissionGate, CoalescePolicy, GatePhase, OperationKey, OrderingKey, ProfileId, ProfileStorage,
    QueueError, SourceId, SqlValue, StorageError, UncertaintyReason, WorkClass, WorkSpec,
    WriterConfig,
};

use super::common::{
    boot_and_confirm, expect_code, run_boot_begin, run_check_epoch, run_init, run_prepare,
    run_state, run_switch, switch_request, unique_profile, AuthoritySpec, RestoreFixture, A_ID,
    B_ID, OWNER, SAFE_ID,
};

const POLICY_SCOPE: &str = "critical";
const POLICY_ISSUER: &str = "guanxi-test-issuer";
const POLICY_KEY_ID: &str = "key-restore-test-1";
const POLICY_TTL_MS: u64 = 3_600_000;
const MAX_POLICY_TTL_MS: u64 = 86_400_000;

pub(super) fn op_key(raw: &str) -> OperationKey {
    OperationKey::new(raw).expect("valid operation key")
}

pub(super) fn trusted_core() -> SourceId {
    SourceId::trusted_core("restore-control").expect("valid trusted source")
}

pub(super) fn control_spec(profile_id: &ProfileId, operation_key: &OperationKey) -> WorkSpec {
    WorkSpec {
        profile_id: profile_id.clone(),
        source_id: trusted_core(),
        work_class: WorkClass::Control,
        operation_key: operation_key.clone(),
        ordering_key: Some(OrderingKey::new("restore-control-switch").expect("ordering key")),
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    }
}

pub(super) fn ctx_for(owner: &str, profile_id: &ProfileId, revision: u64) -> TrustedContext {
    TrustedContext::new(owner, profile_id.clone(), revision).expect("valid trusted context")
}

fn setup_policy_store_at(
    fixture: &RestoreFixture,
    file_name: &str,
) -> (Arc<PolicyStore>, SecretKey, u64) {
    let now_ms = SystemPolicyClock.now_ms();
    let secret = SecretKey::new(vec![0x37; 32]).expect("secret key");
    let config = standard_trusted_policy_config(
        POLICY_ISSUER,
        POLICY_KEY_ID,
        secret.clone(),
        now_ms,
        MAX_POLICY_TTL_MS,
    );
    let candidate = standard_policy_bundle_candidate(
        "v1",
        1,
        POLICY_ISSUER,
        POLICY_KEY_ID,
        &secret,
        now_ms.saturating_sub(60_000),
        now_ms.saturating_add(POLICY_TTL_MS),
    );
    let validated = stage_and_validate(&config, candidate).expect("stage v1 bundle");
    let persistence = FileRevocationPersistence::new(fixture.tmp.join(file_name), false);
    let (store, err) = PolicyStore::open(Arc::new(persistence));
    assert!(err.is_ok(), "open policy store: {err:?}");
    store.publish(validated, now_ms).expect("publish v1 bundle");
    (Arc::new(store), secret, now_ms)
}

pub(super) fn setup_policy_store(fixture: &RestoreFixture) -> (Arc<PolicyStore>, SecretKey, u64) {
    setup_policy_store_at(fixture, "cedar-revocations.json")
}

fn publish_bundle_v2(store: &PolicyStore, secret: &SecretKey, now_ms: u64) {
    let config = standard_trusted_policy_config(
        POLICY_ISSUER,
        POLICY_KEY_ID,
        secret.clone(),
        now_ms,
        MAX_POLICY_TTL_MS,
    );
    let candidate = standard_policy_bundle_candidate(
        "v2",
        2,
        POLICY_ISSUER,
        POLICY_KEY_ID,
        secret,
        now_ms.saturating_sub(60_000),
        now_ms.saturating_add(POLICY_TTL_MS),
    );
    let validated = stage_and_validate(&config, candidate).expect("stage v2 bundle");
    store.publish(validated, now_ms).expect("publish v2 bundle");
}

pub(super) fn init_atomic_and_restore(
    fixture: &RestoreFixture,
    prepare_builds: bool,
) -> ProfileStorage {
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init restore");
    migrate_atomic(&mut store, AtomicLimits::default()).expect("migrate atomic");
    store
        .with_transaction(|tx| {
            migrate_journal_tx(tx, &fixture.channel)?;
            set_authority_tx(
                tx,
                &fixture.owner,
                &fixture.profile,
                RESTORE_METHOD_SWITCH,
                1,
                false,
            )?;
            Ok(())
        })
        .expect("init journal and restore authority");
    if prepare_builds {
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.a,
            &fixture.authority,
        )
        .expect("prepare A");
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.b,
            &fixture.authority,
        )
        .expect("prepare B");
    }
    store
}

pub(super) fn start_restore_profile(
    store: ProfileStorage,
    gate: AdmissionGate,
    fixture: &RestoreFixture,
    policy_store: Arc<PolicyStore>,
) -> RestoreProfile {
    let policy_gate = RestorePolicyGate::new(
        policy_store,
        POLICY_SCOPE,
        RESTORE_METHOD_SWITCH,
        Arc::new(SystemPolicyClock),
    )
    .expect("policy gate");
    RestoreProfile::start(
        store,
        gate,
        WriterConfig::default(),
        fixture.root.clone(),
        policy_gate,
    )
    .expect("start restore profile")
}

fn dispatch_switch(
    dispatcher: &RestoreControlDispatcher,
    fixture: &RestoreFixture,
    key: &str,
    expected_gen: &str,
    expected_epoch: u64,
    target_gen: &str,
    authority: &TrustedRecoveryAuthority,
) -> RollbackOutcome {
    let k = op_key(key);
    let cmd = RollbackCommand::new(
        fixture.channel.clone(),
        ctx_for(&fixture.owner, &fixture.profile, 1),
        k.clone(),
        switch_request(expected_gen, expected_epoch, target_gen),
        authority.clone(),
    )
    .expect("build rollback command");
    dispatcher.dispatch_rollback(control_spec(&fixture.profile, &k), cmd)
}

fn table_count(store: &mut ProfileStorage, sql: &str) -> i64 {
    store
        .with_transaction(|tx| tx.query_row(sql, &[])?.get_i64(0))
        .expect("count rows")
}

fn atomic_meta(store: &mut ProfileStorage) -> (i64, i64) {
    store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT used_bytes, next_event_seq FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
                &[],
            )?;
            Ok((row.get_i64(0)?, row.get_i64(1)?))
        })
        .expect("read atomic meta")
}

pub(super) fn boot_confirm_via_writer(
    profile: &RestoreProfile,
    fixture: &RestoreFixture,
    key_prefix: &str,
) {
    let begin_key = op_key(&format!("{key_prefix}-begin-00001"));
    let decision = profile
        .boot_begin(
            fixture.channel.clone(),
            trusted_core(),
            begin_key,
            fixture.authority.clone(),
        )
        .expect("boot begin via writer");
    assert!(!decision.admission_open);
    let gen_id = decision
        .generation
        .as_ref()
        .expect("boot generation")
        .generation_id()
        .to_owned();
    let confirm_key = op_key(&format!("{key_prefix}-confm-00001"));
    let confirmed = profile
        .confirm_boot(
            fixture.channel.clone(),
            trusted_core(),
            confirm_key,
            ConfirmBootRequest {
                generation_id: gen_id,
                attempt_epoch: decision.attempt_epoch,
                attempt_sequence: decision.attempt_sequence,
            },
            fixture.authority.clone(),
        )
        .expect("confirm boot via writer");
    assert!(confirmed.admission_open);
}

#[test]
fn rollback_replay_returns_original_receipt_and_key_conflict_rejects() {
    let fixture = RestoreFixture::new("replay-conflict");
    let (policy_store, _secret, _now_ms) = setup_policy_store(&fixture);
    let mut store = init_atomic_and_restore(&fixture, true);
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch SAFE -> A");
    boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    store.close().expect("close seeded store");

    let gate = AdmissionGate::new();
    let profile = start_restore_profile(
        fixture.open_existing(),
        gate.clone(),
        &fixture,
        Arc::clone(&policy_store),
    );
    let dispatcher = profile.control_dispatcher();

    let first = match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000001",
        A_ID,
        2,
        B_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Committed {
            receipt,
            replayed,
            timings,
            ..
        } => {
            assert!(!replayed);
            assert!(timings.is_some());
            receipt
        }
        other => panic!("expected committed switch A -> B, got {other:?}"),
    };
    assert_eq!(first.previous_generation_id, A_ID);
    assert_eq!(first.previous_epoch, 2);
    assert_eq!(first.active_generation_id, B_ID);
    assert_eq!(first.verified_generation_id, A_ID);
    assert_eq!(first.generation_epoch, 3);
    assert!(!first.admission_open);
    assert!(first.epoch_still_current);
    assert_eq!(first.journal_seq, 1);
    assert_eq!(first.outbox_event_id, "evt:1");

    // Same key and identical request replays the original receipt without mutation.
    let replayed = match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000001",
        A_ID,
        2,
        B_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Committed {
            receipt, replayed, ..
        } => {
            assert!(replayed);
            receipt
        }
        other => panic!("expected replayed receipt, got {other:?}"),
    };
    assert_eq!(replayed, first);

    // Same key with a different target is rejected as IdempotencyConflict.
    match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000001",
        A_ID,
        2,
        A_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(error, RestoreCommandError::IdempotencyConflict);
        }
        other => panic!("expected IdempotencyConflict for changed target, got {other:?}"),
    }

    // Same key with a different params_schema_version is also rejected.
    let conflict_key = op_key("opk-restore-switch-000000001");
    let conflict_cmd = RollbackCommand::new(
        fixture.channel.clone(),
        ctx_for(&fixture.owner, &fixture.profile, 1),
        conflict_key.clone(),
        switch_request(A_ID, 2, B_ID),
        fixture.authority.clone(),
    )
    .expect("build schema conflict command")
    .with_params_schema_version(2)
    .expect("set schema version 2");
    match dispatcher.dispatch_rollback(control_spec(&fixture.profile, &conflict_key), conflict_cmd)
    {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(error, RestoreCommandError::IdempotencyConflict);
        }
        other => panic!("expected IdempotencyConflict for schema version, got {other:?}"),
    }

    // Close admission gate: NewCommand is blocked while Control reserve still executes.
    gate.close_admissions();
    assert_eq!(
        profile.check_epoch(
            fixture.channel.clone(),
            SourceId::peer("peer-check").expect("peer source"),
            op_key("opk-check-closed-gate-000001"),
            EpochCheckRequest {
                expected_generation_id: B_ID.to_owned(),
                expected_epoch: 3,
            },
            WorkClass::NewCommand,
            None,
        ),
        Err(RestoreCommandError::Queue(QueueError::AdmissionClosed))
    );

    // Move B (3) -> A (4) with a new key while gate is closed (reserved Control lane).
    let moved_back = match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000002",
        B_ID,
        3,
        A_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Committed {
            receipt, replayed, ..
        } => {
            assert!(!replayed);
            receipt
        }
        other => panic!("expected control rollback B -> A with closed gate, got {other:?}"),
    };
    assert_eq!(moved_back.generation_epoch, 4);
    assert_eq!(moved_back.active_generation_id, A_ID);
    assert!(!moved_back.admission_open);

    // Replay of key 1 after epoch moved to 4 returns original receipt marked not current.
    let stale_replay = match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000001",
        A_ID,
        2,
        B_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Committed {
            receipt, replayed, ..
        } => {
            assert!(replayed);
            receipt
        }
        other => panic!("expected stale replay receipt, got {other:?}"),
    };
    assert_eq!(stale_replay.generation_epoch, 3);
    assert_eq!(stale_replay.active_generation_id, B_ID);
    assert!(!stale_replay.admission_open);
    assert!(!stale_replay.epoch_still_current);

    // Stale recovery authority index is rejected on replay.
    let stale_authority = fixture.authority_with(AuthoritySpec {
        index_version: 14,
        ..AuthoritySpec::default()
    });
    match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000001",
        A_ID,
        2,
        B_ID,
        &stale_authority,
    ) {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(
                error,
                RestoreCommandError::Restore("metadata_rollback".to_owned())
            );
        }
        other => panic!("expected metadata_rollback on stale replay, got {other:?}"),
    }

    // Revoking Cedar scope blocks both replay and fresh rollback.
    policy_store
        .revoke(RevocationTarget::Scope(POLICY_SCOPE.to_owned()))
        .expect("revoke cedar scope");
    match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-restore-switch-000000001",
        A_ID,
        2,
        B_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(error, RestoreCommandError::PolicyDenied);
        }
        other => panic!("expected PolicyDenied after Cedar scope revoke, got {other:?}"),
    }

    profile.shutdown_drain().expect("shutdown restore profile");

    // Verify exact DB counts and revocation check on authority table too.
    let mut reopened = fixture.open_existing();
    reopened.verify_integrity().expect("integrity check");
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM restore_journal;"),
        2
    );
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM atomic_receipts;"),
        2
    );
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM atomic_outbox;"),
        2
    );
    let outbox_topic = reopened
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT topic, delivery_state FROM atomic_outbox WHERE event_id = 'evt:1';",
                &[],
            )?;
            Ok((row.get_text(0)?.to_owned(), row.get_text(1)?.to_owned()))
        })
        .expect("read outbox row");
    assert_eq!(
        outbox_topic,
        (RESTORE_OUTBOX_TOPIC.to_owned(), "not_sent".to_owned())
    );
    let state = run_state(&mut reopened, &fixture.channel).expect("final state");
    assert_eq!(state.active_generation_id, A_ID);
    assert_eq!(state.generation_epoch, 4);
    assert!(!state.admission_open);

    // Revoking atomic_authority also blocks replay on a fresh policy store.
    reopened
        .with_transaction(|tx| {
            set_authority_tx(
                tx,
                &fixture.owner,
                &fixture.profile,
                RESTORE_METHOD_SWITCH,
                2,
                true,
            )
        })
        .expect("revoke restore authority");
    reopened.close().expect("close reopened");

    let (fresh_policy, _, _) = setup_policy_store_at(&fixture, "cedar-revocations-fresh.json");
    let profile2 = start_restore_profile(
        fixture.open_existing(),
        AdmissionGate::new(),
        &fixture,
        fresh_policy,
    );
    let revoked_key = op_key("opk-restore-switch-000000001");
    let revoked_cmd = RollbackCommand::new(
        fixture.channel.clone(),
        ctx_for(&fixture.owner, &fixture.profile, 2),
        revoked_key.clone(),
        switch_request(A_ID, 2, B_ID),
        fixture.authority.clone(),
    )
    .expect("build revoked replay command");
    match profile2
        .control_dispatcher()
        .dispatch_rollback(control_spec(&fixture.profile, &revoked_key), revoked_cmd)
    {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(error, RestoreCommandError::PolicyDenied);
        }
        other => panic!("expected PolicyDenied after authority revoke, got {other:?}"),
    }
    profile2.shutdown_drain().expect("shutdown profile2");
}

#[test]
fn rollback_cas_single_winner_foreign_owner_rejected_and_second_profile_isolated() {
    let alpha = RestoreFixture::new("cas-writer-alpha");
    let beta = RestoreFixture::new("cas-writer-beta");
    let (policy_alpha, _, _) = setup_policy_store(&alpha);
    let (policy_beta, _, _) = setup_policy_store(&beta);

    let mut alpha_store = init_atomic_and_restore(&alpha, true);
    run_switch(
        &mut alpha_store,
        &alpha.channel,
        &alpha.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &alpha.authority,
    )
    .expect("alpha SAFE -> A");
    boot_and_confirm(
        &mut alpha_store,
        &alpha.channel,
        &alpha.root,
        &alpha.authority,
    );
    // Seed authority row even for a foreign owner to prove restore_meta owner check rejects it.
    alpha_store
        .with_transaction(|tx| {
            set_authority_tx(
                tx,
                "owner-synthetic-foreign",
                &alpha.profile,
                RESTORE_METHOD_SWITCH,
                1,
                false,
            )
        })
        .expect("seed foreign authority");
    alpha_store.close().expect("close alpha");

    let beta_store = init_atomic_and_restore(&beta, false);
    let beta_profile = start_restore_profile(beta_store, AdmissionGate::new(), &beta, policy_beta);
    let beta_before = beta_profile
        .query_state(
            beta.channel.clone(),
            trusted_core(),
            op_key("opk-beta-state-before-00001"),
            WorkClass::Background,
            None,
        )
        .expect("beta state before");

    let alpha_profile = start_restore_profile(
        alpha.open_existing(),
        AdmissionGate::new(),
        &alpha,
        policy_alpha,
    );
    let d1 = alpha_profile.control_dispatcher();
    let d2 = alpha_profile.control_dispatcher();
    let barrier = Arc::new(Barrier::new(2));

    let k1 = op_key("opk-cas-race-target-b-000001");
    let cmd1 = RollbackCommand::new(
        alpha.channel.clone(),
        ctx_for(&alpha.owner, &alpha.profile, 1),
        k1.clone(),
        switch_request(A_ID, 2, B_ID),
        alpha.authority.clone(),
    )
    .expect("cmd1");
    let spec1 = control_spec(&alpha.profile, &k1);
    let b1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        b1.wait();
        d1.dispatch_rollback(spec1, cmd1)
    });

    let k2 = op_key("opk-cas-race-target-s-000002");
    let cmd2 = RollbackCommand::new(
        alpha.channel.clone(),
        ctx_for(&alpha.owner, &alpha.profile, 1),
        k2.clone(),
        switch_request(A_ID, 2, SAFE_ID),
        alpha.authority.clone(),
    )
    .expect("cmd2");
    let spec2 = control_spec(&alpha.profile, &k2);
    let b2 = Arc::clone(&barrier);
    let t2 = thread::spawn(move || {
        b2.wait();
        d2.dispatch_rollback(spec2, cmd2)
    });

    let o1 = t1.join().expect("thread 1 join");
    let o2 = t2.join().expect("thread 2 join");
    let mut winners = 0usize;
    let mut conflicts = 0usize;
    for outcome in [o1, o2] {
        match outcome {
            RollbackOutcome::Committed {
                receipt, replayed, ..
            } => {
                assert!(!replayed);
                assert_eq!(receipt.generation_epoch, 3);
                assert!(!receipt.admission_open);
                winners += 1;
            }
            RollbackOutcome::Refused {
                error: RestoreCommandError::FencingConflict,
                ..
            } => {
                conflicts += 1;
            }
            other => panic!("unexpected CAS outcome: {other:?}"),
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(conflicts, 1);

    let dispatcher = alpha_profile.control_dispatcher();
    // Foreign owner rejected even with matching authority row.
    let foreign_channel =
        TrustedChannel::new(alpha.profile.clone(), "owner-synthetic-foreign").expect("channel");
    let fk = op_key("opk-foreign-owner-check-0001");
    let foreign_cmd = RollbackCommand::new(
        foreign_channel,
        ctx_for("owner-synthetic-foreign", &alpha.profile, 1),
        fk.clone(),
        switch_request(B_ID, 3, A_ID),
        alpha.authority.clone(),
    )
    .expect("foreign cmd");
    match dispatcher.dispatch_rollback(control_spec(&alpha.profile, &fk), foreign_cmd) {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(error, RestoreCommandError::ForbiddenOwner);
        }
        other => panic!("expected ForbiddenOwner, got {other:?}"),
    }

    // Mismatched channel vs TrustedContext owner rejected before queue submission.
    assert_eq!(
        RollbackCommand::new(
            alpha.channel.clone(),
            ctx_for("owner-synthetic-foreign", &alpha.profile, 1),
            op_key("opk-mismatch-owner-00000001"),
            switch_request(B_ID, 3, A_ID),
            alpha.authority.clone(),
        )
        .unwrap_err(),
        RestoreCommandError::ForbiddenOwner
    );

    // Foreign profile id rejected.
    let other_profile = unique_profile("prof-other");
    let pk = op_key("opk-foreign-profile-00000001");
    let profile_cmd = RollbackCommand::new(
        TrustedChannel::new(other_profile.clone(), OWNER).expect("other channel"),
        ctx_for(OWNER, &other_profile, 1),
        pk.clone(),
        switch_request(B_ID, 3, A_ID),
        alpha.authority.clone(),
    )
    .expect("profile mismatch cmd");
    match dispatcher.dispatch_rollback(control_spec(&other_profile, &pk), profile_cmd) {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(error, RestoreCommandError::ProfileMismatch);
        }
        other => panic!("expected ProfileMismatch, got {other:?}"),
    }

    // Untrusted peer cannot submit on the reserved Control lane.
    let peer_key = op_key("opk-peer-control-denied-0001");
    let mut peer_spec = control_spec(&alpha.profile, &peer_key);
    peer_spec.source_id = SourceId::peer("untrusted-peer").expect("peer source");
    let peer_cmd = RollbackCommand::new(
        alpha.channel.clone(),
        ctx_for(&alpha.owner, &alpha.profile, 1),
        peer_key,
        switch_request(B_ID, 3, A_ID),
        alpha.authority.clone(),
    )
    .expect("peer cmd");
    match dispatcher.dispatch_rollback(peer_spec, peer_cmd) {
        RollbackOutcome::Refused { error, .. } => {
            assert_eq!(
                error,
                RestoreCommandError::Queue(QueueError::UnauthorizedControl)
            );
        }
        other => panic!("expected UnauthorizedControl, got {other:?}"),
    }

    // Non-Control work class is rejected by the reserved control dispatcher.
    let wrong_class_key = op_key("opk-wrong-class-denied-00001");
    let mut wrong_spec = control_spec(&alpha.profile, &wrong_class_key);
    wrong_spec.work_class = WorkClass::NewCommand;
    let wrong_cmd = RollbackCommand::new(
        alpha.channel.clone(),
        ctx_for(&alpha.owner, &alpha.profile, 1),
        wrong_class_key,
        switch_request(B_ID, 3, A_ID),
        alpha.authority.clone(),
    )
    .expect("wrong class cmd");
    match dispatcher.dispatch_rollback(wrong_spec, wrong_cmd) {
        RollbackOutcome::Refused {
            error: RestoreCommandError::Queue(QueueError::InvalidWorkSpec(_)),
            ..
        } => {}
        other => panic!("expected InvalidWorkSpec for non-Control class, got {other:?}"),
    }

    // Beta profile remains untouched.
    let beta_after = beta_profile
        .query_state(
            beta.channel.clone(),
            trusted_core(),
            op_key("opk-beta-state-after-000001"),
            WorkClass::Background,
            None,
        )
        .expect("beta state after");
    assert_eq!(beta_before, beta_after);
    assert_eq!(beta_after.active_generation_id, SAFE_ID);
    assert_eq!(beta_after.generation_epoch, 1);

    alpha_profile.shutdown_drain().expect("shutdown alpha");
    beta_profile.shutdown_drain().expect("shutdown beta");

    let mut alpha_reopened = alpha.open_existing();
    alpha_reopened.verify_integrity().expect("alpha integrity");
    assert_eq!(
        table_count(&mut alpha_reopened, "SELECT COUNT(*) FROM restore_journal;"),
        1
    );
    assert_eq!(
        table_count(&mut alpha_reopened, "SELECT COUNT(*) FROM atomic_receipts;"),
        1
    );
    assert_eq!(
        table_count(&mut alpha_reopened, "SELECT COUNT(*) FROM atomic_outbox;"),
        1
    );
    alpha_reopened.close().expect("close alpha reopened");
}

#[test]
fn rollback_a_b_a_grows_epoch_rejects_old_consent_and_preserves_history_and_cedar() {
    let fixture = RestoreFixture::new("abba-nonrollback");
    let (policy_store, secret, now_ms) = setup_policy_store(&fixture);
    let mut store = init_atomic_and_restore(&fixture, true);
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("SAFE -> A");
    boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );

    // Seed real #102 task, authority, budget, plus independent emergency block & reserve tables.
    let task_id = TaskId::new("task-restore-1").expect("task id");
    store
        .with_transaction(|tx| {
            seed_task_state_tx(
                tx,
                &fixture.owner,
                &fixture.profile,
                &TaskSeed::new(task_id.clone(), 1, true),
            )?;
            set_authority_tx(
                tx,
                &fixture.owner,
                &fixture.profile,
                ATOMIC_METHOD_APPEND_JOURNAL,
                1,
                false,
            )?;
            tx.execute(
                "UPDATE atomic_budget SET remaining_units = 100 WHERE singleton_id = 1;",
                &[],
            )?;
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
            tx.execute(
                "CREATE TABLE synthetic_open_reserves (
                    reserve_id TEXT PRIMARY KEY,
                    amount_units INTEGER NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "CREATE TABLE synthetic_consents (
                    consent_id TEXT PRIMARY KEY,
                    generation_id TEXT NOT NULL,
                    generation_epoch INTEGER NOT NULL,
                    build_digest_sha256 TEXT NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_consents
                    (consent_id, generation_id, generation_epoch, build_digest_sha256)
                 VALUES ('consent-a-first', ?1, 2, ?2);",
                &[
                    SqlValue::Text(A_ID.to_owned()),
                    SqlValue::Text(fixture.a.digest_sha256.clone()),
                ],
            )?;
            Ok(())
        })
        .expect("seed history tables");
    store.close().expect("close before atomic append");

    // Append a real #102 journal entry + receipt + outbox + budget spend.
    let atomic_profile = AtomicProfile::start(
        fixture.open_existing(),
        AdmissionGate::new(),
        WriterConfig::default(),
    )
    .expect("start atomic profile");
    let entry = TaskJournalEntry {
        entry_id: "j-first-a".to_owned(),
        task_id,
        step_index: 1,
        fencing_epoch: FencingEpoch::new(1),
        actor_role: ActorRole::Executor,
        summary: "prior action before rollback".to_owned(),
        artifacts: Vec::new(),
        verdict: None,
        timestamp_ms: 1_734_437_215_000,
    };
    let mut params = serde_json::to_value(&entry).expect("entry json");
    params["expected_task_version"] = serde_json::json!(1);
    let append_key = "opk-atomic-journal-000000001";
    let frame = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": params,
        "operation_key": append_key,
        "params_schema_version": 1,
    })
    .to_string();
    let prepared_append = prepare_append_journal_frame(
        frame.as_bytes(),
        ctx_for(&fixture.owner, &fixture.profile, 1),
    )
    .expect("prepare append frame");
    let append_spec = WorkSpec {
        profile_id: fixture.profile.clone(),
        source_id: trusted_core(),
        work_class: WorkClass::NewCommand,
        operation_key: prepared_append.operation_key().clone(),
        ordering_key: None,
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    };
    match atomic_profile.submit_append_journal(append_spec, prepared_append, Some(MAX_FRAME_BYTES))
    {
        AtomicOutcome::Committed { replayed, .. } => assert!(!replayed),
        other => panic!("expected atomic append commit, got {other:?}"),
    }
    atomic_profile
        .shutdown_drain()
        .expect("shutdown atomic profile");

    // Apply open reserve, extra spend, permission revocation, emergency block, and Cedar changes.
    let mut store = fixture.open_existing();
    store
        .with_transaction(|tx| {
            tx.execute(
                "INSERT INTO synthetic_open_reserves (reserve_id, amount_units)
                 VALUES ('res-1', 15);",
                &[],
            )?;
            tx.execute(
                "UPDATE atomic_budget SET remaining_units = remaining_units - 15
                 WHERE singleton_id = 1;",
                &[],
            )?;
            set_authority_tx(
                tx,
                &fixture.owner,
                &fixture.profile,
                ATOMIC_METHOD_APPEND_JOURNAL,
                2,
                true,
            )?;
            tx.execute(
                "UPDATE synthetic_emergency_block SET blocked = 1 WHERE singleton_id = 1;",
                &[],
            )?;
            Ok(())
        })
        .expect("apply spend, reserve, revoke, and emergency block");
    store.close().expect("close before restore switches");

    policy_store
        .revoke(RevocationTarget::Grant("grant-a-first".to_owned()))
        .expect("revoke grant in Cedar");
    policy_store
        .revoke(RevocationTarget::Action("external.write".to_owned()))
        .expect("revoke action in Cedar");
    publish_bundle_v2(&policy_store, &secret, now_ms);

    let profile = start_restore_profile(
        fixture.open_existing(),
        AdmissionGate::new(),
        &fixture,
        Arc::clone(&policy_store),
    );
    let dispatcher = profile.control_dispatcher();

    // A (2) -> B (3), boot+confirm B, then return B (3) -> A (4).
    match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-abba-switch-to-b-0000001",
        A_ID,
        2,
        B_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Committed { receipt, .. } => {
            assert_eq!(receipt.generation_epoch, 3);
            assert_eq!(receipt.active_generation_id, B_ID);
            assert!(!receipt.admission_open);
        }
        other => panic!("expected A -> B commit, got {other:?}"),
    }
    boot_confirm_via_writer(&profile, &fixture, "opk-abba-b");

    match dispatch_switch(
        &dispatcher,
        &fixture,
        "opk-abba-return-to-a-0000002",
        B_ID,
        3,
        A_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Committed { receipt, .. } => {
            assert_eq!(receipt.generation_epoch, 4);
            assert_eq!(receipt.active_generation_id, A_ID);
            assert_eq!(receipt.verified_generation_id, B_ID);
            assert!(!receipt.admission_open);
        }
        other => panic!("expected B -> A commit, got {other:?}"),
    }
    boot_confirm_via_writer(&profile, &fixture, "opk-abba-a2");

    // Current epoch (A, 4) succeeds; old epochs (A, 2) and (B, 3) are rejected.
    assert!(profile
        .check_epoch(
            fixture.channel.clone(),
            trusted_core(),
            op_key("opk-check-a4-ok-000000000001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 4,
            },
            WorkClass::NewCommand,
            None,
        )
        .is_ok());
    assert_eq!(
        profile.check_epoch(
            fixture.channel.clone(),
            trusted_core(),
            op_key("opk-check-a2-denied-00000001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::NewCommand,
            None,
        ),
        Err(RestoreCommandError::FencingConflict)
    );
    assert_eq!(
        profile.check_epoch(
            fixture.channel.clone(),
            trusted_core(),
            op_key("opk-check-b3-denied-00000001"),
            EpochCheckRequest {
                expected_generation_id: B_ID.to_owned(),
                expected_epoch: 3,
            },
            WorkClass::NewCommand,
            None,
        ),
        Err(RestoreCommandError::FencingConflict)
    );
    profile.shutdown_drain().expect("shutdown restore profile");

    let mut reopened = fixture.open_existing();
    reopened
        .verify_integrity()
        .expect("integrity after A->B->A");
    // Old consent bound to first A fails fencing even though build digest matches.
    let (consent_gen, consent_epoch, consent_digest) = reopened
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT generation_id, generation_epoch, build_digest_sha256
                 FROM synthetic_consents WHERE consent_id = 'consent-a-first';",
                &[],
            )?;
            Ok((
                row.get_text(0)?.to_owned(),
                u64::try_from(row.get_i64(1)?).expect("epoch"),
                row.get_text(2)?.to_owned(),
            ))
        })
        .expect("read stored consent");
    assert_eq!(consent_digest, fixture.a.digest_sha256);
    expect_code(
        run_check_epoch(&mut reopened, &fixture.channel, &consent_gen, consent_epoch),
        "fencing_conflict",
    );

    // Budgets, reserves, revocations, emergency block, dedup, outbox, and journals preserved.
    let (remaining_units, reserve_amount, revoked_state, blocked, prior_journal_count) = reopened
        .with_transaction(|tx| {
            let budget = tx
                .query_row(
                    "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            let reserve = tx
                .query_row(
                    "SELECT amount_units FROM synthetic_open_reserves
                     WHERE reserve_id = 'res-1';",
                    &[],
                )?
                .get_i64(0)?;
            let auth = tx.query_row(
                "SELECT revision, revoked FROM atomic_authority
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
                &[
                    SqlValue::Text(fixture.owner.clone()),
                    SqlValue::Text(fixture.profile.as_str().to_owned()),
                    SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                ],
            )?;
            let block = tx
                .query_row(
                    "SELECT blocked FROM synthetic_emergency_block WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            let aj = tx
                .query_row(
                    "SELECT COUNT(*) FROM atomic_journal WHERE entry_id = 'j-first-a';",
                    &[],
                )?
                .get_i64(0)?;
            Ok((
                budget,
                reserve,
                (auth.get_i64(0)?, auth.get_i64(1)?),
                block,
                aj,
            ))
        })
        .expect("verify preserved state");
    assert_eq!(remaining_units, 84);
    assert_eq!(reserve_amount, 15);
    assert_eq!(revoked_state, (2, 1));
    assert_eq!(blocked, 1);
    assert_eq!(prior_journal_count, 1);
    assert_eq!(
        table_count(
            &mut reopened,
            "SELECT COUNT(*) FROM atomic_receipts WHERE operation_key = 'opk-atomic-journal-000000001';"
        ),
        1
    );
    assert_eq!(
        table_count(
            &mut reopened,
            "SELECT COUNT(*) FROM atomic_outbox WHERE topic = 'task.journal.appended';"
        ),
        1
    );
    assert_eq!(
        table_count(
            &mut reopened,
            "SELECT COUNT(*) FROM atomic_outbox WHERE topic = 'profile.generation.switched';"
        ),
        2
    );
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM restore_journal;"),
        2
    );

    // Cedar policy store was not rolled back.
    let snap = policy_store
        .active_snapshot(now_ms)
        .expect("active cedar snapshot");
    assert_eq!(snap.generation.bundle_version, "v2");
    assert_eq!(snap.generation.bundle_sequence, 2);
    assert_eq!(snap.revocations.min_bundle_sequence, 2);
    assert_eq!(snap.revocations.revocation_epoch, 2);
    assert!(snap.revocations.revoked_grants.contains("grant-a-first"));
    assert!(snap.revocations.revoked_actions.contains("external.write"));
    reopened.close().expect("close reopened");
}

#[test]
fn rollback_failure_in_receipt_outbox_or_journal_rolls_back_pointer_cleanly() {
    let cases = [
        (
            "fail_receipt",
            "CREATE TRIGGER synthetic_fail_tx
             BEFORE INSERT ON atomic_receipts
             BEGIN SELECT RAISE(ABORT, 'synthetic-receipt-fail'); END;",
        ),
        (
            "fail_outbox",
            "CREATE TRIGGER synthetic_fail_tx
             BEFORE INSERT ON atomic_outbox
             BEGIN SELECT RAISE(ABORT, 'synthetic-outbox-fail'); END;",
        ),
        (
            "fail_journal",
            "CREATE TRIGGER synthetic_fail_tx
             BEFORE INSERT ON restore_journal
             BEGIN SELECT RAISE(ABORT, 'synthetic-journal-fail'); END;",
        ),
    ];

    for (tag, trigger_sql) in cases {
        let fixture = RestoreFixture::new(tag);
        let (policy_store, _, _) = setup_policy_store(&fixture);
        let mut store = init_atomic_and_restore(&fixture, true);
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, A_ID),
            &fixture.authority,
        )
        .expect("SAFE -> A");
        boot_and_confirm(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.authority,
        );
        let meta_before = atomic_meta(&mut store);
        store
            .with_transaction(|tx| {
                tx.execute(trigger_sql, &[])?;
                Ok(())
            })
            .expect("install failure trigger");
        store.close().expect("close before faulted rollback");

        let profile = start_restore_profile(
            fixture.open_existing(),
            AdmissionGate::new(),
            &fixture,
            Arc::clone(&policy_store),
        );
        let key = "opk-fault-rollback-000000001";
        let outcome = dispatch_switch(
            &profile.control_dispatcher(),
            &fixture,
            key,
            A_ID,
            2,
            B_ID,
            &fixture.authority,
        );
        match (tag, outcome) {
            (
                "fail_receipt" | "fail_outbox",
                RollbackOutcome::Refused {
                    // atomic::write_command_receipt and write_outbox_event pass
                    // SQLITE_CONSTRAINT_TRIGGER through map_constraint.
                    error: RestoreCommandError::InvalidParams("atomic command rejected"),
                    ..
                },
            ) => {}
            (
                "fail_journal",
                RollbackOutcome::Refused {
                    error: RestoreCommandError::Storage(StorageError::Database { message, .. }),
                    ..
                },
            ) => assert_eq!(message, "constraint violation"),
            (_, other) => panic!("unexpected rollback failure for {tag}, got {other:?}"),
        }
        profile.shutdown_drain().expect("shutdown after fault");

        // Reopen sees completely intact old generation A at epoch 2.
        let mut reopened = fixture.open_existing();
        reopened.verify_integrity().expect("integrity after fault");
        let state = run_state(&mut reopened, &fixture.channel).expect("state after fault");
        assert_eq!(state.active_generation_id, A_ID);
        assert_eq!(state.verified_generation_id, A_ID);
        assert_eq!(state.generation_epoch, 2);
        assert!(state.admission_open);
        assert_eq!(state.mode, RestoreMode::Active);
        assert_eq!(atomic_meta(&mut reopened), meta_before);
        assert_eq!(
            table_count(&mut reopened, "SELECT COUNT(*) FROM restore_journal;"),
            0
        );
        assert_eq!(
            table_count(&mut reopened, "SELECT COUNT(*) FROM atomic_receipts;"),
            0
        );
        assert_eq!(
            table_count(&mut reopened, "SELECT COUNT(*) FROM atomic_outbox;"),
            0
        );

        // Drop trigger and retry the same key: succeeds cleanly once with intact B at epoch 3.
        reopened
            .with_transaction(|tx| {
                tx.execute("DROP TRIGGER synthetic_fail_tx;", &[])?;
                Ok(())
            })
            .expect("drop trigger");
        reopened.close().expect("close before retry");

        let profile_retry = start_restore_profile(
            fixture.open_existing(),
            AdmissionGate::new(),
            &fixture,
            policy_store,
        );
        match dispatch_switch(
            &profile_retry.control_dispatcher(),
            &fixture,
            key,
            A_ID,
            2,
            B_ID,
            &fixture.authority,
        ) {
            RollbackOutcome::Committed {
                receipt, replayed, ..
            } => {
                assert!(!replayed);
                assert_eq!(receipt.active_generation_id, B_ID);
                assert_eq!(receipt.generation_epoch, 3);
                assert!(!receipt.admission_open);
            }
            other => panic!("expected clean retry after trigger drop for {tag}, got {other:?}"),
        }
        profile_retry.shutdown_drain().expect("shutdown retry");

        let mut verified = fixture.open_existing();
        verified.verify_integrity().expect("integrity after retry");
        let final_state = run_state(&mut verified, &fixture.channel).expect("final state");
        assert_eq!(final_state.active_generation_id, B_ID);
        assert_eq!(final_state.generation_epoch, 3);
        assert!(!final_state.admission_open);
        assert_eq!(
            table_count(&mut verified, "SELECT COUNT(*) FROM restore_journal;"),
            1
        );
        assert_eq!(
            table_count(&mut verified, "SELECT COUNT(*) FROM atomic_receipts;"),
            1
        );
        assert_eq!(
            table_count(&mut verified, "SELECT COUNT(*) FROM atomic_outbox;"),
            1
        );
        verified.close().expect("close verified");
    }
}

fn install_deferred_commit_failure_trigger_sql(store: &mut ProfileStorage, trigger_sql: &str) {
    store
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE synthetic_fk_parent (id INTEGER PRIMARY KEY);",
                &[],
            )?;
            tx.execute(
                "CREATE TABLE synthetic_fk_child (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER REFERENCES synthetic_fk_parent(id)
                        DEFERRABLE INITIALLY DEFERRED
                );",
                &[],
            )?;
            tx.execute(trigger_sql, &[])?;
            Ok(())
        })
        .expect("install deferred FK commit failure trigger");
}

fn install_deferred_commit_failure_trigger(store: &mut ProfileStorage) {
    install_deferred_commit_failure_trigger_sql(
        store,
        "CREATE TRIGGER synthetic_defer_commit_fail
         AFTER INSERT ON restore_journal
         BEGIN
             INSERT INTO synthetic_fk_child (parent_id) VALUES (999);
         END;",
    );
}

#[test]
fn rollback_failed_during_commit_latches_handler_and_closes_gate_until_restart() {
    // Case 1: live profile at (A, 2, admission_open = true, BootPhase::Confirmed).
    let fixture = RestoreFixture::new("commit-fail-confirmed");
    let (policy_store, _, _) = setup_policy_store(&fixture);
    let mut store = init_atomic_and_restore(&fixture, true);
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("SAFE -> A");
    boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    install_deferred_commit_failure_trigger(&mut store);
    store.close().expect("close before confirmed commit fail");

    let gate = AdmissionGate::new();
    assert!(gate.is_open());
    let profile = start_restore_profile(
        fixture.open_existing(),
        gate.clone(),
        &fixture,
        policy_store,
    );
    match dispatch_switch(
        &profile.control_dispatcher(),
        &fixture,
        "opk-commit-fail-conf-000001",
        A_ID,
        2,
        B_ID,
        &fixture.authority,
    ) {
        RollbackOutcome::Uncertain { reason, .. } => {
            assert_eq!(reason, UncertaintyReason::FailedDuringCommit);
        }
        other => panic!("expected FailedDuringCommit, got {other:?}"),
    }
    assert!(!gate.is_open());
    assert_eq!(gate.snapshot().phase, GatePhase::ClosedPendingPersist);

    assert_eq!(
        profile.check_epoch(
            fixture.channel.clone(),
            SourceId::peer("peer-after-uncertain").expect("peer source"),
            op_key("opk-check-new-after-fail-01"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::NewCommand,
            None,
        ),
        Err(RestoreCommandError::Queue(QueueError::AdmissionClosed))
    );
    assert_eq!(
        profile.check_epoch(
            fixture.channel.clone(),
            trusted_core(),
            op_key("opk-check-ctrl-after-fail-1"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::Control,
            None,
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );

    // Intervening read must not clear the latch even though SQLite rolled back to (A, 2, open).
    let state_live = profile
        .query_state(
            fixture.channel.clone(),
            trusted_core(),
            op_key("opk-state-after-fail-000001"),
            WorkClass::Control,
            None,
        )
        .expect("query state after failed commit");
    assert_eq!(state_live.active_generation_id, A_ID);
    assert_eq!(state_live.generation_epoch, 2);
    assert!(state_live.admission_open);
    assert_eq!(state_live.boot_phase, BootPhase::Confirmed);
    assert_eq!(
        profile.check_epoch(
            fixture.channel.clone(),
            trusted_core(),
            op_key("opk-check-ctrl-after-state1"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::Control,
            None,
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    profile.shutdown_drain().expect("shutdown after case 1");

    let mut reopened = fixture.open_existing();
    reopened.verify_integrity().expect("integrity after case 1");
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM restore_journal;"),
        0
    );
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM atomic_receipts;"),
        0
    );
    assert_eq!(
        table_count(&mut reopened, "SELECT COUNT(*) FROM atomic_outbox;"),
        0
    );
    reopened
        .with_transaction(|tx| {
            tx.execute("DROP TRIGGER synthetic_defer_commit_fail;", &[])?;
            Ok(())
        })
        .expect("drop trigger case 1");
    let (_, confirmed_after_restart) = boot_and_confirm(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert!(confirmed_after_restart.admission_open);
    assert_eq!(confirmed_after_restart.active_generation_id, A_ID);
    assert_eq!(confirmed_after_restart.generation_epoch, 2);
    run_check_epoch(&mut reopened, &fixture.channel, A_ID, 2)
        .expect("check_epoch allowed after restart reconciliation");
    reopened.close().expect("close reopened case 1");

    // Case 2: initial phase BootPhase::Started; confirm_boot must stay blocked after uncertain tx.
    let started_fixture = RestoreFixture::new("commit-fail-started");
    let (started_policy, _, _) = setup_policy_store(&started_fixture);
    let mut started_store = init_atomic_and_restore(&started_fixture, true);
    run_switch(
        &mut started_store,
        &started_fixture.channel,
        &started_fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &started_fixture.authority,
    )
    .expect("SAFE -> A for started case");
    let started_decision = run_boot_begin(
        &mut started_store,
        &started_fixture.channel,
        &started_fixture.root,
        &started_fixture.authority,
    )
    .expect("boot begin leaving Started phase");
    assert!(!started_decision.admission_open);
    install_deferred_commit_failure_trigger(&mut started_store);
    started_store
        .close()
        .expect("close before started commit fail");

    let started_gate = AdmissionGate::new();
    let started_profile = start_restore_profile(
        started_fixture.open_existing(),
        started_gate.clone(),
        &started_fixture,
        started_policy,
    );
    match dispatch_switch(
        &started_profile.control_dispatcher(),
        &started_fixture,
        "opk-commit-fail-start-00001",
        A_ID,
        2,
        B_ID,
        &started_fixture.authority,
    ) {
        RollbackOutcome::Uncertain { reason, .. } => {
            assert_eq!(reason, UncertaintyReason::FailedDuringCommit);
        }
        other => panic!("expected FailedDuringCommit in Started case, got {other:?}"),
    }
    assert!(!started_gate.is_open());
    assert_eq!(
        started_gate.snapshot().phase,
        GatePhase::ClosedPendingPersist
    );
    assert_eq!(
        started_profile.confirm_boot(
            started_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-confirm-after-fail-0001"),
            ConfirmBootRequest {
                generation_id: A_ID.to_owned(),
                attempt_epoch: started_decision.attempt_epoch,
                attempt_sequence: started_decision.attempt_sequence,
            },
            started_fixture.authority.clone(),
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    assert_eq!(
        started_profile.check_epoch(
            started_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-check-started-fail-0001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::Control,
            None,
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    started_profile
        .shutdown_drain()
        .expect("shutdown after case 2");

    let mut reopened_started = started_fixture.open_existing();
    reopened_started
        .verify_integrity()
        .expect("integrity after case 2");
    let st = run_state(&mut reopened_started, &started_fixture.channel).expect("state case 2");
    assert_eq!(st.active_generation_id, A_ID);
    assert_eq!(st.generation_epoch, 2);
    assert!(!st.admission_open);
    assert_eq!(st.boot_phase, BootPhase::Started);
    assert_eq!(
        table_count(
            &mut reopened_started,
            "SELECT COUNT(*) FROM restore_journal;"
        ),
        0
    );
    assert_eq!(
        table_count(
            &mut reopened_started,
            "SELECT COUNT(*) FROM atomic_receipts;"
        ),
        0
    );
    assert_eq!(
        table_count(&mut reopened_started, "SELECT COUNT(*) FROM atomic_outbox;"),
        0
    );
    reopened_started
        .with_transaction(|tx| {
            tx.execute("DROP TRIGGER synthetic_defer_commit_fail;", &[])?;
            Ok(())
        })
        .expect("drop trigger case 2");
    let (_, recovered_started) = boot_and_confirm(
        &mut reopened_started,
        &started_fixture.channel,
        &started_fixture.root,
        &started_fixture.authority,
    );
    assert!(recovered_started.admission_open);
    assert_eq!(recovered_started.active_generation_id, A_ID);
    assert_eq!(recovered_started.generation_epoch, 2);
    reopened_started.close().expect("close reopened case 2");
}

#[test]
fn boot_commands_failed_during_commit_latch_handler_and_close_gate_until_restart() {
    let boot_update_trigger = "CREATE TRIGGER synthetic_defer_commit_fail
         AFTER UPDATE ON restore_boot
         BEGIN
             INSERT INTO synthetic_fk_child (parent_id) VALUES (999);
         END;";
    let uncertain_err = RestoreCommandError::Storage(StorageError::TransactionFailed(
        "restore:uncertain:FailedDuringCommit".to_owned(),
    ));

    // Case 1: ConfirmBoot hits FailedDuringCommit from BootPhase::Started.
    let confirm_fixture = RestoreFixture::new("commit-fail-confirm-boot");
    let (confirm_policy, _, _) = setup_policy_store(&confirm_fixture);
    let mut confirm_store = init_atomic_and_restore(&confirm_fixture, true);
    run_switch(
        &mut confirm_store,
        &confirm_fixture.channel,
        &confirm_fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &confirm_fixture.authority,
    )
    .expect("SAFE -> A for confirm_boot commit fail");
    let started_decision = run_boot_begin(
        &mut confirm_store,
        &confirm_fixture.channel,
        &confirm_fixture.root,
        &confirm_fixture.authority,
    )
    .expect("boot begin leaving Started phase");
    assert!(!started_decision.admission_open);
    install_deferred_commit_failure_trigger_sql(&mut confirm_store, boot_update_trigger);
    confirm_store
        .close()
        .expect("close before confirm_boot commit fail");

    let confirm_gate = AdmissionGate::new();
    assert!(confirm_gate.is_open());
    let confirm_profile = start_restore_profile(
        confirm_fixture.open_existing(),
        confirm_gate.clone(),
        &confirm_fixture,
        confirm_policy,
    );
    assert_eq!(
        confirm_profile.confirm_boot(
            confirm_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-confirm-commit-fail-001"),
            ConfirmBootRequest {
                generation_id: A_ID.to_owned(),
                attempt_epoch: started_decision.attempt_epoch,
                attempt_sequence: started_decision.attempt_sequence,
            },
            confirm_fixture.authority.clone(),
        ),
        Err(uncertain_err.clone())
    );
    assert!(!confirm_gate.is_open());
    assert_eq!(
        confirm_gate.snapshot().phase,
        GatePhase::ClosedPendingPersist
    );
    assert_eq!(
        confirm_profile.check_epoch(
            confirm_fixture.channel.clone(),
            SourceId::peer("peer-confirm-fail").expect("peer source"),
            op_key("opk-confirm-check-new-0001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::NewCommand,
            None,
        ),
        Err(RestoreCommandError::Queue(QueueError::AdmissionClosed))
    );
    assert_eq!(
        confirm_profile.check_epoch(
            confirm_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-confirm-check-ctrl-001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::Control,
            None,
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    let confirm_state = confirm_profile
        .query_state(
            confirm_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-confirm-state-after-01"),
            WorkClass::Control,
            None,
        )
        .expect("query state after confirm_boot commit fail");
    assert_eq!(confirm_state.active_generation_id, A_ID);
    assert_eq!(confirm_state.generation_epoch, 2);
    assert!(!confirm_state.admission_open);
    assert_eq!(confirm_state.boot_phase, BootPhase::Started);
    assert_eq!(
        confirm_profile.confirm_boot(
            confirm_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-confirm-retry-latched-1"),
            ConfirmBootRequest {
                generation_id: A_ID.to_owned(),
                attempt_epoch: started_decision.attempt_epoch,
                attempt_sequence: started_decision.attempt_sequence,
            },
            confirm_fixture.authority.clone(),
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    assert_eq!(
        confirm_profile.boot_begin(
            confirm_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-begin-after-confirm-f1"),
            confirm_fixture.authority.clone(),
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    confirm_profile
        .shutdown_drain()
        .expect("shutdown confirm_boot commit fail profile");

    let mut reopened_confirm = confirm_fixture.open_existing();
    reopened_confirm
        .verify_integrity()
        .expect("integrity after confirm_boot commit fail");
    let st_confirm =
        run_state(&mut reopened_confirm, &confirm_fixture.channel).expect("state after confirm");
    assert_eq!(st_confirm.active_generation_id, A_ID);
    assert_eq!(st_confirm.generation_epoch, 2);
    assert!(!st_confirm.admission_open);
    assert_eq!(st_confirm.boot_phase, BootPhase::Started);
    reopened_confirm
        .with_transaction(|tx| {
            tx.execute("DROP TRIGGER synthetic_defer_commit_fail;", &[])?;
            Ok(())
        })
        .expect("drop trigger confirm case");
    let (_, recovered_confirm) = boot_and_confirm(
        &mut reopened_confirm,
        &confirm_fixture.channel,
        &confirm_fixture.root,
        &confirm_fixture.authority,
    );
    assert!(recovered_confirm.admission_open);
    run_check_epoch(&mut reopened_confirm, &confirm_fixture.channel, A_ID, 2)
        .expect("check_epoch allowed after confirm_boot restart reconciliation");
    reopened_confirm.close().expect("close reopened confirm");

    // Case 2: BootBegin hits FailedDuringCommit from BootPhase::Confirmed (admission_open = true).
    let begin_fixture = RestoreFixture::new("commit-fail-boot-begin");
    let (begin_policy, _, _) = setup_policy_store(&begin_fixture);
    let mut begin_store = init_atomic_and_restore(&begin_fixture, true);
    run_switch(
        &mut begin_store,
        &begin_fixture.channel,
        &begin_fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &begin_fixture.authority,
    )
    .expect("SAFE -> A for boot_begin commit fail");
    boot_and_confirm(
        &mut begin_store,
        &begin_fixture.channel,
        &begin_fixture.root,
        &begin_fixture.authority,
    );
    install_deferred_commit_failure_trigger_sql(&mut begin_store, boot_update_trigger);
    begin_store
        .close()
        .expect("close before boot_begin commit fail");

    let begin_gate = AdmissionGate::new();
    assert!(begin_gate.is_open());
    let begin_profile = start_restore_profile(
        begin_fixture.open_existing(),
        begin_gate.clone(),
        &begin_fixture,
        begin_policy,
    );
    assert_eq!(
        begin_profile.boot_begin(
            begin_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-boot-begin-fail-000001"),
            begin_fixture.authority.clone(),
        ),
        Err(uncertain_err)
    );
    assert!(!begin_gate.is_open());
    assert_eq!(begin_gate.snapshot().phase, GatePhase::ClosedPendingPersist);
    assert_eq!(
        begin_profile.check_epoch(
            begin_fixture.channel.clone(),
            SourceId::peer("peer-begin-fail").expect("peer source"),
            op_key("opk-begin-check-new-000001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::NewCommand,
            None,
        ),
        Err(RestoreCommandError::Queue(QueueError::AdmissionClosed))
    );
    assert_eq!(
        begin_profile.check_epoch(
            begin_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-begin-check-ctrl-00001"),
            EpochCheckRequest {
                expected_generation_id: A_ID.to_owned(),
                expected_epoch: 2,
            },
            WorkClass::Control,
            None,
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    let begin_state = begin_profile
        .query_state(
            begin_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-begin-state-after-0001"),
            WorkClass::Control,
            None,
        )
        .expect("query state after boot_begin commit fail");
    assert_eq!(begin_state.active_generation_id, A_ID);
    assert_eq!(begin_state.generation_epoch, 2);
    assert!(begin_state.admission_open);
    assert_eq!(begin_state.boot_phase, BootPhase::Confirmed);
    assert_eq!(
        begin_profile.boot_begin(
            begin_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-begin-retry-latched-01"),
            begin_fixture.authority.clone(),
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    assert_eq!(
        begin_profile.confirm_boot(
            begin_fixture.channel.clone(),
            trusted_core(),
            op_key("opk-confirm-after-begin-f1"),
            ConfirmBootRequest {
                generation_id: A_ID.to_owned(),
                attempt_epoch: 2,
                attempt_sequence: begin_state.boot_attempt_sequence,
            },
            begin_fixture.authority.clone(),
        ),
        Err(RestoreCommandError::Restore("uncertain_commit".to_owned()))
    );
    begin_profile
        .shutdown_drain()
        .expect("shutdown boot_begin commit fail profile");

    let mut reopened_begin = begin_fixture.open_existing();
    reopened_begin
        .verify_integrity()
        .expect("integrity after boot_begin commit fail");
    reopened_begin
        .with_transaction(|tx| {
            tx.execute("DROP TRIGGER synthetic_defer_commit_fail;", &[])?;
            Ok(())
        })
        .expect("drop trigger begin case");
    let (_, recovered_begin) = boot_and_confirm(
        &mut reopened_begin,
        &begin_fixture.channel,
        &begin_fixture.root,
        &begin_fixture.authority,
    );
    assert!(recovered_begin.admission_open);
    run_check_epoch(&mut reopened_begin, &begin_fixture.channel, A_ID, 2)
        .expect("check_epoch allowed after boot_begin restart reconciliation");
    reopened_begin.close().expect("close reopened begin");
}
