use guanxid::storage::restore::{ArtifactPart, BootPhase, RestoreMode};
use guanxid::storage::{ProfileStorage, StorageError};

use super::common::{
    assert_artifacts, assert_independent_state, boot_and_confirm, corrupt_object, expect_code,
    run_boot_begin, run_check_epoch, run_confirm, run_init, run_load_confirmed, run_prepare,
    run_state, run_switch, seed_independent_state, switch_request, AuthoritySpec, RestoreFixture,
    A_ID, B_ID, SAFE_ID,
};

fn assert_still_a_confirmed(store: &mut ProfileStorage, fixture: &RestoreFixture) {
    let state = run_state(store, &fixture.channel).expect("state");
    assert_eq!(state.active_generation_id, A_ID);
    assert_eq!(state.verified_generation_id, A_ID);
    assert_eq!(state.generation_epoch, 2);
    assert_eq!(state.mode, RestoreMode::Active);
    assert!(state.admission_open);
    assert_eq!(state.boot_phase, BootPhase::Confirmed);
}

#[test]
fn startup_corruption_enters_builtin_safe_then_protected_without_activation_or_state_reset() {
    let fixture = RestoreFixture::new("startup-faults");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    seed_independent_state(&mut store);
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch A");
    let (_, confirmed_a) = boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert!(confirmed_a.admission_open);
    assert_eq!(confirmed_a.generation_epoch, 2);

    corrupt_object(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.a,
        ArtifactPart::Theme,
    );
    store.close().expect("close before restart");

    let mut restarted = fixture.open_existing();
    let safe_decision = run_boot_begin(
        &mut restarted,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("boot detects corrupt active and enters builtin safe");
    assert_eq!(safe_decision.mode, RestoreMode::SafeMode);
    assert_eq!(safe_decision.generation_epoch, 3);
    assert!(!safe_decision.admission_open);
    let safe_generation = safe_decision
        .generation
        .as_ref()
        .expect("builtin safe verified bytes");
    assert_artifacts(safe_generation, &fixture.safe, 3);
    assert_eq!(
        safe_generation.artifact(ArtifactPart::Plugins),
        Some(&b"[]"[..])
    );
    let safe_state = run_state(&mut restarted, &fixture.channel).expect("safe state");
    assert_eq!(safe_state.mode, RestoreMode::SafeMode);
    assert_eq!(safe_state.active_generation_id, SAFE_ID);
    assert_eq!(safe_state.builtin_safe_generation_id, SAFE_ID);
    assert_eq!(safe_state.generation_epoch, 3);
    assert!(!safe_state.admission_open);
    assert_eq!(safe_state.boot_phase, BootPhase::Started);
    assert_eq!(
        safe_state.last_reason.as_deref(),
        Some("artifact_corrupt+safe_mode")
    );
    expect_code(
        run_check_epoch(&mut restarted, &fixture.channel, SAFE_ID, 3),
        "admission_closed",
    );
    assert_independent_state(&mut restarted);

    let confirmed_safe = run_confirm(
        &mut restarted,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        SAFE_ID,
        safe_decision.attempt_epoch,
        safe_decision.attempt_sequence,
    )
    .expect("confirm builtin safe");
    assert_eq!(confirmed_safe.verified_generation_id, SAFE_ID);
    assert!(confirmed_safe.admission_open);
    run_check_epoch(&mut restarted, &fixture.channel, SAFE_ID, 3)
        .expect("safe epoch admitted after confirm");
    expect_code(
        run_check_epoch(&mut restarted, &fixture.channel, A_ID, 2),
        "fencing_conflict",
    );
    assert_independent_state(&mut restarted);

    corrupt_object(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.safe,
        ArtifactPart::Theme,
    );
    restarted.close().expect("close before protected restart");

    let mut protected_store = fixture.open_existing();
    let protected = run_boot_begin(
        &mut protected_store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("boot falls closed to protected mode");
    assert_eq!(protected.mode, RestoreMode::Protected);
    assert_eq!(protected.generation_epoch, 4);
    assert!(!protected.admission_open);
    assert!(protected.generation.is_none());
    let protected_state = run_state(&mut protected_store, &fixture.channel).expect("protected");
    assert_eq!(protected_state.mode, RestoreMode::Protected);
    assert_eq!(protected_state.generation_epoch, 4);
    assert!(!protected_state.admission_open);
    assert_eq!(protected_state.boot_phase, BootPhase::Idle);
    expect_code(
        run_check_epoch(&mut protected_store, &fixture.channel, A_ID, 2),
        "protected_mode",
    );
    expect_code(
        run_confirm(
            &mut protected_store,
            &fixture.channel,
            &fixture.root,
            &fixture.authority,
            SAFE_ID,
            4,
            protected.attempt_sequence,
        ),
        "protected_mode",
    );
    let repeated = run_boot_begin(
        &mut protected_store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("repeated protected boot");
    assert_eq!(repeated.mode, RestoreMode::Protected);
    assert_eq!(repeated.generation_epoch, 4);
    assert!(repeated.generation.is_none());
    assert_independent_state(&mut protected_store);
    protected_store.close().expect("close protected");
}

#[test]
fn write_failure_rolls_back_switch_and_witness_without_mixed_generation() {
    let fixture = RestoreFixture::new("write-failure");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    seed_independent_state(&mut store);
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
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch A");
    boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert_still_a_confirmed(&mut store, &fixture);

    store
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TRIGGER synthetic_restore_fail
                 BEFORE UPDATE ON restore_meta
                 BEGIN
                     SELECT RAISE(ABORT, 'synthetic-write-failure');
                 END;",
                &[],
            )?;
            Ok(())
        })
        .expect("create failure trigger");
    let failed = run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(A_ID, 2, B_ID),
        &fixture.authority,
    );
    assert!(matches!(failed, Err(StorageError::Database { .. })));
    assert_still_a_confirmed(&mut store, &fixture);
    assert_independent_state(&mut store);
    store
        .with_transaction(|tx| {
            tx.execute("DROP TRIGGER synthetic_restore_fail;", &[])?;
            tx.execute(
                "CREATE TABLE test_write_gate (
                    op_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL CHECK(payload = 'ok')
                );",
                &[],
            )?;
            Ok(())
        })
        .expect("install witness gate");

    let request = switch_request(A_ID, 2, B_ID);
    let rejected = store.with_transaction(|tx| -> Result<(), StorageError> {
        let _ = guanxid::storage::restore::switch_tx(
            tx,
            &fixture.channel,
            &fixture.root,
            &request,
            &fixture.authority,
        )?;
        tx.execute(
            "INSERT INTO test_write_gate (op_key, payload) VALUES ('op-failed', 'bad');",
            &[],
        )?;
        Ok(())
    });
    assert!(matches!(rejected, Err(StorageError::Database { .. })));
    assert_still_a_confirmed(&mut store, &fixture);
    assert_independent_state(&mut store);

    let committed = store
        .with_transaction(
            |tx| -> Result<guanxid::storage::restore::RestoreState, StorageError> {
                let next = guanxid::storage::restore::switch_tx(
                    tx,
                    &fixture.channel,
                    &fixture.root,
                    &request,
                    &fixture.authority,
                )?;
                tx.execute(
                    "INSERT INTO test_write_gate (op_key, payload) VALUES ('op-switch-b', 'ok');",
                    &[],
                )?;
                Ok(next)
            },
        )
        .expect("commit switch with witness");
    assert_eq!(committed.active_generation_id, B_ID);
    assert_eq!(committed.generation_epoch, 3);
    let witness_epoch: i64 = store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT count(*) FROM test_write_gate WHERE op_key = 'op-switch-b';",
                &[],
            )?;
            row.get_i64(0)
        })
        .expect("read witness");
    assert_eq!(witness_epoch, 1);
    let after_commit = run_state(&mut store, &fixture.channel).expect("state after witness");
    assert_eq!(after_commit.active_generation_id, B_ID);
    assert_eq!(after_commit.generation_epoch, 3);
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &request,
            &fixture.authority,
        ),
        "fencing_conflict",
    );
    let after_conflict = run_state(&mut store, &fixture.channel).expect("state after conflict");
    assert_eq!(after_conflict.generation_epoch, 3);
    assert_independent_state(&mut store);
    store.close().expect("close");
}

#[test]
fn restart_same_sqlcipher_file_requires_new_boot_confirmation() {
    let fixture = RestoreFixture::new("restart");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    seed_independent_state(&mut store);
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch A");
    let (_, confirmed) = boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert!(confirmed.admission_open);
    let persisted_before = run_state(&mut store, &fixture.channel).expect("state before close");
    store.close().expect("close");

    let mut reopened = fixture.open_existing();
    let persisted_after = run_state(&mut reopened, &fixture.channel).expect("state after open");
    assert_eq!(persisted_before, persisted_after);
    assert_eq!(persisted_after.active_generation_id, A_ID);
    assert_eq!(persisted_after.generation_epoch, 2);

    let decision = run_boot_begin(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("new process boot begin");
    assert_eq!(decision.mode, RestoreMode::Active);
    assert!(!decision.admission_open);
    let generation = decision.generation.as_ref().expect("A bytes");
    assert_artifacts(generation, &fixture.a, 2);
    let pending = run_state(&mut reopened, &fixture.channel).expect("pending state");
    assert!(!pending.admission_open);
    assert_eq!(pending.boot_phase, BootPhase::Started);
    assert_eq!(pending.consecutive_failures, 0);
    expect_code(
        run_check_epoch(&mut reopened, &fixture.channel, A_ID, 2),
        "admission_closed",
    );
    let confirmed_again = run_confirm(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        A_ID,
        decision.attempt_epoch,
        decision.attempt_sequence,
    )
    .expect("confirm after restart");
    assert!(confirmed_again.admission_open);
    let loaded = run_load_confirmed(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("load confirmed after restart");
    assert_artifacts(&loaded, &fixture.a, 2);
    assert_independent_state(&mut reopened);
    reopened.close().expect("close reopened");
}

#[test]
fn second_boot_same_generation_epoch_rejects_stale_attempt_sequence() {
    let fixture = RestoreFixture::new("stale-seq");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch A");

    let first = run_boot_begin(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("first boot begin");
    assert_eq!(first.mode, RestoreMode::Active);
    assert_eq!(first.generation_epoch, 2);
    assert_eq!(first.attempt_epoch, 2);
    assert_eq!(
        first
            .generation
            .as_ref()
            .expect("first verified A")
            .generation_id(),
        A_ID
    );

    let second = run_boot_begin(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("second boot begin");
    assert_eq!(second.generation_epoch, 2);
    assert_eq!(second.attempt_epoch, 2);
    assert_eq!(
        second
            .generation
            .as_ref()
            .expect("second verified A")
            .generation_id(),
        A_ID
    );
    assert!(second.attempt_sequence > first.attempt_sequence);

    let before = run_state(&mut store, &fixture.channel).expect("state before stale confirm");
    assert_eq!(before.boot_phase, BootPhase::Started);
    assert_eq!(before.boot_attempt_sequence, second.attempt_sequence);
    assert!(!before.admission_open);

    expect_code(
        run_confirm(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.authority,
            A_ID,
            first.attempt_epoch,
            first.attempt_sequence,
        ),
        "boot_attempt_mismatch",
    );
    let after_reject = run_state(&mut store, &fixture.channel).expect("state after stale confirm");
    assert_eq!(after_reject, before);
    assert_eq!(after_reject.boot_phase, BootPhase::Started);
    assert!(!after_reject.admission_open);

    let confirmed = run_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        A_ID,
        second.attempt_epoch,
        second.attempt_sequence,
    )
    .expect("confirm second attempt");
    assert!(confirmed.admission_open);
    assert_eq!(confirmed.boot_phase, BootPhase::Confirmed);
    assert_eq!(confirmed.boot_attempt_sequence, second.attempt_sequence);
    run_check_epoch(&mut store, &fixture.channel, A_ID, 2).expect("second attempt admitted");
    store.close().expect("close");
}

#[test]
fn confirm_rechecks_corruption_and_revocation_before_admission() {
    let corrupt_fixture = RestoreFixture::new("confirm-corrupt");
    let mut store = corrupt_fixture.open_create();
    run_init(
        &mut store,
        &corrupt_fixture.channel,
        &corrupt_fixture.root,
        &corrupt_fixture.safe,
        &corrupt_fixture.authority,
    )
    .expect("init");
    run_prepare(
        &mut store,
        &corrupt_fixture.channel,
        &corrupt_fixture.root,
        &corrupt_fixture.a,
        &corrupt_fixture.authority,
    )
    .expect("prepare A");
    run_switch(
        &mut store,
        &corrupt_fixture.channel,
        &corrupt_fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &corrupt_fixture.authority,
    )
    .expect("switch A");
    let decision = run_boot_begin(
        &mut store,
        &corrupt_fixture.channel,
        &corrupt_fixture.root,
        &corrupt_fixture.authority,
    )
    .expect("boot begin");
    let before = run_state(&mut store, &corrupt_fixture.channel).expect("pending state");
    assert_eq!(before.boot_phase, BootPhase::Started);
    assert!(!before.admission_open);
    corrupt_object(
        &corrupt_fixture.root,
        corrupt_fixture.profile.as_str(),
        &corrupt_fixture.a,
        ArtifactPart::Theme,
    );
    expect_code(
        run_confirm(
            &mut store,
            &corrupt_fixture.channel,
            &corrupt_fixture.root,
            &corrupt_fixture.authority,
            A_ID,
            decision.attempt_epoch,
            decision.attempt_sequence,
        ),
        "artifact_corrupt",
    );
    let after = run_state(&mut store, &corrupt_fixture.channel).expect("state after reject");
    assert_eq!(after, before);
    expect_code(
        run_check_epoch(&mut store, &corrupt_fixture.channel, A_ID, 2),
        "admission_closed",
    );
    store.close().expect("close");

    let revoke_fixture = RestoreFixture::new("confirm-revoke");
    let mut store = revoke_fixture.open_create();
    run_init(
        &mut store,
        &revoke_fixture.channel,
        &revoke_fixture.root,
        &revoke_fixture.safe,
        &revoke_fixture.authority,
    )
    .expect("init");
    run_prepare(
        &mut store,
        &revoke_fixture.channel,
        &revoke_fixture.root,
        &revoke_fixture.a,
        &revoke_fixture.authority,
    )
    .expect("prepare A");
    run_switch(
        &mut store,
        &revoke_fixture.channel,
        &revoke_fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &revoke_fixture.authority,
    )
    .expect("switch A");
    let decision = run_boot_begin(
        &mut store,
        &revoke_fixture.channel,
        &revoke_fixture.root,
        &revoke_fixture.authority,
    )
    .expect("boot begin");
    let before = run_state(&mut store, &revoke_fixture.channel).expect("pending state");
    assert_eq!(before.boot_phase, BootPhase::Started);
    assert!(!before.admission_open);
    let revoking = revoke_fixture.authority_with(AuthoritySpec {
        revoked: vec![revoke_fixture.a.digest_sha256.clone()],
        ..AuthoritySpec::default()
    });
    expect_code(
        run_confirm(
            &mut store,
            &revoke_fixture.channel,
            &revoke_fixture.root,
            &revoking,
            A_ID,
            decision.attempt_epoch,
            decision.attempt_sequence,
        ),
        "revoked_build",
    );
    let after = run_state(&mut store, &revoke_fixture.channel).expect("state after reject");
    assert_eq!(after, before);
    expect_code(
        run_check_epoch(&mut store, &revoke_fixture.channel, A_ID, 2),
        "admission_closed",
    );
    store.close().expect("close");
}

#[test]
fn protective_boot_with_newer_index_persists_watermark_monotonically() {
    let fixture = RestoreFixture::new("protective-watermark");
    let old_authority = fixture.authority_with(AuthoritySpec {
        index_version: 14,
        ..AuthoritySpec::default()
    });
    let new_authority = fixture.authority_with(AuthoritySpec {
        index_version: 15,
        ..AuthoritySpec::default()
    });
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &old_authority,
    )
    .expect("init with index 14");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &old_authority,
    )
    .expect("prepare A with index 14");
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &old_authority,
    )
    .expect("switch A with index 14");
    let (_, confirmed) =
        boot_and_confirm(&mut store, &fixture.channel, &fixture.root, &old_authority);
    assert_eq!(confirmed.index_metadata_version, 14);
    corrupt_object(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.a,
        ArtifactPart::Theme,
    );
    corrupt_object(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.safe,
        ArtifactPart::Theme,
    );
    store.close().expect("close before restart");

    let mut reopened = fixture.open_existing();
    let protected = run_boot_begin(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &new_authority,
    )
    .expect("boot with newer index enters protected");
    assert_eq!(protected.mode, RestoreMode::Protected);
    assert_eq!(protected.generation_epoch, 3);
    assert!(!protected.admission_open);
    assert!(protected.generation.is_none());
    let state = run_state(&mut reopened, &fixture.channel).expect("protected state");
    assert_eq!(state.index_metadata_version, 15);
    assert_eq!(state.mode, RestoreMode::Protected);
    assert_eq!(state.generation_epoch, 3);
    assert_eq!(state.active_generation_id, A_ID);
    assert!(!state.admission_open);

    let stale = run_boot_begin(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &old_authority,
    )
    .expect("stale index remains protected");
    assert_eq!(stale.mode, RestoreMode::Protected);
    assert_eq!(stale.generation_epoch, 3);
    let after_stale = run_state(&mut reopened, &fixture.channel).expect("state after stale index");
    assert_eq!(after_stale.index_metadata_version, 15);
    assert_eq!(after_stale.mode, RestoreMode::Protected);
    assert_eq!(after_stale.generation_epoch, 3);
    assert_eq!(after_stale.active_generation_id, A_ID);
    assert!(!after_stale.admission_open);
    reopened.close().expect("close reopened");
}
