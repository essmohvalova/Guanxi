use std::fs;
use std::process::{Command, Output};

use guanxid::storage::restore::{ArtifactPart, BootPhase, RestoreMode, MAX_BOOT_ATTEMPTS};
use guanxid::storage::{ProfileStorage, SqlValue};

use super::common::{
    assert_artifacts, assert_independent_state, boot_and_confirm, expect_code, object_path,
    run_boot_begin, run_check_epoch, run_confirm, run_init, run_load_confirmed, run_prepare,
    run_state, run_switch, seed_independent_state, seed_receipt_table, switch_request,
    RestoreFixture, A_ID, B_ID, CRASH_EXIT_CODE, HELPER_ARG_PREFIX, HELPER_ENV, SAFE_ID,
};

fn path_text(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

fn run_child(mode: &str, args: &[String]) -> Output {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "subprocess_helper_entry", "--nocapture"]);
    cmd.env(HELPER_ENV, mode);
    for (idx, value) in args.iter().enumerate() {
        cmd.env(format!("{HELPER_ARG_PREFIX}{idx}"), value.as_str());
    }
    cmd.output().expect("spawn restore helper child")
}

fn assert_abrupt_crash(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(CRASH_EXIT_CODE),
        "helper must terminate via process::exit without destructors; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn build_count(store: &mut ProfileStorage, generation_id: &str) -> i64 {
    store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT count(*) FROM restore_build WHERE generation_id = ?1;",
                &[SqlValue::Text(generation_id.to_owned())],
            )?;
            row.get_i64(0)
        })
        .expect("count restore builds")
}

fn receipt_count(store: &mut ProfileStorage) -> i64 {
    store
        .with_transaction(|tx| {
            let row = tx.query_row("SELECT count(*) FROM test_receipts;", &[])?;
            row.get_i64(0)
        })
        .expect("count receipts")
}

fn base_args(fixture: &RestoreFixture) -> Vec<String> {
    vec![
        path_text(&fixture.db_path),
        fixture.profile.as_str().to_owned(),
        fixture.owner.clone(),
        path_text(&fixture.root),
        fixture.key_byte.to_string(),
    ]
}

#[test]
fn crash_after_prepare_artifacts_before_commit_keeps_old_state_and_reuses_objects() {
    let fixture = RestoreFixture::new("crash-prepare");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    store.close().expect("close before child");

    let output = run_child("crash_after_prepare_before_commit", &base_args(&fixture));
    assert_abrupt_crash(&output);

    let theme_path = object_path(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.a,
        ArtifactPart::Theme,
    );
    let published_bytes = fs::read(&theme_path).expect("objects published before SQL commit");
    assert_eq!(
        published_bytes.as_slice(),
        fixture
            .a
            .artifacts
            .get(&ArtifactPart::Theme)
            .expect("A theme bytes")
            .as_slice()
    );

    let mut reopened = fixture.open_existing();
    let state = run_state(&mut reopened, &fixture.channel).expect("state after crash");
    assert_eq!(state.active_generation_id, SAFE_ID);
    assert_eq!(state.verified_generation_id, SAFE_ID);
    assert_eq!(state.generation_epoch, 1);
    assert_eq!(build_count(&mut reopened, A_ID), 0);

    run_prepare(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("re-prepare A reuses published immutable objects");
    assert_eq!(
        fs::read(&theme_path).expect("read reused object"),
        published_bytes
    );
    run_switch(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch A after re-prepare");
    let (_, confirmed) = boot_and_confirm(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert_eq!(confirmed.active_generation_id, A_ID);
    assert_eq!(confirmed.generation_epoch, 2);
    let loaded = run_load_confirmed(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("load A");
    assert_artifacts(&loaded, &fixture.a, 2);
    reopened.close().expect("close reopened");
}

#[test]
fn crash_before_commit_switch_rolls_back_pointer_and_receipt_witness() {
    let fixture = RestoreFixture::new("crash-before-commit");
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
    seed_receipt_table(&mut store);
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
    store.close().expect("close before child");

    let mut args = base_args(&fixture);
    args.push(A_ID.to_owned());
    args.push("2".to_owned());
    args.push(B_ID.to_owned());
    args.push("op-crash-before".to_owned());
    let output = run_child("crash_before_commit_switch", &args);
    assert_abrupt_crash(&output);

    let mut reopened = fixture.open_existing();
    let state = run_state(&mut reopened, &fixture.channel).expect("state after rollback");
    assert_eq!(state.active_generation_id, A_ID);
    assert_eq!(state.verified_generation_id, A_ID);
    assert_eq!(state.generation_epoch, 2);
    assert!(state.admission_open);
    assert_eq!(state.boot_phase, BootPhase::Confirmed);
    assert_eq!(receipt_count(&mut reopened), 0);
    assert_independent_state(&mut reopened);
    let loaded_a = run_load_confirmed(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("A remains complete");
    assert_artifacts(&loaded_a, &fixture.a, 2);

    run_switch(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &switch_request(A_ID, 2, B_ID),
        &fixture.authority,
    )
    .expect("normal switch after rollback");
    let (_, confirmed_b) = boot_and_confirm(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert_eq!(confirmed_b.active_generation_id, B_ID);
    assert_eq!(confirmed_b.generation_epoch, 3);
    assert_eq!(receipt_count(&mut reopened), 0);
    assert_independent_state(&mut reopened);
    reopened.close().expect("close reopened");
}

#[test]
fn crash_after_commit_before_response_keeps_single_activation_and_witness() {
    let fixture = RestoreFixture::new("crash-after-commit");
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
    seed_receipt_table(&mut store);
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
    store.close().expect("close before child");

    let mut args = base_args(&fixture);
    args.push(A_ID.to_owned());
    args.push("2".to_owned());
    args.push(B_ID.to_owned());
    args.push("op-switch-b".to_owned());
    let output = run_child("crash_after_commit_switch", &args);
    assert_abrupt_crash(&output);

    let mut reopened = fixture.open_existing();
    let state = run_state(&mut reopened, &fixture.channel).expect("state after committed crash");
    assert_eq!(state.active_generation_id, B_ID);
    assert_eq!(state.verified_generation_id, A_ID);
    assert_eq!(state.generation_epoch, 3);
    assert!(!state.admission_open);
    assert_eq!(state.boot_phase, BootPhase::Idle);
    assert_eq!(receipt_count(&mut reopened), 1);
    let (result_epoch, result_generation) = reopened
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT result_epoch, result_generation FROM test_receipts
                 WHERE operation_key = 'op-switch-b';",
                &[],
            )?;
            Ok((row.get_i64(0)?, row.get_text(1)?.to_owned()))
        })
        .expect("read witness result");
    assert_eq!(result_epoch, 3);
    assert_eq!(result_generation, B_ID);
    assert_independent_state(&mut reopened);

    let decision = run_boot_begin(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("boot B after crash");
    let generation = decision.generation.as_ref().expect("B bytes");
    assert_artifacts(generation, &fixture.b, 3);
    let confirmed = run_confirm(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        B_ID,
        decision.attempt_epoch,
        decision.attempt_sequence,
    )
    .expect("confirm B");
    assert_eq!(confirmed.verified_generation_id, B_ID);
    assert!(confirmed.admission_open);
    let loaded_b = run_load_confirmed(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("load B");
    assert_artifacts(&loaded_b, &fixture.b, 3);
    run_check_epoch(&mut reopened, &fixture.channel, B_ID, 3).expect("B epoch admitted");

    // Retry with the same operation key is satisfied by the committed witness without a second
    // activation; a direct stale CAS is rejected and does not advance the epoch.
    assert_eq!(receipt_count(&mut reopened), 1);
    expect_code(
        run_switch(
            &mut reopened,
            &fixture.channel,
            &fixture.root,
            &switch_request(A_ID, 2, B_ID),
            &fixture.authority,
        ),
        "fencing_conflict",
    );
    let after_retry = run_state(&mut reopened, &fixture.channel).expect("state after retry");
    assert_eq!(after_retry.active_generation_id, B_ID);
    assert_eq!(after_retry.generation_epoch, 3);
    assert_eq!(receipt_count(&mut reopened), 1);
    expect_code(
        run_check_epoch(&mut reopened, &fixture.channel, A_ID, 2),
        "fencing_conflict",
    );
    assert_independent_state(&mut reopened);
    reopened.close().expect("close reopened");
}

#[test]
fn crash_at_boot_marker_is_bounded_to_three_attempts_then_enters_safe_mode() {
    let fixture = RestoreFixture::new("crash-boot");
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
    boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    store.close().expect("close before children");

    for _ in 0..MAX_BOOT_ATTEMPTS {
        let output = run_child("crash_at_boot_start", &base_args(&fixture));
        assert_abrupt_crash(&output);
    }

    let mut reopened = fixture.open_existing();
    let pending = run_state(&mut reopened, &fixture.channel).expect("state after crashes");
    assert_eq!(pending.active_generation_id, A_ID);
    assert_eq!(pending.generation_epoch, 2);
    assert_eq!(pending.boot_phase, BootPhase::Started);
    assert_eq!(pending.consecutive_failures, MAX_BOOT_ATTEMPTS - 1);

    let safe_decision = run_boot_begin(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("threshold reached enters safe mode");
    assert_eq!(safe_decision.mode, RestoreMode::SafeMode);
    assert_eq!(safe_decision.generation_epoch, 3);
    assert!(!safe_decision.admission_open);
    let safe_generation = safe_decision
        .generation
        .as_ref()
        .expect("builtin safe bytes");
    assert_artifacts(safe_generation, &fixture.safe, 3);
    assert_eq!(
        safe_generation.artifact(ArtifactPart::Plugins),
        Some(&b"[]"[..])
    );
    let safe_state = run_state(&mut reopened, &fixture.channel).expect("safe state");
    assert_eq!(safe_state.mode, RestoreMode::SafeMode);
    assert_eq!(safe_state.active_generation_id, SAFE_ID);
    assert_eq!(safe_state.generation_epoch, 3);
    assert!(!safe_state.admission_open);
    assert_eq!(
        safe_state.last_reason.as_deref(),
        Some("boot_retry_exhausted+safe_mode")
    );
    assert_independent_state(&mut reopened);

    run_confirm(
        &mut reopened,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        SAFE_ID,
        safe_decision.attempt_epoch,
        safe_decision.attempt_sequence,
    )
    .expect("confirm builtin safe");
    expect_code(
        run_check_epoch(&mut reopened, &fixture.channel, A_ID, 2),
        "fencing_conflict",
    );
    run_check_epoch(&mut reopened, &fixture.channel, SAFE_ID, 3).expect("safe epoch admitted");
    assert_independent_state(&mut reopened);
    reopened.close().expect("close reopened");
}
