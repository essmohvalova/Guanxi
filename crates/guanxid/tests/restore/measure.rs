use std::time::{Duration, Instant};

use guanxid::storage::restore::RestoreMode;

use super::common::{
    expect_code, run_boot_begin, run_check_epoch, run_confirm, run_init, run_prepare, run_state,
    run_switch, switch_request, RestoreFixture, A_ID, B_ID, SAFE_ID,
};

const SAMPLE_COUNT: usize = 20;
const LIMIT: Duration = Duration::from_secs(1);

fn nearest_rank_percentile(samples: &[f64], percentile: usize) -> f64 {
    let mut ordered = samples.to_vec();
    ordered.sort_by(|a, b| a.partial_cmp(b).expect("finite durations"));
    let n = ordered.len();
    let rank = (percentile * n).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    ordered[idx]
}

fn duration_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn print_stats(label: &str, samples: &[f64]) {
    let mut ordered = samples.to_vec();
    ordered.sort_by(|a, b| a.partial_cmp(b).expect("finite durations"));
    let max = ordered.last().copied().unwrap_or(0.0);
    println!(
        "RESTORE_MEASURE {label}_ms p50={:.3} p95={:.3} p99={:.3} max={:.3} raw_ms={:?}",
        nearest_rank_percentile(samples, 50),
        nearest_rank_percentile(samples, 95),
        nearest_rank_percentile(samples, 99),
        max,
        samples
    );
}

#[test]
fn measure_prepared_switch_tx_and_full_path_with_durable_commit() {
    let fixture = RestoreFixture::new("measure");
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
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.b,
        &fixture.authority,
    )
    .expect("prepare B");

    // One warmup switch on the prepared builds; measured series follows below.
    let mut current = run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("warmup switch");
    let decision = run_boot_begin(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("warmup boot begin");
    let warmup_generation_id = decision
        .generation
        .as_ref()
        .expect("warmup bytes")
        .generation_id()
        .to_owned();
    run_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        &warmup_generation_id,
        decision.attempt_epoch,
        decision.attempt_sequence,
    )
    .expect("warmup confirm");

    let mut tx_samples_ms = Vec::with_capacity(SAMPLE_COUNT);
    let mut full_samples_ms = Vec::with_capacity(SAMPLE_COUNT);
    let mut tx_max = Duration::ZERO;
    let mut full_max = Duration::ZERO;
    let mut last_old: Option<(String, u64)> = None;

    for _ in 0..SAMPLE_COUNT {
        let target = if current.active_generation_id.as_str() == A_ID {
            B_ID
        } else {
            A_ID
        };
        let request = switch_request(
            &current.active_generation_id,
            current.generation_epoch,
            target,
        );
        let old_epoch = current.generation_epoch;
        let old_generation_check = current.active_generation_id.clone();
        let old_epoch_check = old_epoch;
        last_old = Some((old_generation_check.clone(), old_epoch_check));

        let full_start = Instant::now();
        let tx_start = Instant::now();
        let switched = store
            .with_transaction(|tx| {
                guanxid::storage::restore::switch_tx(
                    tx,
                    &fixture.channel,
                    &fixture.root,
                    &request,
                    &fixture.authority,
                )
            })
            .unwrap_or_else(|err| panic!("measurement switch failed: {err}"));
        let tx_elapsed = tx_start.elapsed();

        let observed = run_state(&mut store, &fixture.channel).expect("observe durable commit");
        assert_eq!(observed.active_generation_id, target);
        assert_eq!(observed.generation_epoch, old_epoch + 1);
        assert_eq!(observed.mode, RestoreMode::Active);
        assert!(!observed.admission_open);
        let old_rejected = store.with_transaction(|tx| {
            guanxid::storage::restore::check_epoch_tx(
                tx,
                &fixture.channel,
                &old_generation_check,
                old_epoch_check,
            )
        });
        expect_code(old_rejected, "admission_closed");
        let full_elapsed = full_start.elapsed();
        let observed_tx = run_check_epoch(
            &mut store,
            &fixture.channel,
            &switched.active_generation_id,
            switched.generation_epoch,
        );
        assert!(
            observed_tx.is_err(),
            "admission remains closed until explicit boot confirmation"
        );
        tx_max = tx_max.max(tx_elapsed);
        full_max = full_max.max(full_elapsed);
        tx_samples_ms.push(duration_ms(tx_elapsed));
        full_samples_ms.push(duration_ms(full_elapsed));
        current = switched;
    }

    println!(
        "RESTORE_MEASURE scope=domain_switch_tx_plus_durable_commit_and_post_commit_observation \
         samples={SAMPLE_COUNT} warmup=1 prepared_builds=2 artifact_parts=7 \
         tx_definition=with_transaction_switch_commit \
         full_definition=command_to_durable_commit_state_and_post_switch_admission_closed_check \
         measurement_errors=abort_on_failure timeouts=none timeout_mechanism=none \
         strict_limit_ms=1000"
    );
    print_stats("tx", &tx_samples_ms);
    print_stats("full", &full_samples_ms);
    let tx_violations = tx_samples_ms
        .iter()
        .filter(|sample| **sample >= 1_000.0)
        .count();
    let full_violations = full_samples_ms
        .iter()
        .filter(|sample| **sample >= 1_000.0)
        .count();
    println!(
        "RESTORE_MEASURE strict_lt_1s tx_ok={} full_ok={} \
         tx_violations={tx_violations} full_violations={full_violations} \
         sample_count={SAMPLE_COUNT} \
         measurement_errors=abort_on_failure timeouts=none timeout_mechanism=none \
         note=domain_measure_not_full_issue_threshold_without_queue_and_executor_epoch",
        tx_max < LIMIT,
        full_max < LIMIT
    );
    assert!(tx_max < LIMIT, "tx max must be strictly < 1s: {tx_max:?}");
    assert!(
        full_max < LIMIT,
        "full path max must be strictly < 1s: {full_max:?}"
    );

    // Post-window check, outside the measured series: open admission with an explicit boot and
    // confirm for the current generation, then verify that the stale epoch is rejected
    // specifically by fencing_conflict rather than by closed admission.
    let (last_old_generation, last_old_epoch) =
        last_old.expect("at least one measured switch occurred");
    let boot = run_boot_begin(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("post-window boot begin");
    let active_generation_id = boot
        .generation
        .as_ref()
        .expect("post-window bytes")
        .generation_id()
        .to_owned();
    let confirmed = run_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        &active_generation_id,
        boot.attempt_epoch,
        boot.attempt_sequence,
    )
    .expect("post-window confirm");
    assert!(confirmed.admission_open);
    assert_eq!(confirmed.active_generation_id, current.active_generation_id);
    assert_eq!(confirmed.generation_epoch, current.generation_epoch);
    run_check_epoch(
        &mut store,
        &fixture.channel,
        &active_generation_id,
        boot.attempt_epoch,
    )
    .expect("current epoch admitted after post-window confirm");
    expect_code(
        run_check_epoch(
            &mut store,
            &fixture.channel,
            &last_old_generation,
            last_old_epoch,
        ),
        "fencing_conflict",
    );
    store.close().expect("close");
}
