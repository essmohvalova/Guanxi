use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use guanxid::storage::restore::{
    EpochCheckRequest, RestoreCommandError, RollbackCommand, RollbackOutcome, RollbackTimings,
};
use guanxid::storage::{AdmissionGate, QueueError, SourceId, WorkClass};

use super::atomic_rollback::{
    boot_confirm_via_writer, control_spec, ctx_for, init_atomic_and_restore, op_key,
    setup_policy_store, start_restore_profile,
};
use super::common::{
    boot_and_confirm, run_switch, switch_request, RestoreFixture, A_ID, B_ID, SAFE_ID,
};

const SAMPLE_COUNT: usize = 20;
const LIMIT_NS: u64 = 1_000_000_000;
const LIMIT: Duration = Duration::from_secs(1);

fn duration_ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn ns_to_ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}

fn nearest_rank_ns(samples: &[u64], pct: usize) -> u64 {
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let n = ordered.len();
    let rank = (n * pct).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    ordered[idx]
}

fn print_ns_stats(scenario: &str, label: &str, samples: &[u64]) -> (u64, usize) {
    let max_ns = samples.iter().copied().max().unwrap_or(0);
    let violations = samples.iter().filter(|&&ns| ns >= LIMIT_NS).count();
    let ratio = violations as f64 / samples.len() as f64;
    let raw_ms: Vec<f64> = samples.iter().map(|&ns| ns_to_ms(ns)).collect();
    println!(
        "RESTORE_QUEUE_MEASURE scenario={scenario} metric={label}_ms \
         n={} p50={:.3} p95={:.3} p99={:.3} max={:.3} \
         violations={violations} violation_ratio={ratio:.6} raw_ms={raw_ms:?}",
        samples.len(),
        ns_to_ms(nearest_rank_ns(samples, 50)),
        ns_to_ms(nearest_rank_ns(samples, 95)),
        ns_to_ms(nearest_rank_ns(samples, 99)),
        ns_to_ms(max_ns),
    );
    (max_ns, violations)
}

#[derive(Default)]
struct Series {
    full_ns: Vec<u64>,
    admission_wait_ns: Vec<u64>,
    queue_ns: Vec<u64>,
    total_wait_to_tx_ns: Vec<u64>,
    handler_ns: Vec<u64>,
    commit_ns: Vec<u64>,
    reply_ns: Vec<u64>,
    timeouts: usize,
    uncertain: usize,
    errors: usize,
}

impl Series {
    fn record_timing(&mut self, t: RollbackTimings) {
        self.full_ns.push(duration_ns(t.full));
        self.admission_wait_ns.push(duration_ns(t.admission_wait));
        self.queue_ns.push(duration_ns(t.queue_wait));
        self.total_wait_to_tx_ns
            .push(duration_ns(t.total_wait_to_tx));
        self.handler_ns.push(duration_ns(t.handler_exec));
        self.commit_ns.push(duration_ns(t.tx_and_commit));
        self.reply_ns.push(duration_ns(t.reply_delivery));
    }
}

fn run_scenario(tag: &str, scenario: &str, concurrent_threads: usize) {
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
    .expect("seed switch SAFE -> A");
    boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    store.close().expect("close before writer start");

    let profile = Arc::new(start_restore_profile(
        fixture.open_existing(),
        AdmissionGate::new(),
        &fixture,
        policy_store,
    ));
    let dispatcher = profile.control_dispatcher();

    // Execute one real queued warmup rollback through ProfileWriter before starting measurements.
    let warmup_key = op_key(&format!("opk-measure-{scenario}-warmup-0000"));
    let warmup_cmd = RollbackCommand::new(
        fixture.channel.clone(),
        ctx_for(&fixture.owner, &fixture.profile, 1),
        warmup_key.clone(),
        switch_request(A_ID, 2, B_ID),
        fixture.authority.clone(),
    )
    .expect("build warmup rollback");
    let (warmup_gen, warmup_epoch) = match dispatcher.dispatch_rollback_with_timeout(
        control_spec(&fixture.profile, &warmup_key),
        warmup_cmd,
        LIMIT,
    ) {
        RollbackOutcome::Committed {
            receipt,
            replayed,
            timings,
            ..
        } => {
            assert!(!replayed);
            assert!(!receipt.admission_open);
            assert_eq!(receipt.active_generation_id, B_ID);
            assert_eq!(receipt.generation_epoch, 3);
            assert!(timings.is_some());
            (receipt.active_generation_id, receipt.generation_epoch)
        }
        other => panic!("warmup rollback failed in {scenario}: {other:?}"),
    };
    boot_confirm_via_writer(&profile, &fixture, "opk-qmeas-warmup");

    let stop = Arc::new(AtomicBool::new(false));
    let bg_ok = Arc::new(AtomicU64::new(0));
    let bg_queue_rejected = Arc::new(AtomicU64::new(0));
    let bg_unexpected_errors = Arc::new(AtomicU64::new(0));
    let new_ok = Arc::new(AtomicU64::new(0));
    let new_epoch_rejected = Arc::new(AtomicU64::new(0));
    let new_queue_rejected = Arc::new(AtomicU64::new(0));
    let new_unexpected_errors = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(concurrent_threads);
    for tid in 0..concurrent_threads {
        let p = Arc::clone(&profile);
        let ch = fixture.channel.clone();
        let stop_flag = Arc::clone(&stop);
        let bg_ok = Arc::clone(&bg_ok);
        let bg_queue_rejected = Arc::clone(&bg_queue_rejected);
        let bg_unexpected_errors = Arc::clone(&bg_unexpected_errors);
        let new_ok = Arc::clone(&new_ok);
        let new_epoch_rejected = Arc::clone(&new_epoch_rejected);
        let new_queue_rejected = Arc::clone(&new_queue_rejected);
        let new_unexpected_errors = Arc::clone(&new_unexpected_errors);
        let expected_gen = warmup_gen.clone();
        handles.push(thread::spawn(move || {
            let source = SourceId::peer(format!("load-peer-{tid}")).expect("peer source");
            let mut iter: u64 = 0;
            while !stop_flag.load(Ordering::Relaxed) {
                iter = iter.wrapping_add(1);
                let key = op_key(&format!("opk-load-{tid}-{iter:012}"));
                if tid % 2 == 0 {
                    match p.query_state(
                        ch.clone(),
                        source.clone(),
                        key,
                        WorkClass::Background,
                        Some(Duration::from_millis(200)),
                    ) {
                        Ok(_) => {
                            bg_ok.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(RestoreCommandError::Queue(
                            QueueError::QueueFull
                            | QueueError::ByteLimitExceeded
                            | QueueError::SourceLimitExceeded
                            | QueueError::WaiterTimedOut,
                        ))
                        | Err(RestoreCommandError::Cancelled(_)) => {
                            bg_queue_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            bg_unexpected_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    match p.check_epoch(
                        ch.clone(),
                        source.clone(),
                        key,
                        EpochCheckRequest {
                            expected_generation_id: expected_gen.clone(),
                            expected_epoch: warmup_epoch,
                        },
                        WorkClass::NewCommand,
                        Some(Duration::from_millis(200)),
                    ) {
                        Ok(()) => {
                            new_ok.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(RestoreCommandError::Restore(ref code))
                            if code == "admission_closed" || code == "fencing_conflict" =>
                        {
                            new_epoch_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(RestoreCommandError::FencingConflict) => {
                            new_epoch_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(RestoreCommandError::Queue(
                            QueueError::QueueFull
                            | QueueError::ByteLimitExceeded
                            | QueueError::SourceLimitExceeded
                            | QueueError::WaiterTimedOut,
                        ))
                        | Err(RestoreCommandError::Cancelled(_)) => {
                            new_queue_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            new_unexpected_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }));
    }

    let mut current_gen = warmup_gen;
    let mut current_epoch = warmup_epoch;
    let mut series = Series::default();

    for idx in 0..SAMPLE_COUNT {
        let target = if current_gen == A_ID { B_ID } else { A_ID };
        let key = op_key(&format!("opk-measure-{scenario}-{idx:06}"));
        let cmd = RollbackCommand::new(
            fixture.channel.clone(),
            ctx_for(&fixture.owner, &fixture.profile, 1),
            key.clone(),
            switch_request(&current_gen, current_epoch, target),
            fixture.authority.clone(),
        )
        .expect("build measure rollback");
        match dispatcher.dispatch_rollback_with_timeout(
            control_spec(&fixture.profile, &key),
            cmd,
            LIMIT,
        ) {
            RollbackOutcome::Committed {
                receipt,
                replayed,
                timings,
                ..
            } => {
                assert!(!replayed);
                assert!(!receipt.admission_open);
                assert_eq!(receipt.active_generation_id, target);
                assert_eq!(receipt.generation_epoch, current_epoch + 1);
                let timing = timings.expect("committed rollback must report monotonic timings");
                series.record_timing(timing);
                current_gen = receipt.active_generation_id;
                current_epoch = receipt.generation_epoch;
            }
            RollbackOutcome::Uncertain { reason, .. } => {
                series.uncertain += 1;
                if matches!(
                    reason,
                    guanxid::storage::UncertaintyReason::TimeoutAfterDispatch
                        | guanxid::storage::UncertaintyReason::WaitTimedOutControlStillQueued
                ) {
                    series.timeouts += 1;
                }
                panic!("measurement rollback uncertain in {scenario} idx={idx}: {reason:?}");
            }
            RollbackOutcome::Refused { error, .. } => {
                series.errors += 1;
                panic!("measurement rollback refused in {scenario} idx={idx}: {error:?}");
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    for handle in handles {
        handle.join().expect("load thread join");
    }

    let metrics = profile.metrics();
    let ctrl = metrics.class(WorkClass::Control);
    println!(
        "RESTORE_QUEUE_MEASURE scenario={scenario} samples={SAMPLE_COUNT} warmup=1 \
         prepared_builds=2 artifact_parts=7 load_threads={concurrent_threads} \
         strict_limit_ns={LIMIT_NS} \
         endpoints_full=[command_received,caller_observed_committed] \
         endpoints_admission_wait=[command_received,reserve_done_pre_submit] \
         endpoints_queue=[reserve_done_pre_submit,writer_tx_start] \
         endpoints_total_wait_to_tx=[command_received,writer_tx_start] \
         endpoints_handler=[writer_tx_start,handler_ok_pre_commit] \
         endpoints_commit=[writer_tx_start,post_commit_on_committed] \
         endpoints_reply=[post_commit_on_committed,caller_observed_committed] \
         timeouts={} uncertain={} errors={} \
         bg_ok={} bg_queue_rejected={} bg_unexpected_errors={} \
         new_ok={} new_epoch_rejected={} new_queue_rejected={} new_unexpected_errors={} \
         writer_ctrl_completed={} writer_ctrl_rolled_back={} writer_ctrl_uncertain={} \
         writer_ctrl_timeouts={} writer_ctrl_overruns={} writer_ctrl_wait_p50_ns={:?} \
         writer_ctrl_wait_p95_ns={:?} writer_ctrl_wait_p99_ns={:?} writer_ctrl_wait_max_ns={:?}",
        series.timeouts,
        series.uncertain,
        series.errors,
        bg_ok.load(Ordering::Relaxed),
        bg_queue_rejected.load(Ordering::Relaxed),
        bg_unexpected_errors.load(Ordering::Relaxed),
        new_ok.load(Ordering::Relaxed),
        new_epoch_rejected.load(Ordering::Relaxed),
        new_queue_rejected.load(Ordering::Relaxed),
        new_unexpected_errors.load(Ordering::Relaxed),
        ctrl.completed_committed,
        ctrl.rolled_back_before_commit,
        ctrl.uncertain_outcomes,
        ctrl.timeouts,
        ctrl.overruns,
        ctrl.wait_p50_ns,
        ctrl.wait_p95_ns,
        ctrl.wait_p99_ns,
        ctrl.wait_max_ns,
    );

    assert_eq!(series.full_ns.len(), SAMPLE_COUNT);
    assert_eq!(series.timeouts, 0);
    assert_eq!(series.uncertain, 0);
    assert_eq!(series.errors, 0);
    assert_eq!(bg_unexpected_errors.load(Ordering::Relaxed), 0);
    assert_eq!(new_unexpected_errors.load(Ordering::Relaxed), 0);
    if concurrent_threads > 0 {
        let total_load = bg_ok.load(Ordering::Relaxed)
            + new_ok.load(Ordering::Relaxed)
            + new_epoch_rejected.load(Ordering::Relaxed);
        assert!(total_load > 0, "concurrent load produced zero observations");
    }

    let (full_max, full_viol) = print_ns_stats(scenario, "full", &series.full_ns);
    let _ = print_ns_stats(scenario, "admission_wait", &series.admission_wait_ns);
    let (queue_max, queue_viol) = print_ns_stats(scenario, "queue", &series.queue_ns);
    let _ = print_ns_stats(scenario, "total_wait_to_tx", &series.total_wait_to_tx_ns);
    let _ = print_ns_stats(scenario, "handler", &series.handler_ns);
    let (commit_max, commit_viol) = print_ns_stats(scenario, "commit", &series.commit_ns);
    let _ = print_ns_stats(scenario, "reply", &series.reply_ns);

    assert_eq!(full_viol, 0, "{scenario} full exceeded strict < 1s");
    assert_eq!(queue_viol, 0, "{scenario} queue exceeded strict < 1s");
    assert_eq!(commit_viol, 0, "{scenario} commit exceeded strict < 1s");
    assert!(
        full_max < LIMIT_NS,
        "{scenario} full max {full_max}ns >= {LIMIT_NS}ns"
    );
    assert!(
        queue_max < LIMIT_NS,
        "{scenario} queue max {queue_max}ns >= {LIMIT_NS}ns"
    );
    assert!(
        commit_max < LIMIT_NS,
        "{scenario} commit max {commit_max}ns >= {LIMIT_NS}ns"
    );

    let profile = Arc::try_unwrap(profile).unwrap_or_else(|_| panic!("profile still referenced"));
    profile.shutdown_drain().expect("shutdown measure profile");
}

#[test]
fn measure_queued_rollback_normal_and_concurrent_strict_lt_1s() {
    run_scenario("qmeas-normal", "normal", 0);
    run_scenario("qmeas-concurrent", "concurrent", 4);
}
