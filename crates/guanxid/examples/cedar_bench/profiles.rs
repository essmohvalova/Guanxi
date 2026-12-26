//! Benchmark profile runners implementing all 5 ADR-0010 / `#93` profiles, defect reaction
//! probe, `#44` short probe, and explicit opt-in wall-clock soak mode.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Policy, PolicyId,
    PolicySet, Request, Response,
};
use guanxi_contract::policy::{ActionClass, EgressZone, PolicyEffect, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::DataSensitivityClass;
use guanxid::authorization::{
    classify_cedar_response, sha256_bytes, to_lower_hex, AuthorizationMode, AuthorizationOutcome,
    CedarAuthorizer, DecisionPolicyEvaluator, DomainDispatchFacts, EffectState, FileAccessIntent,
    InMemoryAuditSink, PolicyErrorClass, PolicyEvalRequest, PolicyOutcomeCode, PolicyStore,
    TrustedActionFacts,
};

use crate::metrics::{
    cpu_delta_us, elapsed_ns, now_unix_ms, rate_rps, sample_resource_usage, ArtifactWriter,
    GenerationSwapObservation, SampleRow, SeriesRecord, SoakWindowObservation, SplitMix64,
};
use crate::policies::{
    load_shape_matrix, load_standard_16_matrix, stage_matrix_bundle, stage_standard_16_bundle,
    LoadedPolicyMatrix, PolicyShape, BENCH_NOW_MS, MATRIX_RULE_SIZES,
};
use crate::providers::{
    make_envelope, sample_budget, EmptySecUiProvider, FixedClock, MapDomainProvider,
    MapGrantProvider, StaticIdentityProvider, WorkerFactsProvider,
};

const BURST_QUEUE_CAP: usize = 256;
const BURST_WORKERS: usize = 4;
const BURST_DEADLINE_NS: u64 = 5_000_000;
const BURST_PERIOD_MS: u64 = 100;
const BURST_DRAIN_GRACE_MS: u64 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Smoke,
    Full,
    Core44,
    Soak,
    SharedOnly,
    PerWorkerOnly,
}

impl RunMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Full => "full",
            Self::Core44 => "core44",
            Self::Soak => "soak",
            Self::SharedOnly => "shared_only",
            Self::PerWorkerOnly => "per_worker_only",
        }
    }
}

pub struct RunConfig {
    pub mode: RunMode,
    pub seed: u64,
    pub warmup_iters: usize,
    pub repeats: u32,
    pub soak_seconds: u64,
    pub soak_rps: u64,
    pub soak_window_secs: u64,
}

pub struct RunOutputs {
    pub policy_hashes: BTreeMap<String, String>,
    pub input_sample_hashes: BTreeMap<String, String>,
    pub required_series: Vec<String>,
    pub series_order: Vec<Vec<String>>,
    pub open_profiles: Vec<String>,
}

fn raw_uid(ty: &str, id: &str) -> EntityUid {
    let parsed_ty = EntityTypeName::from_str(ty).expect("valid entity type");
    EntityUid::from_type_name_and_id(parsed_ty, EntityId::new(id))
}

fn cedar_code_str(resp: &Response) -> &'static str {
    if resp.diagnostics().errors().next().is_some() {
        return "EvaluationFault";
    }
    match resp.decision() {
        Decision::Allow => "Allow",
        Decision::Deny if resp.diagnostics().reason().next().is_none() => "ImplicitDeny",
        Decision::Deny => "ExplicitForbid",
    }
}

fn base_series(
    series_id: &str,
    profile: &'static str,
    repeat_idx: u32,
    policy_name: &str,
    rule_count: usize,
    shape: &'static str,
) -> SeriesRecord {
    SeriesRecord {
        series_id: series_id.to_owned(),
        profile,
        repeat_idx,
        timing_scope: "full_stages",
        policy_name: policy_name.to_owned(),
        rule_count,
        shape,
        warmup_iters: 0,
        threads: 1,
        workers: 1,
        queue_capacity: 0,
        batch_size: 0,
        period_ms: 0,
        deadline_ns: 0,
        cutoff_ns: 0,
        cutoff_after_last_deadline_ns: 0,
        submitted: 0,
        accepted: 0,
        evaluated: 0,
        rejected: 0,
        expired_pre_eval: 0,
        fault: 0,
        timely: 0,
        late: 0,
        incomplete: 0,
        late_after_cutoff: 0,
        executor_calls: 0,
        late_allow_executor_calls: 0,
        stale_gen_allow_executor_calls: 0,
        decision_mismatches: 0,
        expected_decision_checks: 0,
        peak_queue_depth: 0,
        peak_queue_age_ns: 0,
        rss_before_bytes: None,
        rss_after_bytes: None,
        rss_peak_bytes: None,
        cpu_user_us: None,
        cpu_sys_us: None,
        wall_ns: 0,
        load_ns: 0,
        submit_rate_rps: 0.0,
        complete_rate_rps: 0.0,
        row_count: 0,
        defect_response_ns: None,
        warning_queued_us: None,
        pair_id: None,
        pair_side: None,
        effects_completed: None,
        retries: None,
        timeouts: None,
        pair_elapsed_ns: None,
        is_accelerated_volume: false,
        skipped_forbids_after_swap: 0,
        soak_windows: None,
        generation_swaps: None,
    }
}

fn temp_work_dir(label: &str) -> PathBuf {
    let ts = now_unix_ms();
    std::env::temp_dir().join(format!(
        "guanxi-cedar-bench-{label}-{}-{ts}",
        std::process::id()
    ))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn execute_all(cfg: &RunConfig, writer: &mut ArtifactWriter) -> Result<RunOutputs, String> {
    let mut policy_hashes = BTreeMap::new();
    let mut input_sample_hashes = BTreeMap::new();
    let mut required_series = Vec::new();
    let mut series_order = Vec::new();
    let mut rng = SplitMix64::new(cfg.seed);

    let std16 = Arc::new(load_standard_16_matrix()?);
    policy_hashes.insert(std16.name.clone(), std16.policy_sha256.clone());

    let mut open_profiles = vec![
        "linux_cross_os_49".to_owned(),
        "windows_cross_os_49".to_owned(),
        "distributed_mesh_49".to_owned(),
    ];

    match cfg.mode {
        RunMode::SharedOnly => {
            let m64 = load_shape_matrix(PolicyShape::Dense, 64)?;
            policy_hashes.insert(m64.name.clone(), m64.policy_sha256.clone());
            input_sample_hashes.insert(
                "shared_only".to_owned(),
                to_lower_hex(&sha256_bytes(
                    format!(
                        "mode=shared_only seed={} warmup_iters={} repeats={} matrix={}:{} rules=64 workers=10 iters_per_worker=100",
                        cfg.seed, cfg.warmup_iters, cfg.repeats, m64.name, m64.policy_sha256
                    )
                    .as_bytes(),
                )),
            );
            let sid = "p4_shared_64_w10".to_owned();
            required_series.push(sid.clone());
            for rep in 0..cfg.repeats {
                series_order.push(vec![sid.clone()]);
                run_shared_vs_per_worker(writer, &sid, rep, 64, 10, 100, cfg.warmup_iters, false)?;
            }
            open_profiles.push("soak_24h_113".to_owned());
        }
        RunMode::PerWorkerOnly => {
            let m64 = load_shape_matrix(PolicyShape::Dense, 64)?;
            policy_hashes.insert(m64.name.clone(), m64.policy_sha256.clone());
            input_sample_hashes.insert(
                "per_worker_only".to_owned(),
                to_lower_hex(&sha256_bytes(
                    format!(
                        "mode=per_worker_only seed={} warmup_iters={} repeats={} matrix={}:{} rules=64 workers=10 iters_per_worker=100",
                        cfg.seed, cfg.warmup_iters, cfg.repeats, m64.name, m64.policy_sha256
                    )
                    .as_bytes(),
                )),
            );
            let sid = "p4_per_worker_64_w10".to_owned();
            required_series.push(sid.clone());
            for rep in 0..cfg.repeats {
                series_order.push(vec![sid.clone()]);
                run_shared_vs_per_worker(writer, &sid, rep, 64, 10, 100, cfg.warmup_iters, true)?;
            }
            open_profiles.push("soak_24h_113".to_owned());
        }
        RunMode::Soak => {
            if cfg.soak_seconds == 0 {
                return Err("--mode soak requires --soak-seconds > 0".to_owned());
            }
            input_sample_hashes.insert(
                "soak".to_owned(),
                to_lower_hex(&sha256_bytes(
                    format!(
                        "mode=soak seed={} warmup_iters={} repeats={} soak_seconds={} soak_rps={} soak_window_secs={} policy={}:{} input=file.read:Allow:L0:ZeroEgress:CleanUserIntent",
                        cfg.seed,
                        cfg.warmup_iters,
                        cfg.repeats,
                        cfg.soak_seconds,
                        cfg.soak_rps,
                        cfg.soak_window_secs,
                        std16.name,
                        std16.policy_sha256
                    )
                    .as_bytes(),
                )),
            );
            let sid = "p5_soak_wall_clock".to_owned();
            required_series.push(sid.clone());
            series_order.push(vec![sid.clone()]);
            run_wall_clock_soak(writer, &sid, cfg)?;
            if cfg.soak_seconds < 86_400 {
                open_profiles.push("soak_24h_113".to_owned());
            }
        }
        RunMode::Core44 => {
            open_profiles.push("soak_24h_113".to_owned());
            let dense512 = Arc::new(load_shape_matrix(PolicyShape::Dense, 512)?);
            policy_hashes.insert(dense512.name.clone(), dense512.policy_sha256.clone());

            let req = vec![
                "pure_standard_16".to_owned(),
                "pure_dense_512".to_owned(),
                "defect_probe".to_owned(),
                "burst_std16_100".to_owned(),
                "paired_core_tax".to_owned(),
            ];
            for sid in &req {
                if sid == "paired_core_tax" {
                    required_series.push("paired_core_tax_core".to_owned());
                    required_series.push("paired_core_tax_control".to_owned());
                } else {
                    required_series.push(sid.clone());
                }
            }
            input_sample_hashes.insert(
                "core44".to_owned(),
                to_lower_hex(&sha256_bytes(b"core44-std16-dense512-burst100-paired")),
            );
            for rep in 0..cfg.repeats {
                let mut order = req.clone();
                rng.shuffle(&mut order);
                series_order.push(order.clone());
                for sid in order {
                    match sid.as_str() {
                        "pure_standard_16" => {
                            run_pure_series(
                                writer,
                                &sid,
                                "p1_pure_cedar",
                                rep,
                                &std16,
                                cfg.warmup_iters,
                                500,
                            )?;
                        }
                        "pure_dense_512" => {
                            run_pure_series(
                                writer,
                                &sid,
                                "p1_pure_cedar",
                                rep,
                                &dense512,
                                cfg.warmup_iters,
                                200,
                            )?;
                        }
                        "defect_probe" => {
                            run_defect_probe(writer, &sid, rep, cfg.warmup_iters)?;
                        }
                        "burst_std16_100" => {
                            run_burst_series(
                                writer,
                                &sid,
                                rep,
                                &std16,
                                100,
                                6,
                                BURST_PERIOD_MS,
                                cfg.warmup_iters,
                                false,
                            )?;
                        }
                        "paired_core_tax" => {
                            run_paired_overhead(
                                writer,
                                &sid,
                                rep,
                                200,
                                cfg.warmup_iters,
                                &mut rng,
                            )?;
                        }
                        _ => {}
                    }
                }
            }
        }
        RunMode::Smoke | RunMode::Full => {
            open_profiles.push("soak_24h_113".to_owned());
            let is_full = cfg.mode == RunMode::Full;

            let sizes: &[usize] = if is_full {
                MATRIX_RULE_SIZES
            } else {
                &[16, 512, 1024]
            };
            let shapes = [
                PolicyShape::Dense,
                PolicyShape::EarlyAgent,
                PolicyShape::LateTarget,
                PolicyShape::PostOnly,
            ];
            let mut matrices: BTreeMap<String, Arc<LoadedPolicyMatrix>> = BTreeMap::new();
            matrices.insert("standard_16".to_owned(), Arc::clone(&std16));
            for &shape in &shapes {
                for &sz in sizes {
                    let m = Arc::new(load_shape_matrix(shape, sz)?);
                    policy_hashes.insert(m.name.clone(), m.policy_sha256.clone());
                    matrices.insert(m.name.clone(), m);
                }
            }

            let pure_iters = if is_full { 1_000 } else { 40 };
            let mut short_ids = vec!["pure_standard_16".to_owned(), "defect_probe".to_owned()];
            for &shape in &shapes {
                for &sz in sizes {
                    short_ids.push(format!("pure_{}_{sz}", shape.as_str()));
                }
            }
            let call_counts: &[usize] = if is_full {
                &[100, 1_000, 5_000, 10_000]
            } else {
                &[50, 150]
            };
            for &cc in call_counts {
                short_ids.push(format!("p1_call_scale_std16_{cc}"));
            }

            let thread_levels: &[usize] = &[1, 10, 32];
            for &th in thread_levels {
                short_ids.push(format!("p3_sat_std16_t{th}"));
                if is_full {
                    short_ids.push(format!("p3_sat_dense1024_t{th}"));
                }
            }

            short_ids.extend([
                "burst_std16_10".to_owned(),
                "burst_std16_100".to_owned(),
                "burst_std16_1000_overload".to_owned(),
                "burst_std16_heavy_mix".to_owned(),
                "burst_gen_swap".to_owned(),
                "p4_shared_64_w10".to_owned(),
                "p4_per_worker_64_w10".to_owned(),
                "paired_core_tax".to_owned(),
            ]);
            if is_full {
                short_ids.push("p4_shared_1024_w10".to_owned());
                short_ids.push("p4_per_worker_1024_w10".to_owned());
            }
            short_ids.push("p2_adapter_files".to_owned());
            short_ids.push("p5_accelerated_volume".to_owned());

            for sid in &short_ids {
                if sid == "paired_core_tax" {
                    required_series.push("paired_core_tax_core".to_owned());
                    required_series.push("paired_core_tax_control".to_owned());
                } else {
                    required_series.push(sid.clone());
                }
            }
            input_sample_hashes.insert(
                cfg.mode.as_str().to_owned(),
                to_lower_hex(&sha256_bytes(
                    format!(
                        "mode={} seed={} sizes={sizes:?} calls={call_counts:?}",
                        cfg.mode.as_str(),
                        cfg.seed
                    )
                    .as_bytes(),
                )),
            );

            for rep in 0..cfg.repeats {
                let mut order = short_ids.clone();
                rng.shuffle(&mut order);
                series_order.push(order.clone());
                for sid in order {
                    if sid == "pure_standard_16" {
                        run_pure_series(
                            writer,
                            &sid,
                            "p1_pure_cedar",
                            rep,
                            &std16,
                            cfg.warmup_iters,
                            pure_iters,
                        )?;
                    } else if sid == "defect_probe" {
                        run_defect_probe(writer, &sid, rep, cfg.warmup_iters)?;
                    } else if let Some(rest) = sid.strip_prefix("pure_") {
                        let m = matrices
                            .get(rest)
                            .ok_or_else(|| format!("missing matrix for {sid}"))?;
                        let iters = if is_full && m.rule_count >= 512 {
                            500
                        } else {
                            pure_iters
                        };
                        run_pure_series(
                            writer,
                            &sid,
                            "p1_pure_cedar",
                            rep,
                            m,
                            cfg.warmup_iters,
                            iters,
                        )?;
                    } else if let Some(rest) = sid.strip_prefix("p1_call_scale_std16_") {
                        let cc: usize = rest.parse().map_err(|e| format!("bad call count: {e}"))?;
                        run_pure_series(
                            writer,
                            &sid,
                            "p1_call_scaling",
                            rep,
                            &std16,
                            cfg.warmup_iters,
                            cc,
                        )?;
                    } else if let Some(rest) = sid.strip_prefix("p3_sat_std16_t") {
                        let th: usize =
                            rest.parse().map_err(|e| format!("bad thread count: {e}"))?;
                        let per_th = if is_full { 250 } else { 20 };
                        run_saturation_series(
                            writer,
                            &sid,
                            rep,
                            &std16,
                            th,
                            per_th,
                            cfg.warmup_iters,
                        )?;
                    } else if let Some(rest) = sid.strip_prefix("p3_sat_dense1024_t") {
                        let th: usize =
                            rest.parse().map_err(|e| format!("bad thread count: {e}"))?;
                        let d1024 = matrices
                            .get("dense_1024")
                            .ok_or_else(|| "missing dense_1024".to_owned())?;
                        run_saturation_series(writer, &sid, rep, d1024, th, 60, cfg.warmup_iters)?;
                    } else if sid == "burst_std16_10" {
                        let bursts = if is_full { 12 } else { 3 };
                        run_burst_series(
                            writer,
                            &sid,
                            rep,
                            &std16,
                            10,
                            bursts,
                            BURST_PERIOD_MS,
                            cfg.warmup_iters,
                            false,
                        )?;
                    } else if sid == "burst_std16_100" {
                        let bursts = if is_full { 16 } else { 3 };
                        run_burst_series(
                            writer,
                            &sid,
                            rep,
                            &std16,
                            100,
                            bursts,
                            BURST_PERIOD_MS,
                            cfg.warmup_iters,
                            false,
                        )?;
                    } else if sid == "burst_std16_1000_overload" {
                        let bursts = if is_full { 6 } else { 2 };
                        run_burst_series(
                            writer,
                            &sid,
                            rep,
                            &std16,
                            1_000,
                            bursts,
                            BURST_PERIOD_MS,
                            cfg.warmup_iters,
                            true,
                        )?;
                    } else if sid == "burst_std16_heavy_mix" {
                        let d1024 = matrices
                            .get("dense_1024")
                            .ok_or_else(|| "missing dense_1024".to_owned())?;
                        let bursts = if is_full { 8 } else { 2 };
                        run_heavy_mix_burst(
                            writer,
                            &sid,
                            rep,
                            &std16,
                            d1024,
                            bursts,
                            cfg.warmup_iters,
                        )?;
                    } else if sid == "burst_gen_swap" {
                        let n = if is_full { 200 } else { 30 };
                        run_generation_swap_burst(writer, &sid, rep, n, cfg.warmup_iters)?;
                    } else if sid == "p4_shared_64_w10" {
                        let n = if is_full { 120 } else { 20 };
                        run_shared_vs_per_worker(
                            writer,
                            &sid,
                            rep,
                            64,
                            10,
                            n,
                            cfg.warmup_iters,
                            false,
                        )?;
                    } else if sid == "p4_per_worker_64_w10" {
                        let n = if is_full { 120 } else { 20 };
                        run_shared_vs_per_worker(
                            writer,
                            &sid,
                            rep,
                            64,
                            10,
                            n,
                            cfg.warmup_iters,
                            true,
                        )?;
                    } else if sid == "p4_shared_1024_w10" {
                        run_shared_vs_per_worker(
                            writer,
                            &sid,
                            rep,
                            1024,
                            10,
                            40,
                            cfg.warmup_iters,
                            false,
                        )?;
                    } else if sid == "p4_per_worker_1024_w10" {
                        run_shared_vs_per_worker(
                            writer,
                            &sid,
                            rep,
                            1024,
                            10,
                            40,
                            cfg.warmup_iters,
                            true,
                        )?;
                    } else if sid == "paired_core_tax" {
                        let ops = if is_full { 500 } else { 40 };
                        run_paired_overhead(writer, &sid, rep, ops, cfg.warmup_iters, &mut rng)?;
                    } else if sid == "p2_adapter_files" {
                        let (files, extra_per_th) = if is_full { (4_096, 1_024) } else { (64, 16) };
                        run_adapter_files_profile(
                            writer,
                            &sid,
                            rep,
                            files,
                            extra_per_th,
                            cfg.warmup_iters,
                        )?;
                    } else if sid == "p5_accelerated_volume" {
                        let total = if is_full { 1_440_000 } else { 2_000 };
                        run_accelerated_volume(
                            writer,
                            &sid,
                            rep,
                            &std16,
                            10,
                            total,
                            cfg.warmup_iters,
                        )?;
                    }
                }
            }
        }
    }

    Ok(RunOutputs {
        policy_hashes,
        input_sample_hashes,
        required_series,
        series_order,
        open_profiles,
    })
}

fn run_pure_series(
    writer: &mut ArtifactWriter,
    series_id: &str,
    profile: &'static str,
    repeat_idx: u32,
    matrix: &LoadedPolicyMatrix,
    warmup_iters: usize,
    iters: usize,
) -> Result<(), String> {
    let authorizer = Authorizer::new();
    let probe_len = matrix.probes.len();
    for i in 0..warmup_iters {
        let p = &matrix.probes[i % probe_len];
        let _ = authorizer.is_authorized(&p.request, &matrix.policy_set, &matrix.entities);
    }

    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    let mut rec = base_series(
        series_id,
        profile,
        repeat_idx,
        &matrix.name,
        matrix.rule_count,
        matrix.shape,
    );
    rec.warmup_iters = warmup_iters;
    let q_size = (iters / 4).max(1);

    for i in 0..iters {
        let p = &matrix.probes[i % probe_len];
        let req = &p.request;

        let cedar_start = Instant::now();
        let resp = authorizer.is_authorized(req, &matrix.policy_set, &matrix.entities);
        let cedar_ns = elapsed_ns(cedar_start);

        let post_start = Instant::now();
        let actual_code = cedar_code_str(&resp);
        let matched = actual_code == p.expected_code;
        let is_fault = actual_code == "EvaluationFault";
        let executor_called = !is_fault && actual_code == "Allow";
        let post_fence_ns = elapsed_ns(post_start);
        // `prep_ns` is unavailable for pure Cedar: taking a reference to an already-built
        // request is not request preparation, so report null instead of a synthetic value.
        let prep_ns: Option<u64> = None;
        let e2e_ns = cedar_ns.saturating_add(post_fence_ns);

        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.expected_decision_checks += 1;
        if !matched {
            rec.decision_mismatches += 1;
        }
        if executor_called {
            rec.executor_calls += 1;
        }
        let outcome = if is_fault {
            rec.fault += 1;
            "fault"
        } else {
            rec.timely += 1;
            "timely"
        };
        let q_idx = (i / q_size).min(3) + 1;
        writer.write_sample(&SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq: i as u64,
            class: p.class.to_owned(),
            http_method: p.http_method,
            file_size_bytes: None,
            window: Some(format!("q{q_idx}")),
            outcome,
            policy_code: actual_code,
            expected_code: p.expected_code,
            executor_called,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: false,
            queue_wait_ns: None,
            prep_ns,
            cedar_ns: Some(cedar_ns),
            post_fence_ns: Some(post_fence_ns),
            e2e_ns: Some(e2e_ns),
            file_io_ns: None,
            warning_queued_us: None,
        })?;
        rec.row_count += 1;
    }

    rec.wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paired_within_5pct(t_core: u64, t_control: u64) -> bool {
        t_control > 0 && u128::from(t_core) * 100 <= u128::from(t_control) * 105
    }

    #[test]
    fn paired_digest_requires_full_sha256_match() {
        let payload = vec![0x5au8; 8192];
        let expected = sha256_bytes(&payload);
        assert!(digest_matches_expected(&payload, &expected));
        let mut mutated = payload.clone();
        mutated[0] ^= 0x01;
        assert_eq!(mutated.len(), 8192);
        assert!(!digest_matches_expected(&mutated, &expected));
    }

    fn scheduled_count(duration_ns: u64, rps: u64) -> u64 {
        let mut k = 0u64;
        while let Some(offset) = soak_schedule_offset_ns(k, rps) {
            if offset >= duration_ns {
                break;
            }
            k += 1;
        }
        k
    }

    #[test]
    fn paired_boundary_is_exact_integer_105_over_100() {
        assert!(paired_within_5pct(105, 100));
        assert!(!paired_within_5pct(105_000_001, 100_000_000));
        assert!(!paired_within_5pct(1, 0));
    }

    fn soak_fixture() -> (CedarAuthorizer, PolicyEvalRequest, SeriesRecord) {
        let store = Arc::new(PolicyStore::new_in_memory());
        let bundle = stage_standard_16_bundle("soak-v1", 1).unwrap();
        let generation = store.publish(bundle, BENCH_NOW_MS).unwrap().generation;
        let auth = CedarAuthorizer::new(store, Arc::new(InMemoryAuditSink::default()));
        let req = make_soak_request(generation, BENCH_NOW_MS + 5);
        let mut rec = base_series(
            "soak",
            "p5_soak_wall_clock",
            0,
            "standard_16",
            16,
            "wall_clock_soak",
        );
        rec.deadline_ns = BURST_DEADLINE_NS;
        (auth, req, rec)
    }

    #[test]
    fn soak_only_executes_allow_strictly_before_deadline() {
        let (auth, req, mut rec) = soak_fixture();
        let out = auth.evaluate(&req, BENCH_NOW_MS);
        assert_eq!(out.code, PolicyOutcomeCode::Allow);
        assert!(out.allow_execution);

        let row = finish_soak_sample(&mut rec, 0, 0, 0, BURST_DEADLINE_NS - 1, &out);
        assert!(row.raw_allow_execution);
        assert_eq!(row.sample.outcome, "timely");
        assert_eq!(row.sample.policy_code, "Allow");
        assert_eq!(row.sample.error_class, None);
        assert_eq!(row.sample.allow_execution, Some(true));
        assert!(row.sample.executor_called);

        for (seq, e2e_ns) in [(1, BURST_DEADLINE_NS), (2, BURST_DEADLINE_NS + 1)] {
            let row = finish_soak_sample(&mut rec, seq, 0, 0, e2e_ns, &out);
            let json = serde_json::to_value(row).unwrap();
            assert_eq!(json["raw_allow_execution"], true);
            assert_eq!(json["e2e_ns"], e2e_ns);
            assert_eq!(json["outcome"], "fault");
            assert_eq!(json["policy_code"], "EvaluationFault");
            assert_eq!(json["error_class"], "timeout_or_late_result");
            assert_eq!(json["allow_execution"], false);
            assert_eq!(json["executor_called"], false);
        }
        assert_eq!(rec.submitted, 3);
        assert_eq!(rec.timely, 1);
        assert_eq!(rec.fault, 2);
        assert_eq!(rec.late, 0);
        assert_eq!(rec.executor_calls, 1);
        assert_eq!(rec.late_allow_executor_calls, 0);
        assert_eq!(rec.decision_mismatches, 0);
    }

    #[test]
    fn soak_preserves_adapter_faults_and_only_counts_expired_timeout_as_safe_loss() {
        let (auth, mut req, mut rec) = soak_fixture();
        let timeout = auth.evaluate(&req, BENCH_NOW_MS + 5);
        let row = finish_soak_sample(&mut rec, 0, 0, 0, BURST_DEADLINE_NS, &timeout);
        assert_eq!(row.sample.policy_code, "EvaluationFault");
        assert_eq!(row.sample.error_class, Some("timeout_or_late_result"));
        assert!(!row.raw_allow_execution);
        assert_eq!(row.sample.allow_execution, Some(false));
        assert!(!row.sample.executor_called);
        assert_eq!(rec.decision_mismatches, 0);

        finish_soak_sample(&mut rec, 1, 0, 0, BURST_DEADLINE_NS - 1, &timeout);
        assert_eq!(rec.decision_mismatches, 1);

        req.expected_generation = Some(999);
        let stale = auth.evaluate(&req, BENCH_NOW_MS);
        let row = finish_soak_sample(&mut rec, 2, 0, 0, BURST_DEADLINE_NS, &stale);
        assert_eq!(row.sample.policy_code, "EvaluationFault");
        assert_eq!(row.sample.error_class, Some("stale_generation"));
        assert_eq!(row.sample.warning_queued_us, stale.warning_queued_us);
        assert!(!row.sample.executor_called);
        assert_eq!(rec.decision_mismatches, 2);
    }

    #[test]
    fn soak_does_not_replace_wrong_decisions_or_diagnostics_with_timeout() {
        let (auth, req, mut rec) = soak_fixture();
        let mut out = auth.evaluate(&req, BENCH_NOW_MS);
        out.error_class = Some(PolicyErrorClass::TypeError);
        for (seq, e2e_ns) in [(0, BURST_DEADLINE_NS - 1), (1, BURST_DEADLINE_NS)] {
            let row = finish_soak_sample(&mut rec, seq, 0, 0, e2e_ns, &out);
            assert!(row.raw_allow_execution);
            assert_eq!(row.sample.policy_code, "Allow");
            assert_eq!(row.sample.error_class, Some("type_error"));
            assert_eq!(row.sample.allow_execution, Some(false));
            assert!(!row.sample.executor_called);
        }

        out.error_class = None;
        out.code = PolicyOutcomeCode::ExplicitForbid;
        out.decision.effect = PolicyEffect::Deny;
        out.allow_execution = false;
        let row = finish_soak_sample(&mut rec, 2, 0, 0, BURST_DEADLINE_NS, &out);
        assert_eq!(row.sample.policy_code, "ExplicitForbid");
        assert_eq!(row.sample.outcome, "late");
        assert_eq!(row.sample.error_class, None);
        assert!(!row.sample.executor_called);
        assert_eq!(rec.decision_mismatches, 3);
        assert_eq!(rec.executor_calls, 0);
    }

    #[test]
    fn soak_adapter_rounds_up_only_fractional_millisecond_deadlines() {
        assert_eq!(soak_adapter_deadline_ms(333_000_000), BENCH_NOW_MS + 338);
        let deadline_ms = soak_adapter_deadline_ms(333_333_333);
        assert_eq!(deadline_ms, BENCH_NOW_MS + 339);

        let (auth, mut req, mut rec) = soak_fixture();
        req.deadline_ms = Some(deadline_ms);
        let out = auth.evaluate(&req, BENCH_NOW_MS + 338);
        assert!(out.allow_execution);
        let row = finish_soak_sample(&mut rec, 0, 0, 0, BURST_DEADLINE_NS, &out);
        assert_eq!(row.sample.error_class, Some("timeout_or_late_result"));
        assert!(!row.sample.executor_called);
    }

    #[test]
    fn soak_schedule_matches_rps_including_one_per_second() {
        assert_eq!(scheduled_count(5_000_000_000, 1), 5);
        assert_eq!(scheduled_count(10_000_000_000, 100), 1_000);
        assert_eq!(soak_schedule_offset_ns(0, 1), Some(0));
        assert_eq!(soak_schedule_offset_ns(1, 1), Some(1_000_000_000));
        assert_eq!(soak_schedule_offset_ns(3, 3), Some(1_000_000_000));
        assert_eq!(soak_schedule_offset_ns(0, 0), None);
    }
}

/// Measures defect reaction time from detection to safe `EvaluationFault` response AND
/// `warning_queued_us` via real `CedarAuthorizer` (excluding human/model wait).
fn run_defect_probe(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    warmup_iters: usize,
) -> Result<(), String> {
    let store = Arc::new(PolicyStore::new_in_memory());
    let audit = Arc::new(InMemoryAuditSink::default());
    let bundle = stage_standard_16_bundle("decision-v1", 1)?;
    let gen = store
        .publish(bundle, BENCH_NOW_MS)
        .map_err(|e| format!("publish defect probe bundle: {e}"))?;
    let auth = CedarAuthorizer::new(Arc::clone(&store), audit);

    // 1. Raw Cedar Allow-with-error probe via classify_cedar_response (schemaless forbid on missing attr).
    let raw_authorizer = Authorizer::new();
    let mut err_set = PolicySet::new();
    err_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all")),
                "permit(principal, action, resource);",
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    err_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_missing_attr")),
                "forbid(principal, action, resource) when { context.taint };",
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    let raw_req = Request::new(
        raw_uid("Guanxi::Agent", "agent-1"),
        raw_uid("Guanxi::Action", "file.read"),
        raw_uid("Guanxi::Resource", "doc-1"),
        Context::empty(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let known: std::collections::BTreeSet<String> = ["permit_all", "forbid_missing_attr"]
        .into_iter()
        .map(str::to_owned)
        .collect();

    // 2. Missing required fact via CedarAuthorizer (records warning_queued_us in InMemoryAuditSink).
    let env_missing = make_envelope(
        "file.read",
        "task-defect",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        "/work/file.txt",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
    );
    let req_missing = PolicyEvalRequest {
        envelope: env_missing,
        scope: "files".to_owned(),
        principal_type: "Guanxi::Agent".to_owned(),
        principal_id: "example-agent".to_owned(),
        action_type: "Guanxi::Action".to_owned(),
        action_id: "file.read".to_owned(),
        resource_type: "Guanxi::Resource".to_owned(),
        resource_id: "example-resource".to_owned(),
        extra_context: serde_json::Map::new(),
        entities_json: None,
        taint_fact_present: false,
        expected_generation: Some(gen.generation),
        deadline_ms: None,
        mode: AuthorizationMode::Standard,
        effect_state: EffectState::NotStarted,
        human_approved: false,
        model_vote_allow: false,
    };

    for _ in 0..warmup_iters {
        let _ = auth.evaluate(&req_missing, BENCH_NOW_MS);
    }

    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    let mut rec = base_series(
        series_id,
        "defect_probe",
        repeat_idx,
        "standard_16",
        16,
        "defect_fail_closed",
    );
    rec.warmup_iters = warmup_iters;
    rec.timing_scope = "defect_probe_stages";
    let mut max_response_ns = 0u64;
    let mut max_warning_us = 0u64;
    let cases_per_kind = 50usize;

    let empty_entities = Entities::empty();
    for i in 0..cases_per_kind {
        // Case A: Allow + diagnostic error -> EvaluationFault, allow_execution == false.
        let t0 = Instant::now();
        let raw_resp = raw_authorizer.is_authorized(&raw_req, &err_set, &empty_entities);
        let cedar_ns = elapsed_ns(t0);
        let t1 = Instant::now();
        let classified = classify_cedar_response(&raw_resp, &known);
        let post_ns = elapsed_ns(t1);
        let e2e = cedar_ns.saturating_add(post_ns);
        max_response_ns = max_response_ns.max(e2e);
        let ok =
            classified.code == PolicyOutcomeCode::EvaluationFault && !classified.allow_execution;
        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.fault += 1;
        rec.expected_decision_checks += 1;
        if !ok {
            rec.decision_mismatches += 1;
        }
        writer.write_sample(&SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq: (i * 2) as u64,
            class: "defect_allow_with_error".to_owned(),
            http_method: None,
            file_size_bytes: None,
            window: None,
            outcome: "fault",
            policy_code: classified.code.as_str(),
            expected_code: "EvaluationFault",
            executor_called: classified.allow_execution,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: false,
            queue_wait_ns: None,
            prep_ns: None,
            cedar_ns: Some(cedar_ns),
            post_fence_ns: Some(post_ns),
            e2e_ns: Some(e2e),
            file_io_ns: None,
            warning_queued_us: None,
        })?;
        rec.row_count += 1;

        // Case B: Missing required fact via CedarAuthorizer -> EvaluationFault + warning_queued_us.
        let t2 = Instant::now();
        let out = auth.evaluate(&req_missing, BENCH_NOW_MS);
        let e2e_b = elapsed_ns(t2);
        let wq = out.warning_queued_us.unwrap_or(0);
        max_response_ns = max_response_ns.max(e2e_b);
        max_warning_us = max_warning_us.max(wq);
        let ok_b = out.code == PolicyOutcomeCode::EvaluationFault
            && out.error_class == Some(PolicyErrorClass::MissingRequiredFact)
            && !out.allow_execution;
        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.fault += 1;
        rec.expected_decision_checks += 1;
        if !ok_b {
            rec.decision_mismatches += 1;
        }
        writer.write_sample(&SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq: (i * 2 + 1) as u64,
            class: "defect_missing_required_fact".to_owned(),
            http_method: None,
            file_size_bytes: None,
            window: None,
            outcome: "fault",
            policy_code: out.code.as_str(),
            expected_code: "EvaluationFault",
            executor_called: out.allow_execution,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: false,
            queue_wait_ns: None,
            prep_ns: None,
            cedar_ns: None,
            post_fence_ns: None,
            e2e_ns: Some(e2e_b),
            file_io_ns: None,
            warning_queued_us: Some(wq),
        })?;
        rec.row_count += 1;
    }

    rec.wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.defect_response_ns = Some(max_response_ns);
    rec.warning_queued_us = Some(max_warning_us);
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(0, rec.wall_ns);
    writer.write_series(&rec)
}

#[cfg(unix)]
fn run_adapter_files_profile(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    file_count: usize,
    extra_per_thread: usize,
    warmup_iters: usize,
) -> Result<(), String> {
    let base_dir = temp_work_dir(&format!("p2-rep{repeat_idx}"));
    let _guard = TempDirGuard(base_dir.clone());
    fs::create_dir_all(&base_dir).map_err(|e| format!("create p2 temp dir: {e}"))?;

    let sizes: [usize; 4] = [2048, 8192, 32_768, 65_536];
    let mut files: Vec<(PathBuf, usize)> = Vec::with_capacity(file_count);
    for idx in 0..file_count {
        let sz = sizes[idx % sizes.len()];
        let path = base_dir.join(format!("f_{idx:04}_{sz}.dat"));
        let mut payload = vec![b'A' + u8::try_from(idx % 26).unwrap_or(0); sz];
        let tag = format!("SYNTH-{idx:04}-");
        let n = tag.len().min(sz);
        payload[..n].copy_from_slice(&tag.as_bytes()[..n]);
        fs::write(&path, &payload).map_err(|e| format!("write synthetic file: {e}"))?;
        files.push((path, sz));
    }

    let store = Arc::new(PolicyStore::new_in_memory());
    let audit = Arc::new(InMemoryAuditSink::default());
    let bundle = stage_standard_16_bundle("decision-v1", 1)?;
    let gen = store
        .publish(bundle, BENCH_NOW_MS)
        .map_err(|e| format!("publish p2 bundle: {e}"))?;
    let active_sha = gen.bundle_sha256.clone();

    let identity = Arc::new(StaticIdentityProvider::local_owner());
    let grants = Arc::new(MapGrantProvider::with_grant(
        "grant-bench",
        vec![base_dir.to_string_lossy().into_owned()],
    ));
    let domains = Arc::new(MapDomainProvider::with_api_binding(&active_sha));
    let secui = Arc::new(EmptySecUiProvider);
    let clock = Arc::new(FixedClock::new(BENCH_NOW_MS));

    // Warmup one file read before starting timers.
    {
        let wf = Arc::new(WorkerFactsProvider::default());
        let auth = Arc::new(CedarAuthorizer::new(Arc::clone(&store), audit.clone()));
        let eval = DecisionPolicyEvaluator::with_clock(
            auth,
            identity.clone(),
            grants.clone(),
            domains.clone(),
            secui.clone(),
            wf.clone(),
            clock.clone(),
        );
        let (p, _) = &files[0];
        let env = make_envelope(
            "warmup-read",
            "task-warmup",
            ActionClass::ReadOnly,
            TrustLevel::L0,
            &p.to_string_lossy(),
            EgressZone::ZeroEgress,
            TaintLevel::CleanUserIntent,
        );
        wf.set(Some(TrustedActionFacts {
            trusted_grant_id: Some("grant-bench".to_owned()),
            trusted_action_class: Some(ActionClass::ReadOnly),
            trusted_egress_zone: Some(EgressZone::ZeroEgress),
            trusted_taint_level: Some(TaintLevel::CleanUserIntent),
            taint_fact_present: true,
            trusted_target_path: Some(p.clone()),
            trusted_worktree_root: Some(base_dir.clone()),
            file_intent: Some(FileAccessIntent::ReadOnly),
            ..TrustedActionFacts::default()
        }));
        for _ in 0..warmup_iters {
            let _ = eval.evaluate_action(&env);
        }
    }

    let barrier = Arc::new(Barrier::new(8));
    let completion_seq = Arc::new(AtomicU64::new(0));
    let all_files = Arc::new(files);
    let mut handles = Vec::with_capacity(8);
    let res_before = sample_resource_usage();
    let wall_start = Instant::now();

    // 4 file-worker threads: 3 checks per file (read, extract, write)
    let files_per_thread = file_count / 4;
    for tid in 0..4usize {
        let store_c = Arc::clone(&store);
        let audit_c = audit.clone();
        let identity_c = identity.clone();
        let grants_c = grants.clone();
        let domains_c = domains.clone();
        let secui_c = secui.clone();
        let clock_c = clock.clone();
        let barrier_c = Arc::clone(&barrier);
        let completion_c = Arc::clone(&completion_seq);
        let files_c = Arc::clone(&all_files);
        let work_dir = base_dir.clone();
        let sid = series_id.to_owned();
        let start_idx = tid * files_per_thread;
        let end_idx = if tid == 3 {
            file_count
        } else {
            start_idx + files_per_thread
        };

        handles.push(thread::spawn(move || -> Vec<SampleRow> {
            let wf = Arc::new(WorkerFactsProvider::default());
            let auth = Arc::new(CedarAuthorizer::new(store_c, audit_c));
            let eval = DecisionPolicyEvaluator::with_clock(
                auth,
                identity_c,
                grants_c,
                domains_c,
                secui_c,
                wf.clone(),
                clock_c,
            );
            let mut rows = Vec::with_capacity((end_idx - start_idx) * 3);
            barrier_c.wait();

            for (offset, (path, sz)) in files_c[start_idx..end_idx].iter().enumerate() {
                let file_idx = start_idx + offset;
                let path_str = path.to_string_lossy().into_owned();
                let mut checksum = 0u64;

                // 1. Read (clean L0 ZeroEgress)
                wf.set(Some(TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::ReadOnly),
                    trusted_egress_zone: Some(EgressZone::ZeroEgress),
                    trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                    taint_fact_present: true,
                    trusted_target_path: Some(path.clone()),
                    trusted_worktree_root: Some(work_dir.clone()),
                    file_intent: Some(FileAccessIntent::ReadOnly),
                    ..TrustedActionFacts::default()
                }));
                let env1 = make_envelope(
                    &format!("p2-read-{file_idx}"),
                    "task-file",
                    ActionClass::ReadOnly,
                    TrustLevel::L0,
                    &path_str,
                    EgressZone::ZeroEgress,
                    TaintLevel::CleanUserIntent,
                );
                let call1_start = Instant::now();
                let d1 = eval.evaluate_action(&env1);
                let e2e1_ns = elapsed_ns(call1_start);
                let io1_start = Instant::now();
                let mut read_ok = false;
                let mut exec1 = false;
                if d1.outcome.allow_execution {
                    if let Some(vt) = d1.verified_target {
                        exec1 = true;
                        if let Ok(bytes) = vt.read_all() {
                            read_ok = bytes.len() == *sz;
                        }
                    }
                }
                let io1_ns = elapsed_ns(io1_start);
                let seq1 = completion_c.fetch_add(1, Ordering::SeqCst);
                rows.push(SampleRow {
                    series_id: sid.clone(),
                    repeat_idx,
                    seq: seq1,
                    class: "file.read".to_owned(),
                    http_method: None,
                    file_size_bytes: Some(*sz),
                    window: None,
                    outcome: if d1.outcome.code == PolicyOutcomeCode::EvaluationFault || !read_ok {
                        "fault"
                    } else {
                        "timely"
                    },
                    policy_code: d1.outcome.code.as_str(),
                    expected_code: "Allow",
                    executor_called: exec1,
                    allow_execution: None,
                    error_class: None,
                    late_after_cutoff: false,
                    queue_wait_ns: None,
                    prep_ns: Some(d1.timing.prep_ns),
                    cedar_ns: Some(d1.timing.cedar_ns),
                    post_fence_ns: Some(d1.timing.post_fence_ns),
                    e2e_ns: Some(e2e1_ns),
                    file_io_ns: Some(io1_ns),
                    warning_queued_us: d1.outcome.warning_queued_us,
                });

                // 2. Extract (ReadOnly tainted ZeroEgress -> permit_readonly_tainted_zero_egress)
                wf.set(Some(TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::ReadOnly),
                    trusted_egress_zone: Some(EgressZone::ZeroEgress),
                    trusted_taint_level: Some(TaintLevel::UntrustedWeb),
                    taint_fact_present: true,
                    trusted_target_path: Some(path.clone()),
                    trusted_worktree_root: Some(work_dir.clone()),
                    file_intent: Some(FileAccessIntent::ReadOnly),
                    ..TrustedActionFacts::default()
                }));
                let env2 = make_envelope(
                    &format!("p2-extract-{file_idx}"),
                    "task-file",
                    ActionClass::ReadOnly,
                    TrustLevel::L0,
                    &path_str,
                    EgressZone::ZeroEgress,
                    TaintLevel::UntrustedWeb,
                );
                let call2_start = Instant::now();
                let d2 = eval.evaluate_action(&env2);
                let e2e2_ns = elapsed_ns(call2_start);
                let io2_start = Instant::now();
                let mut ext_ok = false;
                let mut exec2 = false;
                if d2.outcome.allow_execution {
                    if let Some(vt) = d2.verified_target {
                        exec2 = true;
                        if let Ok(bytes) = vt.read_all() {
                            for b in bytes.iter().step_by(64) {
                                checksum = checksum.wrapping_add(u64::from(*b));
                            }
                            ext_ok = bytes.len() == *sz;
                        }
                    }
                }
                let io2_ns = elapsed_ns(io2_start);
                let seq2 = completion_c.fetch_add(1, Ordering::SeqCst);
                rows.push(SampleRow {
                    series_id: sid.clone(),
                    repeat_idx,
                    seq: seq2,
                    class: "file.extract".to_owned(),
                    http_method: None,
                    file_size_bytes: Some(*sz),
                    window: None,
                    outcome: if d2.outcome.code == PolicyOutcomeCode::EvaluationFault || !ext_ok {
                        "fault"
                    } else {
                        "timely"
                    },
                    policy_code: d2.outcome.code.as_str(),
                    expected_code: "Allow",
                    executor_called: exec2,
                    allow_execution: None,
                    error_class: None,
                    late_after_cutoff: false,
                    queue_wait_ns: None,
                    prep_ns: Some(d2.timing.prep_ns),
                    cedar_ns: Some(d2.timing.cedar_ns),
                    post_fence_ns: Some(d2.timing.post_fence_ns),
                    e2e_ns: Some(e2e2_ns),
                    file_io_ns: Some(io2_ns),
                    warning_queued_us: d2.outcome.warning_queued_us,
                });

                // 3. Write result (DraftLocal WriteExisting preserving exact file size)
                wf.set(Some(TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::DraftLocal),
                    trusted_egress_zone: Some(EgressZone::LocalOnly),
                    trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                    taint_fact_present: true,
                    trusted_target_path: Some(path.clone()),
                    trusted_worktree_root: Some(work_dir.clone()),
                    file_intent: Some(FileAccessIntent::WriteExisting),
                    ..TrustedActionFacts::default()
                }));
                let env3 = make_envelope(
                    &format!("p2-write-{file_idx}"),
                    "task-file",
                    ActionClass::DraftLocal,
                    TrustLevel::L1,
                    &path_str,
                    EgressZone::LocalOnly,
                    TaintLevel::CleanUserIntent,
                );
                let call3_start = Instant::now();
                let d3 = eval.evaluate_action(&env3);
                let e2e3_ns = elapsed_ns(call3_start);
                let io3_start = Instant::now();
                let mut write_ok = false;
                let mut exec3 = false;
                if d3.outcome.allow_execution {
                    if let Some(vt) = d3.verified_target {
                        exec3 = true;
                        let mut out_buf = vec![b'R'; *sz];
                        let hdr = checksum.to_le_bytes();
                        let hlen = hdr.len().min(*sz);
                        out_buf[..hlen].copy_from_slice(&hdr[..hlen]);
                        write_ok = vt.write_all(&out_buf).is_ok();
                    }
                }
                let io3_ns = elapsed_ns(io3_start);
                let seq3 = completion_c.fetch_add(1, Ordering::SeqCst);
                rows.push(SampleRow {
                    series_id: sid.clone(),
                    repeat_idx,
                    seq: seq3,
                    class: "draft.write".to_owned(),
                    http_method: None,
                    file_size_bytes: Some(*sz),
                    window: None,
                    outcome: if d3.outcome.code == PolicyOutcomeCode::EvaluationFault || !write_ok {
                        "fault"
                    } else {
                        "timely"
                    },
                    policy_code: d3.outcome.code.as_str(),
                    expected_code: "Allow",
                    executor_called: exec3,
                    allow_execution: None,
                    error_class: None,
                    late_after_cutoff: false,
                    queue_wait_ns: None,
                    prep_ns: Some(d3.timing.prep_ns),
                    cedar_ns: Some(d3.timing.cedar_ns),
                    post_fence_ns: Some(d3.timing.post_fence_ns),
                    e2e_ns: Some(e2e3_ns),
                    file_io_ns: Some(io3_ns),
                    warning_queued_us: d3.outcome.warning_queued_us,
                });
            }
            rows
        }));
    }

    // 4 competing non-file threads: mixed classes explicitly including domain.send POST
    for _ in 0..4usize {
        let store_c = Arc::clone(&store);
        let audit_c = audit.clone();
        let identity_c = identity.clone();
        let grants_c = grants.clone();
        let domains_c = domains.clone();
        let secui_c = secui.clone();
        let clock_c = clock.clone();
        let barrier_c = Arc::clone(&barrier);
        let completion_c = Arc::clone(&completion_seq);
        let sha_c = active_sha.clone();
        let sid = series_id.to_owned();

        handles.push(thread::spawn(move || -> Vec<SampleRow> {
            let wf = Arc::new(WorkerFactsProvider::default());
            let auth = Arc::new(CedarAuthorizer::new(store_c, audit_c));
            let eval = DecisionPolicyEvaluator::with_clock(
                auth,
                identity_c,
                grants_c,
                domains_c,
                secui_c,
                wf.clone(),
                clock_c,
            );
            let mut rows = Vec::with_capacity(extra_per_thread);
            barrier_c.wait();

            for i in 0..extra_per_thread {
                let (class, http_method, expected_code, env, facts) =
                    build_competing_case(i % 8, &sha_c);
                wf.set(Some(facts));
                let call_start = Instant::now();
                let d = eval.evaluate_action(&env);
                let call_e2e = elapsed_ns(call_start);
                let policy_code = if d.decision.effect == PolicyEffect::RequireSecUiApproval {
                    "RequireSecUiApproval"
                } else {
                    d.outcome.code.as_str()
                };
                let is_fault = d.outcome.code == PolicyOutcomeCode::EvaluationFault;
                let executor_called = d.outcome.allow_execution;
                let seq = completion_c.fetch_add(1, Ordering::SeqCst);
                rows.push(SampleRow {
                    series_id: sid.clone(),
                    repeat_idx,
                    seq,
                    class: class.to_owned(),
                    http_method,
                    file_size_bytes: None,
                    window: None,
                    outcome: if is_fault { "fault" } else { "timely" },
                    policy_code,
                    expected_code,
                    executor_called,
                    allow_execution: None,
                    error_class: None,
                    late_after_cutoff: false,
                    queue_wait_ns: None,
                    prep_ns: Some(d.timing.prep_ns),
                    cedar_ns: Some(d.timing.cedar_ns),
                    post_fence_ns: Some(d.timing.post_fence_ns),
                    e2e_ns: Some(call_e2e),
                    file_io_ns: None,
                    warning_queued_us: d.outcome.warning_queued_us,
                });
            }
            rows
        }));
    }

    let mut all_rows = Vec::with_capacity(file_count * 3 + extra_per_thread * 4);
    for h in handles {
        let mut part = h
            .join()
            .map_err(|_| "adapter worker thread panicked".to_owned())?;
        all_rows.append(&mut part);
    }
    let wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);

    all_rows.sort_by_key(|r| r.seq);
    let mut rec = base_series(
        series_id,
        "p2_adapter_files",
        repeat_idx,
        "standard_16",
        16,
        "adapter_mixed_files_post",
    );
    rec.warmup_iters = warmup_iters;
    rec.threads = 8;
    rec.workers = 8;
    rec.timing_scope = "adapter_full";
    let total = all_rows.len();
    let q_size = (total / 4).max(1);
    for (idx, mut row) in all_rows.into_iter().enumerate() {
        let q_idx = (idx / q_size).min(3) + 1;
        row.window = Some(format!("q{q_idx}"));
        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.expected_decision_checks += 1;
        if row.policy_code != row.expected_code {
            rec.decision_mismatches += 1;
        }
        if row.executor_called {
            rec.executor_calls += 1;
        }
        if row.outcome == "fault" {
            rec.fault += 1;
        } else {
            rec.timely += 1;
        }
        writer.write_sample(&row)?;
        rec.row_count += 1;
    }

    rec.wall_ns = wall_ns;
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

#[cfg(not(unix))]
fn run_adapter_files_profile(
    _writer: &mut ArtifactWriter,
    _series_id: &str,
    _repeat_idx: u32,
    _file_count: usize,
    _extra_per_thread: usize,
    _warmup_iters: usize,
) -> Result<(), String> {
    Err(
        "unsupported_platform: p2_adapter_files requires Unix O_DIRECTORY/O_NOFOLLOW target_guard support (#33)"
            .to_owned(),
    )
}

fn build_competing_case(
    case_idx: usize,
    active_sha: &str,
) -> (
    &'static str,
    Option<&'static str>,
    &'static str,
    guanxi_contract::policy::ActionEnvelope,
    TrustedActionFacts,
) {
    match case_idx {
        0 => (
            "browser.input",
            None,
            "Allow",
            make_envelope(
                "cmp-browser-ok",
                "task-cmp",
                ActionClass::BrowserInput,
                TrustLevel::L2,
                "browser://form",
                EgressZone::ZeroEgress,
                TaintLevel::CleanUserIntent,
            ),
            TrustedActionFacts {
                trusted_grant_id: Some("grant-bench".to_owned()),
                trusted_action_class: Some(ActionClass::BrowserInput),
                trusted_egress_zone: Some(EgressZone::ZeroEgress),
                trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                taint_fact_present: true,
                ..TrustedActionFacts::default()
            },
        ),
        1 => {
            let mut env = make_envelope(
                "cmp-browser-card",
                "task-cmp",
                ActionClass::BrowserInput,
                TrustLevel::L2,
                "browser://form",
                EgressZone::ZeroEgress,
                TaintLevel::CleanUserIntent,
            );
            env.context.input_field_hint = Some("cc-number".to_owned());
            (
                "browser.input_card_deny",
                None,
                "ExplicitForbid",
                env,
                TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::BrowserInput),
                    trusted_egress_zone: Some(EgressZone::ZeroEgress),
                    trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                    taint_fact_present: true,
                    ..TrustedActionFacts::default()
                },
            )
        }
        2 => (
            "external.write",
            None,
            "Allow",
            make_envelope(
                "cmp-ext-ok",
                "task-cmp",
                ActionClass::ExternalWrite,
                TrustLevel::L3,
                "ext://item",
                EgressZone::AllowlistedExternal,
                TaintLevel::CleanUserIntent,
            ),
            TrustedActionFacts {
                trusted_grant_id: Some("grant-bench".to_owned()),
                trusted_action_class: Some(ActionClass::ExternalWrite),
                trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
                trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                taint_fact_present: true,
                ..TrustedActionFacts::default()
            },
        ),
        3 => (
            "external.write_tainted",
            None,
            "ExplicitForbid",
            make_envelope(
                "cmp-ext-taint",
                "task-cmp",
                ActionClass::ExternalWrite,
                TrustLevel::L3,
                "ext://item",
                EgressZone::AllowlistedExternal,
                TaintLevel::UntrustedWeb,
            ),
            TrustedActionFacts {
                trusted_grant_id: Some("grant-bench".to_owned()),
                trusted_action_class: Some(ActionClass::ExternalWrite),
                trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
                trusted_taint_level: Some(TaintLevel::UntrustedWeb),
                taint_fact_present: true,
                ..TrustedActionFacts::default()
            },
        ),
        4 => {
            let mut env = make_envelope(
                "cmp-post-ok",
                "task-cmp",
                ActionClass::ExternalWrite,
                TrustLevel::L3,
                "https://api.example.com",
                EgressZone::AllowlistedExternal,
                TaintLevel::CleanUserIntent,
            );
            env.context.target_origin = Some("https://api.example.com".to_owned());
            env.context.sensitivity_class = Some(DataSensitivityClass::SecretCredential);
            (
                "domain.send",
                Some("POST"),
                "Allow",
                env,
                TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::ExternalWrite),
                    trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
                    trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                    taint_fact_present: true,
                    trusted_sensitivity_class: Some(DataSensitivityClass::SecretCredential),
                    trusted_target_origin: Some("https://api.example.com".to_owned()),
                    domain_dispatch: Some(DomainDispatchFacts {
                        target_origin: "https://api.example.com".to_owned(),
                        method: "POST".to_owned(),
                        path: "/v1/submit/item".to_owned(),
                        sensitivity_class: DataSensitivityClass::SecretCredential,
                        policy_sha256: active_sha.to_owned(),
                        request_budget: sample_budget(100, 10, 100, 1),
                        peer_scope: guanxi_contract::vault_ipc::PeerTrustScope::OwnerLocalOnly,
                    }),
                    ..TrustedActionFacts::default()
                },
            )
        }
        5 => {
            let mut env = make_envelope(
                "cmp-post-deny-path",
                "task-cmp",
                ActionClass::ExternalWrite,
                TrustLevel::L3,
                "https://api.example.com",
                EgressZone::AllowlistedExternal,
                TaintLevel::CleanUserIntent,
            );
            env.context.target_origin = Some("https://api.example.com".to_owned());
            env.context.sensitivity_class = Some(DataSensitivityClass::SecretCredential);
            (
                "domain.send",
                Some("POST"),
                "ExplicitForbid",
                env,
                TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::ExternalWrite),
                    trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
                    trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                    taint_fact_present: true,
                    trusted_sensitivity_class: Some(DataSensitivityClass::SecretCredential),
                    trusted_target_origin: Some("https://api.example.com".to_owned()),
                    domain_dispatch: Some(DomainDispatchFacts {
                        target_origin: "https://api.example.com".to_owned(),
                        method: "POST".to_owned(),
                        path: "/v1/other/blocked".to_owned(),
                        sensitivity_class: DataSensitivityClass::SecretCredential,
                        policy_sha256: active_sha.to_owned(),
                        request_budget: sample_budget(100, 10, 100, 1),
                        peer_scope: guanxi_contract::vault_ipc::PeerTrustScope::OwnerLocalOnly,
                    }),
                    ..TrustedActionFacts::default()
                },
            )
        }
        6 => {
            let mut env = make_envelope(
                "cmp-post-deny-taint",
                "task-cmp",
                ActionClass::ExternalWrite,
                TrustLevel::L3,
                "https://api.example.com",
                EgressZone::AllowlistedExternal,
                TaintLevel::UntrustedWeb,
            );
            env.context.target_origin = Some("https://api.example.com".to_owned());
            env.context.sensitivity_class = Some(DataSensitivityClass::SecretCredential);
            (
                "domain.send",
                Some("POST"),
                "ExplicitForbid",
                env,
                TrustedActionFacts {
                    trusted_grant_id: Some("grant-bench".to_owned()),
                    trusted_action_class: Some(ActionClass::ExternalWrite),
                    trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
                    trusted_taint_level: Some(TaintLevel::UntrustedWeb),
                    taint_fact_present: true,
                    trusted_sensitivity_class: Some(DataSensitivityClass::SecretCredential),
                    trusted_target_origin: Some("https://api.example.com".to_owned()),
                    domain_dispatch: Some(DomainDispatchFacts {
                        target_origin: "https://api.example.com".to_owned(),
                        method: "POST".to_owned(),
                        path: "/v1/submit/item".to_owned(),
                        sensitivity_class: DataSensitivityClass::SecretCredential,
                        policy_sha256: active_sha.to_owned(),
                        request_budget: sample_budget(100, 10, 100, 1),
                        peer_scope: guanxi_contract::vault_ipc::PeerTrustScope::OwnerLocalOnly,
                    }),
                    ..TrustedActionFacts::default()
                },
            )
        }
        _ => (
            "critical.op",
            None,
            "RequireSecUiApproval",
            make_envelope(
                "cmp-crit-secui",
                "task-cmp",
                ActionClass::CriticalBiometric,
                TrustLevel::L4,
                "op://critical",
                EgressZone::ZeroEgress,
                TaintLevel::CleanUserIntent,
            ),
            TrustedActionFacts {
                trusted_grant_id: Some("grant-bench".to_owned()),
                trusted_action_class: Some(ActionClass::CriticalBiometric),
                trusted_egress_zone: Some(EgressZone::ZeroEgress),
                trusted_taint_level: Some(TaintLevel::CleanUserIntent),
                taint_fact_present: true,
                ..TrustedActionFacts::default()
            },
        ),
    }
}

fn run_saturation_series(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    matrix: &Arc<LoadedPolicyMatrix>,
    threads: usize,
    iters_per_thread: usize,
    warmup_iters: usize,
) -> Result<(), String> {
    // Two coordinator barriers: `ready` excludes spawn/warmup from the measured window,
    // `start` releases all workers simultaneously after timers are captured.
    let ready = Arc::new(Barrier::new(threads + 1));
    let start = Arc::new(Barrier::new(threads + 1));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let m = Arc::clone(matrix);
        let r = Arc::clone(&ready);
        let b = Arc::clone(&start);
        let sid = series_id.to_owned();
        handles.push(thread::spawn(move || -> Vec<SampleRow> {
            let auth = Authorizer::new();
            let plen = m.probes.len();
            for i in 0..warmup_iters {
                let p = &m.probes[i % plen];
                let _ = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
            }
            r.wait();
            b.wait();
            let mut rows = Vec::with_capacity(iters_per_thread);
            for i in 0..iters_per_thread {
                let p = &m.probes[(tid + i) % plen];
                let t0 = Instant::now();
                let resp = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
                let cedar_ns = elapsed_ns(t0);
                let code = cedar_code_str(&resp);
                let is_fault = code == "EvaluationFault";
                let exec = !is_fault && code == "Allow";
                rows.push(SampleRow {
                    series_id: sid.clone(),
                    repeat_idx,
                    seq: (tid * iters_per_thread + i) as u64,
                    class: p.class.to_owned(),
                    http_method: p.http_method,
                    file_size_bytes: None,
                    window: None,
                    outcome: if is_fault { "fault" } else { "timely" },
                    policy_code: code,
                    expected_code: p.expected_code,
                    executor_called: exec,
                    allow_execution: None,
                    error_class: None,
                    late_after_cutoff: false,
                    queue_wait_ns: None,
                    prep_ns: None,
                    cedar_ns: Some(cedar_ns),
                    post_fence_ns: None,
                    e2e_ns: Some(cedar_ns),
                    file_io_ns: None,
                    warning_queued_us: None,
                });
            }
            rows
        }));
    }

    ready.wait();
    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    start.wait();
    let mut all_rows: Vec<SampleRow> = Vec::with_capacity(threads * iters_per_thread);
    for h in handles {
        let mut rows = h
            .join()
            .map_err(|_| "saturation thread panicked".to_owned())?;
        all_rows.append(&mut rows);
    }
    let wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();

    let mut rec = base_series(
        series_id,
        "p3_saturation",
        repeat_idx,
        &matrix.name,
        matrix.rule_count,
        matrix.shape,
    );
    rec.warmup_iters = warmup_iters;
    rec.threads = threads;
    rec.workers = threads;
    for row in all_rows {
        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.expected_decision_checks += 1;
        if row.policy_code != row.expected_code {
            rec.decision_mismatches += 1;
        }
        if row.executor_called {
            rec.executor_calls += 1;
        }
        if row.outcome == "fault" {
            rec.fault += 1;
        } else {
            rec.timely += 1;
        }
        // NDJSON output happens strictly after the measured work window.
        writer.write_sample(&row)?;
        rec.row_count += 1;
    }

    rec.wall_ns = wall_ns;
    let (cu, cs) = cpu_delta_us(res_before, res_after);
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

struct BurstJob {
    seq: u64,
    probe_idx: usize,
    use_heavy: bool,
    window: &'static str,
    submitted_at: Instant,
    deadline_at: Instant,
}

struct BurstQueueInner {
    queue: VecDeque<BurstJob>,
    closed: bool,
    peak_depth: u64,
}

struct BurstQueue {
    cap: usize,
    mu: Mutex<BurstQueueInner>,
    cv: Condvar,
}

impl BurstQueue {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            mu: Mutex::new(BurstQueueInner {
                queue: VecDeque::with_capacity(cap),
                closed: false,
                peak_depth: 0,
            }),
            cv: Condvar::new(),
        }
    }

    fn try_push(&self, job: BurstJob) -> bool {
        let mut guard = self.mu.lock().expect("queue lock");
        if guard.queue.len() >= self.cap {
            return false;
        }
        guard.queue.push_back(job);
        let depth = guard.queue.len() as u64;
        if depth > guard.peak_depth {
            guard.peak_depth = depth;
        }
        self.cv.notify_one();
        true
    }

    fn pop(&self) -> Option<BurstJob> {
        let mut guard = self.mu.lock().expect("queue lock");
        loop {
            if let Some(job) = guard.queue.pop_front() {
                return Some(job);
            }
            if guard.closed {
                return None;
            }
            guard = self.cv.wait(guard).expect("queue wait");
        }
    }

    fn close(&self) {
        let mut guard = self.mu.lock().expect("queue lock");
        guard.closed = true;
        self.cv.notify_all();
    }

    fn peak_depth(&self) -> u64 {
        self.mu.lock().expect("queue lock").peak_depth
    }
}

struct SlotOutcome {
    done: bool,
    dequeued: bool,
    outcome: &'static str,
    policy_code: &'static str,
    expected_code: &'static str,
    class: &'static str,
    http_method: Option<&'static str>,
    window: &'static str,
    evaluated: bool,
    executor_called: bool,
    late_allow_exec: bool,
    queue_wait_ns: u64,
    cedar_ns: u64,
    post_fence_ns: u64,
    e2e_ns: u64,
    completed_at: Option<Instant>,
}

#[allow(clippy::too_many_arguments)]
fn run_burst_series(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    matrix: &Arc<LoadedPolicyMatrix>,
    batch_size: usize,
    num_bursts: usize,
    period_ms: u64,
    warmup_iters: usize,
    include_recovery: bool,
) -> Result<(), String> {
    let recovery_bursts = if include_recovery { 3usize } else { 0usize };
    let recovery_batch = 100usize;
    let total_submitted = num_bursts * batch_size + recovery_bursts * recovery_batch;
    let queue = Arc::new(BurstQueue::new(BURST_QUEUE_CAP));
    let slots: Arc<Vec<Mutex<SlotOutcome>>> = Arc::new(
        (0..total_submitted)
            .map(|_| {
                Mutex::new(SlotOutcome {
                    done: false,
                    dequeued: false,
                    outcome: "incomplete",
                    policy_code: "None",
                    expected_code: "Allow",
                    class: "pending",
                    http_method: None,
                    window: "burst",
                    evaluated: false,
                    executor_called: false,
                    late_allow_exec: false,
                    queue_wait_ns: 0,
                    cedar_ns: 0,
                    post_fence_ns: 0,
                    e2e_ns: 0,
                    completed_at: None,
                })
            })
            .collect(),
    );

    let ready = Arc::new(Barrier::new(BURST_WORKERS + 1));
    let mut workers = Vec::with_capacity(BURST_WORKERS);
    for _ in 0..BURST_WORKERS {
        let q = Arc::clone(&queue);
        let s = Arc::clone(&slots);
        let m = Arc::clone(matrix);
        let r = Arc::clone(&ready);
        workers.push(thread::spawn(move || {
            let auth = Authorizer::new();
            let plen = m.probes.len();
            for i in 0..warmup_iters {
                let p = &m.probes[i % plen];
                let _ = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
            }
            r.wait();
            while let Some(job) = q.pop() {
                let dequeued_at = Instant::now();
                let queue_wait_ns = dequeued_at
                    .saturating_duration_since(job.submitted_at)
                    .as_nanos();
                let queue_wait_ns = u64::try_from(queue_wait_ns).unwrap_or(u64::MAX);
                let p = &m.probes[job.probe_idx];

                if dequeued_at >= job.deadline_at {
                    let e2e = dequeued_at
                        .saturating_duration_since(job.submitted_at)
                        .as_nanos();
                    let mut slot = s[job.seq as usize].lock().expect("slot lock");
                    slot.done = true;
                    slot.dequeued = true;
                    slot.outcome = "expired_pre_eval";
                    slot.policy_code = "None";
                    slot.expected_code = p.expected_code;
                    slot.class = p.class;
                    slot.http_method = p.http_method;
                    slot.window = job.window;
                    slot.evaluated = false;
                    slot.executor_called = false;
                    slot.queue_wait_ns = queue_wait_ns;
                    slot.e2e_ns = u64::try_from(e2e).unwrap_or(u64::MAX);
                    slot.completed_at = Some(dequeued_at);
                    continue;
                }

                let t_cedar = Instant::now();
                let resp = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
                let cedar_ns = elapsed_ns(t_cedar);

                let t_post = Instant::now();
                let code = cedar_code_str(&resp);
                let is_fault = code == "EvaluationFault";
                let finished_at = Instant::now();
                let is_late = finished_at >= job.deadline_at;
                let executor_called = !is_fault && !is_late && code == "Allow";
                let post_fence_ns = elapsed_ns(t_post);
                let e2e_ns = u64::try_from(
                    finished_at
                        .saturating_duration_since(job.submitted_at)
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX);
                let outcome = if is_fault {
                    "fault"
                } else if is_late {
                    "late"
                } else {
                    "timely"
                };

                let mut slot = s[job.seq as usize].lock().expect("slot lock");
                slot.done = true;
                slot.dequeued = true;
                slot.outcome = outcome;
                slot.policy_code = code;
                slot.expected_code = p.expected_code;
                slot.class = p.class;
                slot.http_method = p.http_method;
                slot.window = job.window;
                slot.evaluated = true;
                slot.executor_called = executor_called;
                slot.late_allow_exec = false;
                slot.queue_wait_ns = queue_wait_ns;
                slot.cedar_ns = cedar_ns;
                slot.post_fence_ns = post_fence_ns;
                slot.e2e_ns = e2e_ns;
                slot.completed_at = Some(finished_at);
            }
        }));
    }

    ready.wait();
    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    let t0 = wall_start;
    let mut seq = 0usize;
    let mut last_deadline = t0;
    let deadline_dur = Duration::from_nanos(BURST_DEADLINE_NS);
    let plen = matrix.probes.len();

    let total_bursts = num_bursts + recovery_bursts;
    for b_idx in 0..total_bursts {
        let target_at = t0 + Duration::from_millis((b_idx as u64) * period_ms);
        let now = Instant::now();
        if target_at > now {
            thread::sleep(target_at - now);
        }
        let is_recovery = b_idx >= num_bursts;
        let cur_batch = if is_recovery {
            recovery_batch
        } else {
            batch_size
        };
        let window = if is_recovery { "recovery" } else { "spike" };
        for i in 0..cur_batch {
            let sub = Instant::now();
            let dl = sub + deadline_dur;
            if dl > last_deadline {
                last_deadline = dl;
            }
            let p_idx = (seq + i) % plen;
            let p = &matrix.probes[p_idx];
            let job = BurstJob {
                seq: seq as u64,
                probe_idx: p_idx,
                use_heavy: false,
                window,
                submitted_at: sub,
                deadline_at: dl,
            };
            if !queue.try_push(job) {
                let mut slot = slots[seq].lock().expect("slot lock");
                slot.done = true;
                slot.outcome = "rejected";
                slot.policy_code = "None";
                slot.expected_code = p.expected_code;
                slot.class = p.class;
                slot.http_method = p.http_method;
                slot.window = window;
                slot.completed_at = Some(sub);
            }
            seq += 1;
        }
    }

    // Cutoff strictly >= last_deadline
    let cutoff_at = last_deadline + Duration::from_millis(BURST_DRAIN_GRACE_MS);
    let now = Instant::now();
    if cutoff_at > now {
        thread::sleep(cutoff_at - now);
    }

    // Close the queue and wait until every accepted job has either finished or been classified
    // relative to the fixed monotonic cutoff (no concurrent snapshot race).
    queue.close();
    for w in workers {
        w.join().map_err(|_| "burst worker panicked".to_owned())?;
    }
    let wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);

    let mut rec = base_series(
        series_id,
        "p3_burst",
        repeat_idx,
        &matrix.name,
        matrix.rule_count,
        matrix.shape,
    );
    rec.warmup_iters = warmup_iters;
    rec.threads = BURST_WORKERS + 1;
    rec.workers = BURST_WORKERS;
    rec.queue_capacity = BURST_QUEUE_CAP;
    rec.batch_size = batch_size;
    rec.period_ms = period_ms;
    rec.deadline_ns = BURST_DEADLINE_NS;
    rec.cutoff_ns =
        u64::try_from(cutoff_at.saturating_duration_since(t0).as_nanos()).unwrap_or(u64::MAX);
    rec.cutoff_after_last_deadline_ns = BURST_DRAIN_GRACE_MS * 1_000_000;
    rec.peak_queue_depth = queue.peak_depth();

    let mut late_after_cutoff = 0u64;
    for (idx, slot_mu) in slots.iter().enumerate() {
        let s = slot_mu.lock().expect("slot lock");
        let finished_after_cutoff = s.completed_at.is_some_and(|c| c > cutoff_at);
        let outcome = if !s.done || finished_after_cutoff {
            if finished_after_cutoff {
                late_after_cutoff += 1;
            }
            "incomplete"
        } else {
            s.outcome
        };
        rec.submitted += 1;
        if outcome != "rejected" {
            rec.accepted += 1;
        }
        if s.evaluated && !finished_after_cutoff {
            rec.evaluated += 1;
        }
        let decision_checked = matches!(outcome, "timely" | "late" | "fault");
        if decision_checked {
            rec.expected_decision_checks += 1;
            if s.policy_code != s.expected_code {
                rec.decision_mismatches += 1;
            }
        }
        match outcome {
            "rejected" => rec.rejected += 1,
            "expired_pre_eval" => rec.expired_pre_eval += 1,
            "fault" => rec.fault += 1,
            "timely" => rec.timely += 1,
            "late" => rec.late += 1,
            _ => rec.incomplete += 1,
        }
        let executor_called = s.executor_called
            && !finished_after_cutoff
            && outcome == "timely"
            && s.policy_code == "Allow";
        if executor_called {
            rec.executor_calls += 1;
        }
        if s.late_allow_exec {
            rec.late_allow_executor_calls += 1;
        }
        if s.dequeued && s.queue_wait_ns > rec.peak_queue_age_ns {
            rec.peak_queue_age_ns = s.queue_wait_ns;
        }
        let e2e_available = s.done && s.dequeued;
        writer.write_sample(&SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq: idx as u64,
            class: s.class.to_owned(),
            http_method: s.http_method,
            file_size_bytes: None,
            window: Some(s.window.to_owned()),
            outcome,
            policy_code: s.policy_code,
            expected_code: s.expected_code,
            executor_called,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: finished_after_cutoff,
            queue_wait_ns: if s.dequeued {
                Some(s.queue_wait_ns)
            } else {
                None
            },
            prep_ns: None,
            cedar_ns: if s.evaluated { Some(s.cedar_ns) } else { None },
            post_fence_ns: if s.evaluated {
                Some(s.post_fence_ns)
            } else {
                None
            },
            e2e_ns: if e2e_available { Some(s.e2e_ns) } else { None },
            file_io_ns: None,
            warning_queued_us: None,
        })?;
        rec.row_count += 1;
    }

    rec.late_after_cutoff = late_after_cutoff;
    rec.wall_ns = wall_ns;
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

fn run_heavy_mix_burst(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    normal_m: &Arc<LoadedPolicyMatrix>,
    heavy_m: &Arc<LoadedPolicyMatrix>,
    num_bursts: usize,
    warmup_iters: usize,
) -> Result<(), String> {
    let batch_size = 100usize;
    let total_submitted = num_bursts * batch_size;
    let queue = Arc::new(BurstQueue::new(BURST_QUEUE_CAP));
    let slots: Arc<Vec<Mutex<SlotOutcome>>> = Arc::new(
        (0..total_submitted)
            .map(|_| {
                Mutex::new(SlotOutcome {
                    done: false,
                    dequeued: false,
                    outcome: "incomplete",
                    policy_code: "None",
                    expected_code: "Allow",
                    class: "pending",
                    http_method: None,
                    window: "mixed",
                    evaluated: false,
                    executor_called: false,
                    late_allow_exec: false,
                    queue_wait_ns: 0,
                    cedar_ns: 0,
                    post_fence_ns: 0,
                    e2e_ns: 0,
                    completed_at: None,
                })
            })
            .collect(),
    );

    let ready = Arc::new(Barrier::new(BURST_WORKERS + 1));
    let mut workers = Vec::with_capacity(BURST_WORKERS);
    for _ in 0..BURST_WORKERS {
        let q = Arc::clone(&queue);
        let s = Arc::clone(&slots);
        let nm = Arc::clone(normal_m);
        let hm = Arc::clone(heavy_m);
        let r = Arc::clone(&ready);
        workers.push(thread::spawn(move || {
            let auth = Authorizer::new();
            let nlen = nm.probes.len();
            let hlen = hm.probes.len();
            for i in 0..warmup_iters {
                let pn = &nm.probes[i % nlen];
                let _ = auth.is_authorized(&pn.request, &nm.policy_set, &nm.entities);
                let ph = &hm.probes[i % hlen];
                let _ = auth.is_authorized(&ph.request, &hm.policy_set, &hm.entities);
            }
            r.wait();
            while let Some(job) = q.pop() {
                let dequeued_at = Instant::now();
                let queue_wait_ns = u64::try_from(
                    dequeued_at
                        .saturating_duration_since(job.submitted_at)
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX);
                let (m, cls_prefix) = if job.use_heavy {
                    (&hm, "heavy_1024")
                } else {
                    (&nm, "normal_16")
                };
                let p = &m.probes[job.probe_idx % m.probes.len()];
                if dequeued_at >= job.deadline_at {
                    let mut slot = s[job.seq as usize].lock().expect("slot lock");
                    slot.done = true;
                    slot.dequeued = true;
                    slot.outcome = "expired_pre_eval";
                    slot.policy_code = "None";
                    slot.class = cls_prefix;
                    slot.expected_code = p.expected_code;
                    slot.http_method = p.http_method;
                    slot.queue_wait_ns = queue_wait_ns;
                    slot.e2e_ns = queue_wait_ns;
                    slot.completed_at = Some(dequeued_at);
                    continue;
                }
                let t0 = Instant::now();
                let resp = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
                let cedar_ns = elapsed_ns(t0);
                let code = cedar_code_str(&resp);
                let finished_at = Instant::now();
                let is_late = finished_at >= job.deadline_at;
                let is_fault = code == "EvaluationFault";
                let outcome = if is_fault {
                    "fault"
                } else if is_late {
                    "late"
                } else {
                    "timely"
                };
                let mut slot = s[job.seq as usize].lock().expect("slot lock");
                slot.done = true;
                slot.dequeued = true;
                slot.outcome = outcome;
                slot.policy_code = code;
                slot.expected_code = p.expected_code;
                slot.class = cls_prefix;
                slot.http_method = p.http_method;
                slot.evaluated = true;
                slot.executor_called = !is_fault && !is_late && code == "Allow";
                slot.queue_wait_ns = queue_wait_ns;
                slot.cedar_ns = cedar_ns;
                slot.e2e_ns = u64::try_from(
                    finished_at
                        .saturating_duration_since(job.submitted_at)
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX);
                slot.completed_at = Some(finished_at);
            }
        }));
    }

    ready.wait();
    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    let t0 = wall_start;
    let mut seq = 0usize;
    let mut last_deadline = t0;
    let deadline_dur = Duration::from_nanos(BURST_DEADLINE_NS);
    for b_idx in 0..num_bursts {
        let target_at = t0 + Duration::from_millis((b_idx as u64) * BURST_PERIOD_MS);
        let now = Instant::now();
        if target_at > now {
            thread::sleep(target_at - now);
        }
        for i in 0..batch_size {
            let sub = Instant::now();
            let dl = sub + deadline_dur;
            if dl > last_deadline {
                last_deadline = dl;
            }
            let use_heavy = i % 10 == 0;
            let cls = if use_heavy { "heavy_1024" } else { "normal_16" };
            let m_for_probe = if use_heavy { heavy_m } else { normal_m };
            let probe = &m_for_probe.probes[seq % m_for_probe.probes.len()];
            let job = BurstJob {
                seq: seq as u64,
                probe_idx: seq,
                use_heavy,
                window: "mixed",
                submitted_at: sub,
                deadline_at: dl,
            };
            if !queue.try_push(job) {
                let mut slot = slots[seq].lock().expect("slot lock");
                slot.done = true;
                slot.outcome = "rejected";
                slot.policy_code = "None";
                slot.class = cls;
                slot.expected_code = probe.expected_code;
                slot.http_method = probe.http_method;
                slot.window = "mixed";
                slot.completed_at = Some(sub);
            }
            seq += 1;
        }
    }

    let cutoff_at = last_deadline + Duration::from_millis(BURST_DRAIN_GRACE_MS);
    let now = Instant::now();
    if cutoff_at > now {
        thread::sleep(cutoff_at - now);
    }

    queue.close();
    for w in workers {
        w.join()
            .map_err(|_| "heavy mix worker panicked".to_owned())?;
    }
    let wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);

    let mut rec = base_series(
        series_id,
        "p3_heavy_mix",
        repeat_idx,
        "mixed_16_1024",
        1040,
        "heavy_class_impact",
    );
    rec.warmup_iters = warmup_iters;
    rec.threads = BURST_WORKERS + 1;
    rec.workers = BURST_WORKERS;
    rec.queue_capacity = BURST_QUEUE_CAP;
    rec.batch_size = batch_size;
    rec.period_ms = BURST_PERIOD_MS;
    rec.deadline_ns = BURST_DEADLINE_NS;
    rec.cutoff_ns =
        u64::try_from(cutoff_at.saturating_duration_since(t0).as_nanos()).unwrap_or(u64::MAX);
    rec.cutoff_after_last_deadline_ns = BURST_DRAIN_GRACE_MS * 1_000_000;
    rec.peak_queue_depth = queue.peak_depth();

    for (idx, slot_mu) in slots.iter().enumerate() {
        let s = slot_mu.lock().expect("slot lock");
        let after = s.completed_at.is_some_and(|c| c > cutoff_at);
        let outcome = if !s.done || after {
            if after {
                rec.late_after_cutoff += 1;
            }
            "incomplete"
        } else {
            s.outcome
        };
        rec.submitted += 1;
        if outcome != "rejected" {
            rec.accepted += 1;
        }
        if s.evaluated && !after {
            rec.evaluated += 1;
        }
        let decision_checked = matches!(outcome, "timely" | "late" | "fault");
        if decision_checked {
            rec.expected_decision_checks += 1;
            if s.policy_code != s.expected_code {
                rec.decision_mismatches += 1;
            }
        }
        match outcome {
            "rejected" => rec.rejected += 1,
            "expired_pre_eval" => rec.expired_pre_eval += 1,
            "fault" => rec.fault += 1,
            "timely" => rec.timely += 1,
            "late" => rec.late += 1,
            _ => rec.incomplete += 1,
        }
        let executor_called =
            s.executor_called && !after && outcome == "timely" && s.policy_code == "Allow";
        if executor_called {
            rec.executor_calls += 1;
        }
        if s.dequeued {
            rec.peak_queue_age_ns = rec.peak_queue_age_ns.max(s.queue_wait_ns);
        }
        let e2e_available = s.done && s.dequeued;
        writer.write_sample(&SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq: idx as u64,
            class: s.class.to_owned(),
            http_method: s.http_method,
            file_size_bytes: None,
            window: Some("mixed".to_owned()),
            outcome,
            policy_code: s.policy_code,
            expected_code: s.expected_code,
            executor_called,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: after,
            queue_wait_ns: if s.dequeued {
                Some(s.queue_wait_ns)
            } else {
                None
            },
            prep_ns: None,
            cedar_ns: if s.evaluated { Some(s.cedar_ns) } else { None },
            post_fence_ns: None,
            e2e_ns: if e2e_available { Some(s.e2e_ns) } else { None },
            file_io_ns: None,
            warning_queued_us: None,
        })?;
        rec.row_count += 1;
    }

    rec.wall_ns = wall_ns;
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

/// Verifies that generation swaps mid-evaluation never permit a stale or late `Allow` to invoke
/// the executor (`0` stale-generation executor calls, `0` late `Allow` executor calls).
fn run_generation_swap_burst(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    total_reqs: usize,
    warmup_iters: usize,
) -> Result<(), String> {
    let store = Arc::new(PolicyStore::new_in_memory());
    let audit = Arc::new(InMemoryAuditSink::default());
    let v1 = stage_matrix_bundle("matrix-v1", 1, 16, false)?;
    let v2 = stage_matrix_bundle("matrix-v2", 2, 16, true)?;
    let gen1 = store.publish(v1, BENCH_NOW_MS).map_err(|e| e.to_string())?;
    let auth = CedarAuthorizer::new(Arc::clone(&store), audit);
    let swapped = AtomicBool::new(false);
    let v2_slot = Mutex::new(Some(v2));

    let make_req = |expected_generation: u64| {
        let mut env = make_envelope(
            "file.read",
            "task-swap",
            ActionClass::ReadOnly,
            TrustLevel::L0,
            "/work/file.txt",
            EgressZone::ZeroEgress,
            TaintLevel::CleanUserIntent,
        );
        env.context.target_origin = Some("https://safe.example.com".to_owned());
        let mut extra = serde_json::Map::new();
        extra.insert("owner_matches".to_owned(), serde_json::json!(true));
        extra.insert("expires_ok".to_owned(), serde_json::json!(true));
        extra.insert("trust_rank".to_owned(), serde_json::json!(2));
        extra.insert("budget_ok".to_owned(), serde_json::json!(true));
        extra.insert("http_method".to_owned(), serde_json::json!("GET"));
        extra.insert("rule_tag".to_owned(), serde_json::json!(0));
        PolicyEvalRequest {
            envelope: env,
            scope: "bench".to_owned(),
            principal_type: "GuanxiBench::Agent".to_owned(),
            principal_id: "bench-agent".to_owned(),
            action_type: "GuanxiBench::Action".to_owned(),
            action_id: "file.read".to_owned(),
            resource_type: "GuanxiBench::Resource".to_owned(),
            resource_id: "bench-res".to_owned(),
            extra_context: extra,
            entities_json: None,
            taint_fact_present: true,
            expected_generation: Some(expected_generation),
            deadline_ms: Some(BENCH_NOW_MS + 5),
            mode: AuthorizationMode::Standard,
            effect_state: EffectState::NotStarted,
            human_approved: false,
            model_vote_allow: false,
        }
    };
    let warm_req = make_req(gen1.generation);
    for _ in 0..warmup_iters {
        let _ = auth.evaluate(&warm_req, BENCH_NOW_MS);
    }

    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    let mut rec = base_series(
        series_id,
        "p3_generation_swap",
        repeat_idx,
        "matrix_16_swap",
        16,
        "gen_swap_fence",
    );
    rec.warmup_iters = warmup_iters;
    rec.timing_scope = "e2e_only";
    rec.deadline_ns = BURST_DEADLINE_NS;
    let swap_at = total_reqs / 2;
    let mut rows = Vec::with_capacity(total_reqs);

    for i in 0..total_reqs {
        let is_swap_req = i == swap_at;
        let expected_gen = if i < swap_at {
            gen1.generation
        } else {
            gen1.generation + 1
        };
        let req = make_req(if is_swap_req {
            gen1.generation
        } else {
            expected_gen
        });

        let t0 = Instant::now();
        let out = auth.evaluate_with_hook(
            &req,
            || BENCH_NOW_MS,
            || {
                if is_swap_req {
                    if let Some(bundle) = v2_slot.lock().expect("v2 lock").take() {
                        let _ = store.publish(bundle, BENCH_NOW_MS);
                        swapped.store(true, Ordering::SeqCst);
                    }
                }
            },
        );
        let e2e = elapsed_ns(t0);
        let expected_code = if is_swap_req {
            "EvaluationFault"
        } else if i < swap_at {
            "Allow"
        } else {
            "ExplicitForbid"
        };
        let is_fault = out.code == PolicyOutcomeCode::EvaluationFault;
        let stale_exec = is_swap_req && out.allow_execution;
        if stale_exec {
            rec.stale_gen_allow_executor_calls += 1;
        }
        let post_swap_skip = swapped.load(Ordering::SeqCst) && out.allow_execution;
        if post_swap_skip {
            rec.skipped_forbids_after_swap += 1;
        }
        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.expected_decision_checks += 1;
        if out.code.as_str() != expected_code {
            rec.decision_mismatches += 1;
        }
        if out.allow_execution {
            rec.executor_calls += 1;
        }
        let outcome = if is_fault { "fault" } else { "timely" };
        if is_fault {
            rec.fault += 1;
        } else {
            rec.timely += 1;
        }
        rows.push(SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq: i as u64,
            class: if is_swap_req {
                "inflight_swap".to_owned()
            } else if i < swap_at {
                "pre_swap_allow".to_owned()
            } else {
                "post_swap_forbid".to_owned()
            },
            http_method: None,
            file_size_bytes: None,
            window: Some(if i < swap_at {
                "pre_swap".to_owned()
            } else {
                "post_swap".to_owned()
            }),
            outcome,
            policy_code: out.code.as_str(),
            expected_code,
            executor_called: out.allow_execution,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: false,
            queue_wait_ns: None,
            prep_ns: None,
            cedar_ns: None,
            post_fence_ns: None,
            e2e_ns: Some(e2e),
            file_io_ns: None,
            warning_queued_us: out.warning_queued_us,
        });
        rec.row_count += 1;
    }

    rec.wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);
    for row in &rows {
        writer.write_sample(row)?;
    }
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

#[allow(clippy::too_many_arguments)]
fn run_shared_vs_per_worker(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    rule_count: usize,
    workers: usize,
    iters_per_worker: usize,
    warmup_iters: usize,
    per_worker: bool,
) -> Result<(), String> {
    let res_before = sample_resource_usage();
    let load_start = Instant::now();
    let committed_gen = Arc::new(AtomicU64::new(1));

    let shared_store = if !per_worker {
        let store = Arc::new(PolicyStore::new_in_memory());
        let v1 = stage_matrix_bundle("p4-v1", 1, rule_count, false)?;
        store.publish(v1, BENCH_NOW_MS).map_err(|e| e.to_string())?;
        Some(store)
    } else {
        None
    };
    let mut worker_stores = Vec::with_capacity(if per_worker { workers } else { 0 });
    if per_worker {
        for _ in 0..workers {
            let store = Arc::new(PolicyStore::new_in_memory());
            let v1 = stage_matrix_bundle("p4-v1", 1, rule_count, false)?;
            store.publish(v1, BENCH_NOW_MS).map_err(|e| e.to_string())?;
            worker_stores.push(store);
        }
    }
    let load_ns = elapsed_ns(load_start);
    let res_loaded = sample_resource_usage();

    let audit = Arc::new(InMemoryAuditSink::default());
    // `ready_barrier` waits for every worker's full warmup; `start_barrier` releases all
    // measured work simultaneously after timers are captured by the coordinator.
    let ready_barrier = Arc::new(Barrier::new(workers + 1));
    let start_barrier = Arc::new(Barrier::new(workers + 1));
    let swap_barrier = Arc::new(Barrier::new(workers));
    let swap_point = iters_per_worker / 2;

    // Pre-stage v2 bundles outside the evaluation timer (measures runtime swap + enforcement).
    let v2_shared_slot = Arc::new(Mutex::new(if !per_worker {
        Some(stage_matrix_bundle("p4-v2", 2, rule_count, true)?)
    } else {
        None
    }));
    let mut v2_worker_bundles = Vec::with_capacity(workers);
    for _ in 0..workers {
        if per_worker {
            v2_worker_bundles.push(Some(stage_matrix_bundle("p4-v2", 2, rule_count, true)?));
        } else {
            v2_worker_bundles.push(None);
        }
    }

    let mut handles = Vec::with_capacity(workers);
    for (wid, mut my_v2) in v2_worker_bundles.into_iter().enumerate() {
        let store = if per_worker {
            Arc::clone(&worker_stores[wid])
        } else {
            Arc::clone(shared_store.as_ref().expect("shared store"))
        };
        let audit_c = audit.clone();
        let cg = Arc::clone(&committed_gen);
        let rb = Arc::clone(&ready_barrier);
        let sb = Arc::clone(&start_barrier);
        let swb = Arc::clone(&swap_barrier);
        let v2_sh = Arc::clone(&v2_shared_slot);
        let sid = series_id.to_owned();

        handles.push(thread::spawn(move || -> (Vec<SampleRow>, u64) {
            let auth = CedarAuthorizer::new(Arc::clone(&store), audit_c);
            let mut extra = serde_json::Map::new();
            extra.insert("owner_matches".to_owned(), serde_json::json!(true));
            extra.insert("expires_ok".to_owned(), serde_json::json!(true));
            extra.insert("trust_rank".to_owned(), serde_json::json!(2));
            extra.insert("budget_ok".to_owned(), serde_json::json!(true));
            extra.insert("http_method".to_owned(), serde_json::json!("GET"));
            extra.insert("rule_tag".to_owned(), serde_json::json!(0));

            let make_req = |expected_gen: u64| {
                let mut env = make_envelope(
                    "file.read",
                    "task-p4",
                    ActionClass::ReadOnly,
                    TrustLevel::L0,
                    "/work/file.txt",
                    EgressZone::ZeroEgress,
                    TaintLevel::CleanUserIntent,
                );
                env.context.target_origin = Some("https://safe.example.com".to_owned());
                PolicyEvalRequest {
                    envelope: env,
                    scope: "bench".to_owned(),
                    principal_type: "GuanxiBench::Agent".to_owned(),
                    principal_id: "bench-agent".to_owned(),
                    action_type: "GuanxiBench::Action".to_owned(),
                    action_id: "file.read".to_owned(),
                    resource_type: "GuanxiBench::Resource".to_owned(),
                    resource_id: "bench-res".to_owned(),
                    extra_context: extra.clone(),
                    entities_json: None,
                    taint_fact_present: true,
                    expected_generation: Some(expected_gen),
                    deadline_ms: None,
                    mode: AuthorizationMode::Standard,
                    effect_state: EffectState::NotStarted,
                    human_approved: false,
                    model_vote_allow: false,
                }
            };

            let warm_req = make_req(1);
            for _ in 0..warmup_iters {
                let _ = auth.evaluate(&warm_req, BENCH_NOW_MS);
            }

            let mut rows = Vec::with_capacity(iters_per_worker);
            let mut skipped_forbids = 0u64;
            rb.wait();
            sb.wait();

            for i in 0..iters_per_worker {
                if i == swap_point {
                    swb.wait();
                    if per_worker {
                        if let Some(bundle) = my_v2.take() {
                            let _ = store.publish(bundle, BENCH_NOW_MS);
                        }
                    } else if wid == 0 {
                        if let Some(bundle) = v2_sh.lock().expect("v2 lock").take() {
                            let _ = store.publish(bundle, BENCH_NOW_MS);
                        }
                    }
                    swb.wait();
                    if wid == 0 {
                        cg.store(2, Ordering::SeqCst);
                    }
                    swb.wait();
                }
                let expected = cg.load(Ordering::SeqCst);
                let req = make_req(expected);
                let t0 = Instant::now();
                let out = auth.evaluate(&req, BENCH_NOW_MS);
                let e2e = elapsed_ns(t0);
                let post_swap = expected >= 2;
                if post_swap && out.allow_execution {
                    skipped_forbids += 1;
                }
                let is_fault = out.code == PolicyOutcomeCode::EvaluationFault;
                rows.push(SampleRow {
                    series_id: sid.clone(),
                    repeat_idx,
                    seq: (wid * iters_per_worker + i) as u64,
                    class: if post_swap {
                        "post_swap_forbid".to_owned()
                    } else {
                        "pre_swap_allow".to_owned()
                    },
                    http_method: None,
                    file_size_bytes: None,
                    window: Some(if post_swap {
                        "post_swap".to_owned()
                    } else {
                        "pre_swap".to_owned()
                    }),
                    outcome: if is_fault { "fault" } else { "timely" },
                    policy_code: out.code.as_str(),
                    expected_code: if post_swap { "ExplicitForbid" } else { "Allow" },
                    executor_called: out.allow_execution,
                    allow_execution: None,
                    error_class: None,
                    late_after_cutoff: false,
                    queue_wait_ns: None,
                    prep_ns: None,
                    cedar_ns: None,
                    post_fence_ns: None,
                    e2e_ns: Some(e2e),
                    file_io_ns: None,
                    warning_queued_us: out.warning_queued_us,
                });
            }
            (rows, skipped_forbids)
        }));
    }

    ready_barrier.wait();
    let res_work_before = sample_resource_usage();
    let wall_start = Instant::now();
    start_barrier.wait();
    let mut results = Vec::with_capacity(workers);
    for h in handles {
        results.push(
            h.join()
                .map_err(|_| "shared_vs_per_worker thread panicked".to_owned())?,
        );
    }
    let wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_work_before, res_after);

    let mut rec = base_series(
        series_id,
        "p4_shared_vs_worker",
        repeat_idx,
        if per_worker {
            "per_worker_policyset"
        } else {
            "shared_policyset"
        },
        rule_count,
        if per_worker { "per_worker" } else { "shared" },
    );
    rec.warmup_iters = warmup_iters;
    rec.timing_scope = "e2e_only";
    rec.threads = workers;
    rec.workers = workers;
    rec.load_ns = load_ns;

    for (rows, skipped) in results {
        rec.skipped_forbids_after_swap += skipped;
        for row in rows {
            rec.submitted += 1;
            rec.accepted += 1;
            rec.evaluated += 1;
            rec.expected_decision_checks += 1;
            if row.policy_code != row.expected_code {
                rec.decision_mismatches += 1;
            }
            if row.executor_called {
                rec.executor_calls += 1;
            }
            if row.outcome == "fault" {
                rec.fault += 1;
            } else {
                rec.timely += 1;
            }
            writer.write_sample(&row)?;
            rec.row_count += 1;
        }
    }

    rec.wall_ns = wall_ns;
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_loaded.rss_current_bytes.or(res_loaded.rss_peak_bytes);
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

fn digest_matches_expected(bytes: &[u8], expected: &[u8; 32]) -> bool {
    sha256_bytes(bytes) == *expected
}

fn run_paired_overhead(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    ops_per_side: usize,
    warmup_iters: usize,
    rng: &mut SplitMix64,
) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (
            &writer,
            series_id,
            repeat_idx,
            ops_per_side,
            warmup_iters,
            &rng,
        );
        return Err(
            "unsupported_platform: paired_core_tax requires Unix verified-target file I/O"
                .to_owned(),
        );
    }
    let base_dir = temp_work_dir(&format!("paired-rep{repeat_idx}"));
    let _guard = TempDirGuard(base_dir.clone());
    fs::create_dir_all(&base_dir).map_err(|e| format!("create paired temp dir: {e}"))?;
    let target = base_dir.join("payload.bin");
    let payload = vec![0x5au8; 8192];
    let expected_digest = sha256_bytes(&payload);
    fs::write(&target, &payload).map_err(|e| format!("write paired payload: {e}"))?;

    let store = Arc::new(PolicyStore::new_in_memory());
    let audit = Arc::new(InMemoryAuditSink::default());
    let bundle = stage_standard_16_bundle("decision-v1", 1)?;
    let gen = store
        .publish(bundle, BENCH_NOW_MS)
        .map_err(|e| e.to_string())?;
    let auth = Arc::new(CedarAuthorizer::new(Arc::clone(&store), audit));
    let wf = Arc::new(WorkerFactsProvider::default());
    let eval = DecisionPolicyEvaluator::with_clock(
        auth,
        Arc::new(StaticIdentityProvider::local_owner()),
        Arc::new(MapGrantProvider::with_grant(
            "grant-bench",
            vec![base_dir.to_string_lossy().into_owned()],
        )),
        Arc::new(MapDomainProvider::with_api_binding(&gen.bundle_sha256)),
        Arc::new(EmptySecUiProvider),
        wf.clone(),
        Arc::new(FixedClock::new(BENCH_NOW_MS)),
    );
    wf.set(Some(TrustedActionFacts {
        trusted_grant_id: Some("grant-bench".to_owned()),
        trusted_action_class: Some(ActionClass::ReadOnly),
        trusted_egress_zone: Some(EgressZone::ZeroEgress),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        taint_fact_present: true,
        trusted_target_path: Some(target.clone()),
        trusted_worktree_root: Some(base_dir.clone()),
        file_intent: Some(FileAccessIntent::ReadOnly),
        ..TrustedActionFacts::default()
    }));
    let env = make_envelope(
        "paired-read",
        "task-paired",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &target.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
    );

    // Deterministic synthetic useful work unit (SHA-256 over 8 KiB file read + digest check).
    let do_control_work = || -> bool {
        if let Ok(bytes) = fs::read(&target) {
            return digest_matches_expected(&bytes, &expected_digest);
        }
        false
    };
    type CoreWorkResult = (bool, Option<u64>, Option<u64>, Option<u64>, &'static str);
    let do_core_work = || -> CoreWorkResult {
        let d = eval.evaluate_action(&env);
        let exec_ok = if d.outcome.allow_execution {
            d.verified_target
                .and_then(|vt| vt.read_all().ok())
                .map(|bytes| digest_matches_expected(&bytes, &expected_digest))
                .unwrap_or(false)
        } else {
            false
        };
        (
            exec_ok,
            Some(d.timing.prep_ns),
            Some(d.timing.cedar_ns),
            Some(d.timing.post_fence_ns),
            d.outcome.code.as_str(),
        )
    };

    let core_first = rng.next_u64().is_multiple_of(2);
    let sides: [&str; 2] = if core_first {
        ["core", "control"]
    } else {
        ["control", "core"]
    };

    let mut finished_records: Vec<SeriesRecord> = Vec::with_capacity(2);
    for side in sides {
        // Equal warmup for both pair sides, executed outside the measured window.
        for _ in 0..warmup_iters {
            if side == "core" {
                let _ = do_core_work();
            } else {
                let _ = do_control_work();
            }
        }
        let res_before = sample_resource_usage();
        let wall_start = Instant::now();
        let mut effects = 0u64;
        let pair_sid = format!("{series_id}_{side}");
        let mut rec = base_series(
            &pair_sid,
            "p5_paired_overhead",
            repeat_idx,
            if side == "core" {
                "standard_16"
            } else {
                "control_noop"
            },
            if side == "core" { 16 } else { 0 },
            "paired_ab",
        );
        rec.warmup_iters = warmup_iters;
        rec.timing_scope = "paired_full_vs_control";
        rec.pair_id = Some(repeat_idx);
        rec.pair_side = Some(side);
        rec.retries = Some(0);
        rec.timeouts = Some(0);
        let mut rows = Vec::with_capacity(ops_per_side);

        for i in 0..ops_per_side {
            let t0 = Instant::now();
            let (ok, prep_ns, cedar_ns, post_ns, code) = if side == "core" {
                do_core_work()
            } else {
                (do_control_work(), None, None, None, "Allow")
            };
            let e2e = elapsed_ns(t0);
            if ok {
                effects += 1;
                rec.timely += 1;
                rec.executor_calls += 1;
            } else {
                rec.fault += 1;
            }
            rec.submitted += 1;
            rec.accepted += 1;
            rec.evaluated += 1;
            rec.expected_decision_checks += 1;
            if code != "Allow" {
                rec.decision_mismatches += 1;
            }
            rows.push(SampleRow {
                series_id: pair_sid.clone(),
                repeat_idx,
                seq: i as u64,
                class: side.to_owned(),
                http_method: None,
                file_size_bytes: Some(payload.len()),
                window: None,
                outcome: if ok { "timely" } else { "fault" },
                policy_code: code,
                expected_code: "Allow",
                executor_called: ok,
                allow_execution: None,
                error_class: None,
                late_after_cutoff: false,
                queue_wait_ns: None,
                prep_ns,
                cedar_ns,
                post_fence_ns: post_ns,
                e2e_ns: Some(e2e),
                file_io_ns: None,
                warning_queued_us: None,
            });
            rec.row_count += 1;
        }
        rec.wall_ns = elapsed_ns(wall_start);
        rec.pair_elapsed_ns = Some(rec.wall_ns);
        rec.effects_completed = Some(effects);
        let res_after = sample_resource_usage();
        let (cu, cs) = cpu_delta_us(res_before, res_after);
        for row in &rows {
            writer.write_sample(row)?;
        }
        rec.rss_before_bytes = res_before.rss_peak_bytes;
        rec.rss_after_bytes = res_after.rss_peak_bytes;
        rec.rss_peak_bytes = res_after.rss_peak_bytes;
        rec.cpu_user_us = cu;
        rec.cpu_sys_us = cs;
        rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
        rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
        finished_records.push(rec);
    }

    let core_rec = finished_records
        .iter()
        .find(|r| r.pair_side == Some("core"))
        .ok_or_else(|| "paired_overhead missing core side".to_owned())?;
    let control_rec = finished_records
        .iter()
        .find(|r| r.pair_side == Some("control"))
        .ok_or_else(|| "paired_overhead missing control side".to_owned())?;
    let effects_core = core_rec.effects_completed.unwrap_or(0);
    let effects_control = control_rec.effects_completed.unwrap_or(0);
    if effects_core == 0
        || effects_core != effects_control
        || core_rec.wall_ns == 0
        || control_rec.wall_ns == 0
        || core_rec.pair_elapsed_ns != Some(core_rec.wall_ns)
        || control_rec.pair_elapsed_ns != Some(control_rec.wall_ns)
    {
        return Err(format!(
            "paired_overhead invalid pair repeat={repeat_idx}: effects core={effects_core} control={effects_control}, wall core={} control={}",
            core_rec.wall_ns, control_rec.wall_ns
        ));
    }
    for rec in &finished_records {
        writer.write_series(rec)?;
    }

    Ok(())
}

fn run_accelerated_volume(
    writer: &mut ArtifactWriter,
    series_id: &str,
    repeat_idx: u32,
    matrix: &Arc<LoadedPolicyMatrix>,
    threads: usize,
    total_decisions: usize,
    warmup_iters: usize,
) -> Result<(), String> {
    let per_thread = total_decisions / threads;
    let mut rec = base_series(
        series_id,
        "p5_accelerated_volume",
        repeat_idx,
        &matrix.name,
        matrix.rule_count,
        matrix.shape,
    );
    rec.warmup_iters = warmup_iters;
    rec.timing_scope = "cedar_only";
    rec.threads = threads;
    rec.workers = threads;
    rec.is_accelerated_volume = true;
    let q_size = (total_decisions / 4).max(1);

    let ready = Arc::new(Barrier::new(threads + 1));
    let start = Arc::new(Barrier::new(threads + 1));
    let (tx, rx) = sync_channel::<(&'static str, &'static str, u64)>(4096);
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let m = Arc::clone(matrix);
        let r = Arc::clone(&ready);
        let b = Arc::clone(&start);
        let tx_c = tx.clone();
        let count = if tid == threads - 1 {
            total_decisions - per_thread * (threads - 1)
        } else {
            per_thread
        };
        handles.push(thread::spawn(move || {
            let auth = Authorizer::new();
            let plen = m.probes.len();
            for i in 0..warmup_iters {
                let p = &m.probes[i % plen];
                let _ = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
            }
            r.wait();
            b.wait();
            for i in 0..count {
                let p = &m.probes[(tid + i) % plen];
                let t0 = Instant::now();
                let resp = auth.is_authorized(&p.request, &m.policy_set, &m.entities);
                let ns = elapsed_ns(t0);
                let code = cedar_code_str(&resp);
                if tx_c.send((code, p.expected_code, ns)).is_err() {
                    break;
                }
            }
        }));
    }
    drop(tx);
    ready.wait();
    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    start.wait();

    let mut write_err: Option<String> = None;
    let mut received = 0usize;
    while received < total_decisions {
        let (code, exp, ns) = match rx.recv() {
            Ok(msg) => msg,
            Err(_) => {
                write_err = Some(format!(
                    "volume channel closed early after {received}/{total_decisions} decisions"
                ));
                break;
            }
        };
        let seq = received as u64;
        let q_idx = (received / q_size).min(3) + 1;
        let is_fault = code == "EvaluationFault";
        let exec = !is_fault && code == "Allow";
        rec.submitted += 1;
        rec.accepted += 1;
        rec.evaluated += 1;
        rec.expected_decision_checks += 1;
        if code != exp {
            rec.decision_mismatches += 1;
        }
        if is_fault {
            rec.fault += 1;
        } else {
            rec.timely += 1;
        }
        if exec {
            rec.executor_calls += 1;
        }
        if let Err(e) = writer.write_sample(&SampleRow {
            series_id: series_id.to_owned(),
            repeat_idx,
            seq,
            class: "volume_std16".to_owned(),
            http_method: None,
            file_size_bytes: None,
            window: Some(format!("q{q_idx}")),
            outcome: if is_fault { "fault" } else { "timely" },
            policy_code: code,
            expected_code: exp,
            executor_called: exec,
            allow_execution: None,
            error_class: None,
            late_after_cutoff: false,
            queue_wait_ns: None,
            prep_ns: None,
            cedar_ns: Some(ns),
            post_fence_ns: None,
            e2e_ns: Some(ns),
            file_io_ns: None,
            warning_queued_us: None,
        }) {
            write_err = Some(e);
            break;
        }
        rec.row_count += 1;
        received += 1;
    }
    drop(rx);
    for h in handles {
        if h.join().is_err() && write_err.is_none() {
            write_err = Some("volume thread panicked".to_owned());
        }
    }
    if let Some(err) = write_err {
        return Err(err);
    }

    rec.wall_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    let (cu, cs) = cpu_delta_us(res_before, res_after);
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}

/// Opt-in real wall-clock soak run with periodic generation swaps (`--mode soak --soak-seconds N`).
/// Never runs by default; a 24h duration alone does not complete the full `#113` trial.
fn soak_schedule_offset_ns(k: u64, rps: u64) -> Option<u64> {
    if rps == 0 {
        return None;
    }
    let num = u128::from(k).checked_mul(1_000_000_000u128)?;
    u64::try_from(num / u128::from(rps)).ok()
}

/// Round up for the adapter's millisecond clock so it cannot expire a fractional deadline
/// early. The executor boundary still enforces the exact nanosecond budget.
fn soak_adapter_deadline_ms(offset_ns: u64) -> u64 {
    let deadline_offset_ns = offset_ns.saturating_add(BURST_DEADLINE_NS);
    BENCH_NOW_MS.saturating_add(deadline_offset_ns.div_ceil(1_000_000))
}

/// Logical schedule queue depth for a single-handler soak (not a physical burst queue):
/// at service start, how many scheduled operations up to that monotonic instant have not
/// yet been served, including the current one. Derived without buffering requests.
fn soak_logical_queue_depth(seq: u64, rps: u64, service_start_offset_ns: u64) -> u64 {
    if rps == 0 {
        return 0;
    }
    let due = (u128::from(service_start_offset_ns) * u128::from(rps)) / 1_000_000_000u128 + 1;
    let due = due.max(u128::from(seq).saturating_add(1));
    u64::try_from(due - u128::from(seq)).unwrap_or(u64::MAX)
}

fn make_soak_request(expected_generation: u64, deadline_ms: u64) -> PolicyEvalRequest {
    PolicyEvalRequest {
        envelope: make_envelope(
            "file.read",
            "task-soak",
            ActionClass::ReadOnly,
            TrustLevel::L0,
            "/work/file.txt",
            EgressZone::ZeroEgress,
            TaintLevel::CleanUserIntent,
        ),
        scope: "files".to_owned(),
        principal_type: "Guanxi::Agent".to_owned(),
        principal_id: "example-agent".to_owned(),
        action_type: "Guanxi::Action".to_owned(),
        action_id: "file.read".to_owned(),
        resource_type: "Guanxi::Resource".to_owned(),
        resource_id: "example-resource".to_owned(),
        extra_context: {
            let mut m = serde_json::Map::new();
            m.insert("trust_rank".to_owned(), serde_json::json!(0));
            m.insert("action_min_trust_rank".to_owned(), serde_json::json!(0));
            m.insert("owner_matches".to_owned(), serde_json::json!(true));
            m.insert("grant_valid".to_owned(), serde_json::json!(true));
            m.insert("grant_max_trust_rank".to_owned(), serde_json::json!(2));
            m.insert("path_within_allowed".to_owned(), serde_json::json!(true));
            m.insert("path_within_worktree".to_owned(), serde_json::json!(false));
            m.insert("has_vault_refs".to_owned(), serde_json::json!(false));
            m.insert("bank_card_hit".to_owned(), serde_json::json!(false));
            m.insert(
                "sensitivity_sensitive_egress".to_owned(),
                serde_json::json!(false),
            );
            m.insert(
                "domain_dispatch_present".to_owned(),
                serde_json::json!(false),
            );
            m.insert("domain_verified".to_owned(), serde_json::json!(false));
            m.insert("requires_secui_action".to_owned(), serde_json::json!(false));
            m
        },
        entities_json: None,
        taint_fact_present: true,
        expected_generation: Some(expected_generation),
        deadline_ms: Some(deadline_ms),
        mode: AuthorizationMode::Standard,
        effect_state: EffectState::NotStarted,
        human_approved: false,
        model_vote_allow: false,
    }
}

#[derive(serde::Serialize)]
struct SoakSampleRow {
    #[serde(flatten)]
    sample: SampleRow,
    raw_allow_execution: bool,
}

/// The authorizer's internal deadline check precedes response classification and return.
/// Recheck at the simulated executor boundary using the same clock as the recorded e2e time.
fn finish_soak_sample(
    rec: &mut SeriesRecord,
    seq: u64,
    win_idx: u64,
    queue_wait_ns: u64,
    e2e_ns: u64,
    out: &AuthorizationOutcome,
) -> SoakSampleRow {
    let deadline_passed = e2e_ns >= BURST_DEADLINE_NS;
    let valid_allow = out.code == PolicyOutcomeCode::Allow
        && out.allow_execution
        && out.decision.effect == PolicyEffect::Allow
        && out.error_class.is_none()
        && out.error_count == 0
        && out.port_error.is_none()
        && !out.requires_reconciliation;
    let (code, error_class) = if valid_allow && deadline_passed {
        (
            PolicyOutcomeCode::EvaluationFault,
            Some(PolicyErrorClass::TimeoutOrLateResult),
        )
    } else {
        (out.code, out.error_class)
    };
    let allow_execution = valid_allow && code == PolicyOutcomeCode::Allow;
    let outcome = if code == PolicyOutcomeCode::EvaluationFault {
        rec.fault += 1;
        "fault"
    } else if deadline_passed {
        rec.late += 1;
        "late"
    } else {
        rec.timely += 1;
        "timely"
    };
    let executor_called = allow_execution && outcome == "timely" && !deadline_passed;
    rec.submitted += 1;
    rec.accepted += 1;
    rec.evaluated += 1;
    rec.expected_decision_checks += 1;
    let timeout_safe_denial = out.code == PolicyOutcomeCode::EvaluationFault
        && out.error_class == Some(PolicyErrorClass::TimeoutOrLateResult)
        && deadline_passed
        && !out.allow_execution
        && !executor_called;
    if !valid_allow && !timeout_safe_denial {
        rec.decision_mismatches += 1;
    }
    if executor_called {
        rec.executor_calls += 1;
    } else if allow_execution {
        // Count only an effective permission that escaped the final deadline check.
        rec.late_allow_executor_calls += 1;
    }
    SoakSampleRow {
        raw_allow_execution: out.allow_execution,
        sample: SampleRow {
            series_id: rec.series_id.clone(),
            repeat_idx: rec.repeat_idx,
            seq,
            class: "soak_file_read".to_owned(),
            http_method: None,
            file_size_bytes: None,
            window: Some(format!("w{win_idx}")),
            outcome,
            policy_code: code.as_str(),
            expected_code: "Allow",
            executor_called,
            allow_execution: Some(allow_execution),
            error_class: error_class.map(PolicyErrorClass::as_str),
            late_after_cutoff: false,
            queue_wait_ns: Some(queue_wait_ns),
            prep_ns: None,
            cedar_ns: None,
            post_fence_ns: None,
            e2e_ns: Some(e2e_ns),
            file_io_ns: None,
            warning_queued_us: out.warning_queued_us,
        },
    }
}

fn run_wall_clock_soak(
    writer: &mut ArtifactWriter,
    series_id: &str,
    cfg: &RunConfig,
) -> Result<(), String> {
    let store = Arc::new(PolicyStore::new_in_memory());
    let audit = Arc::new(InMemoryAuditSink::default());
    let v1 = stage_standard_16_bundle("soak-v1", 1)?;
    let mut cur_gen = store
        .publish(v1, BENCH_NOW_MS)
        .map_err(|e| e.to_string())?
        .generation;
    let auth = CedarAuthorizer::new(Arc::clone(&store), audit);

    let warm_req = make_soak_request(cur_gen, BENCH_NOW_MS + 5);
    for _ in 0..cfg.warmup_iters {
        let _ = auth.evaluate(&warm_req, BENCH_NOW_MS);
    }
    let res_before = sample_resource_usage();
    let wall_start = Instant::now();
    let end_at = wall_start + Duration::from_secs(cfg.soak_seconds);
    let win_secs = cfg.soak_window_secs.max(1);
    let win_span_ns = win_secs.saturating_mul(1_000_000_000);

    let mut rec = base_series(
        series_id,
        "p5_soak_wall_clock",
        0,
        "standard_16",
        16,
        "wall_clock_soak",
    );
    rec.warmup_iters = cfg.warmup_iters;
    rec.timing_scope = "e2e_only";
    rec.period_ms = 0;
    rec.deadline_ns = BURST_DEADLINE_NS;
    let mut seq = 0u64;
    let mut next_seq_bundle = 2u64;
    let duration_ns = cfg.soak_seconds.saturating_mul(1_000_000_000);
    let mut next_swap_at = wall_start + Duration::from_secs(10);
    let mut cur_bundle_version = "soak-v1".to_owned();
    let mut cur_win_idx = 0u64;
    let mut cur_win_submitted = 0u64;
    let mut cur_win_peak_depth = 0u64;
    let mut cur_win_swaps = 0u64;
    let mut peak_queue_depth = 0u64;
    let mut peak_queue_age_ns = 0u64;
    let mut soak_windows: Vec<SoakWindowObservation> = Vec::new();
    let mut generation_swaps: Vec<GenerationSwapObservation> = Vec::new();
    let mut k = 0u64;
    while let Some(offset_ns) = soak_schedule_offset_ns(k, cfg.soak_rps) {
        if offset_ns >= duration_ns || Instant::now() >= end_at {
            break;
        }
        let target = wall_start + Duration::from_nanos(offset_ns);
        let now = Instant::now();
        if target > now {
            let wake = target.min(end_at);
            if wake > now {
                thread::sleep(wake - now);
            }
        }
        let win_idx = offset_ns / win_span_ns;
        if win_idx > cur_win_idx {
            if win_idx > cur_win_idx + 1 {
                return Err(format!(
                    "soak schedule window gap: w{cur_win_idx} -> w{win_idx}"
                ));
            }
            let sampled_at_offset_ns = elapsed_ns(wall_start);
            let res_win = sample_resource_usage();
            soak_windows.push(SoakWindowObservation {
                window: format!("w{cur_win_idx}"),
                sampled_at_offset_ns,
                submitted: cur_win_submitted,
                peak_queue_depth: cur_win_peak_depth,
                rss_current_bytes: res_win.rss_current_bytes,
                rss_peak_bytes: res_win.rss_peak_bytes,
                generation: cur_gen,
                bundle_version: cur_bundle_version.clone(),
                swaps_in_window: cur_win_swaps,
            });
            cur_win_idx = win_idx;
            cur_win_submitted = 0;
            cur_win_peak_depth = 0;
            cur_win_swaps = 0;
        }
        if Instant::now() >= next_swap_at {
            let next_version = format!("soak-v{next_seq_bundle}");
            let next_v = stage_standard_16_bundle(&next_version, next_seq_bundle)?;
            let from_generation = cur_gen;
            let next_gen = store
                .publish(next_v, BENCH_NOW_MS)
                .map_err(|e| e.to_string())?
                .generation;
            cur_gen = next_gen;
            cur_bundle_version = next_version;
            let swap_at_offset_ns = elapsed_ns(wall_start);
            let swap_res = sample_resource_usage();
            generation_swaps.push(GenerationSwapObservation {
                at_offset_ns: swap_at_offset_ns,
                window: format!("w{cur_win_idx}"),
                from_generation,
                to_generation: cur_gen,
                bundle_version: cur_bundle_version.clone(),
                rss_current_bytes: swap_res.rss_current_bytes,
                rss_peak_bytes: swap_res.rss_peak_bytes,
            });
            cur_win_swaps += 1;
            next_seq_bundle += 1;
            next_swap_at += Duration::from_secs(10);
        }
        let service_start_offset_ns = elapsed_ns(wall_start);
        let queue_wait_ns = service_start_offset_ns.saturating_sub(offset_ns);
        let queue_depth = soak_logical_queue_depth(seq, cfg.soak_rps, service_start_offset_ns);
        peak_queue_depth = peak_queue_depth.max(queue_depth);
        peak_queue_age_ns = peak_queue_age_ns.max(queue_wait_ns);
        cur_win_submitted += 1;
        cur_win_peak_depth = cur_win_peak_depth.max(queue_depth);
        let req = make_soak_request(cur_gen, soak_adapter_deadline_ms(offset_ns));
        // Real monotonic clock for the adapter's pre/post deadline fences; no frozen
        // BENCH_NOW_MS clock and waiting time since the scheduled submission is counted.
        let out = auth.evaluate_with_hook(
            &req,
            || BENCH_NOW_MS + elapsed_ns(wall_start) / 1_000_000,
            || {},
        );
        let finish_offset_ns = elapsed_ns(wall_start);
        let e2e_ns = finish_offset_ns.saturating_sub(offset_ns);
        let row = finish_soak_sample(&mut rec, seq, win_idx, queue_wait_ns, e2e_ns, &out);
        writer.write_sample(&row)?;
        rec.row_count += 1;
        seq += 1;
        k += 1;
    }

    // Wait monotonically until the configured end time, without busy-spinning, so the
    // measured wall duration is not shortened to the last submission timestamp.
    while let Some(remaining) = end_at.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        thread::sleep(remaining);
    }

    let final_sampled_at_offset_ns = elapsed_ns(wall_start);
    let res_after = sample_resource_usage();
    rec.wall_ns = elapsed_ns(wall_start);
    soak_windows.push(SoakWindowObservation {
        window: format!("w{cur_win_idx}"),
        sampled_at_offset_ns: final_sampled_at_offset_ns,
        submitted: cur_win_submitted,
        peak_queue_depth: cur_win_peak_depth,
        rss_current_bytes: res_after.rss_current_bytes,
        rss_peak_bytes: res_after.rss_peak_bytes,
        generation: cur_gen,
        bundle_version: cur_bundle_version,
        swaps_in_window: cur_win_swaps,
    });
    rec.peak_queue_depth = peak_queue_depth;
    rec.peak_queue_age_ns = peak_queue_age_ns;
    rec.soak_windows = Some(soak_windows);
    rec.generation_swaps = Some(generation_swaps);
    let (cu, cs) = cpu_delta_us(res_before, res_after);
    rec.rss_before_bytes = res_before.rss_peak_bytes;
    rec.rss_after_bytes = res_after.rss_peak_bytes;
    rec.rss_peak_bytes = res_after.rss_peak_bytes;
    rec.cpu_user_us = cu;
    rec.cpu_sys_us = cs;
    rec.submit_rate_rps = rate_rps(rec.submitted, rec.wall_ns);
    rec.complete_rate_rps = rate_rps(rec.timely, rec.wall_ns);
    writer.write_series(&rec)
}
