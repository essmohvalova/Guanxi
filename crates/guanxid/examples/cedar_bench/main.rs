//! CLI entry point for the `#93` Guanxi Cedar release benchmark (`ADR-0010`, `ADR-0002`).
//!
//! Zero external crates, zero network calls, zero paid models, zero `MockEngine`.

mod metrics;
mod policies;
mod profiles;
mod providers;

use std::env;
use std::path::PathBuf;
use std::process;

use metrics::{
    cpu_count, detect_os_version, now_unix_ms, total_ram_bytes, Adr0002Reference, ArtifactWriter,
    RunManifest, SampleInputDescriptor, BENCH_SCHEMA_VERSION, CEDAR_POLICY_VERSION,
    DEFAULT_WARMUP_ITERS,
};
use profiles::{execute_all, RunConfig, RunMode};

fn is_full_git_sha(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_args() -> Result<(RunConfig, PathBuf, String, String), String> {
    let args: Vec<String> = env::args().collect();
    let command = args.join(" ");
    let mut mode = RunMode::Smoke;
    let mut out_dir = PathBuf::from("bench/out/cedar-bench-smoke");
    let mut git_sha = option_env!("GIT_SHA").unwrap_or("unknown").to_owned();
    let mut seed: u64 = 2026_1223;
    let mut warmup_iters = DEFAULT_WARMUP_ITERS;
    let mut repeats: u32 = 3;
    let mut soak_seconds: u64 = 0;
    let mut soak_rps: u64 = 100;
    let mut soak_window_secs: u64 = 60;

    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "--mode" => {
                let val = next(&mut i, "--mode")?;
                mode = match val.as_str() {
                    "smoke" => RunMode::Smoke,
                    "full" => RunMode::Full,
                    "core44" => RunMode::Core44,
                    "soak" => RunMode::Soak,
                    "shared-only" => RunMode::SharedOnly,
                    "per-worker-only" => RunMode::PerWorkerOnly,
                    other => return Err(format!("unknown --mode `{other}`")),
                };
            }
            "--out" => {
                out_dir = PathBuf::from(next(&mut i, "--out")?);
            }
            "--git-sha" => {
                git_sha = next(&mut i, "--git-sha")?;
            }
            "--seed" => {
                seed = next(&mut i, "--seed")?
                    .parse()
                    .map_err(|e| format!("invalid --seed: {e}"))?;
            }
            "--warmup" => {
                warmup_iters = next(&mut i, "--warmup")?
                    .parse()
                    .map_err(|e| format!("invalid --warmup: {e}"))?;
            }
            "--repeats" => {
                repeats = next(&mut i, "--repeats")?
                    .parse()
                    .map_err(|e| format!("invalid --repeats: {e}"))?;
            }
            "--soak-seconds" => {
                soak_seconds = next(&mut i, "--soak-seconds")?
                    .parse()
                    .map_err(|e| format!("invalid --soak-seconds: {e}"))?;
            }
            "--soak-rps" => {
                soak_rps = next(&mut i, "--soak-rps")?
                    .parse()
                    .map_err(|e| format!("invalid --soak-rps: {e}"))?;
            }
            "--soak-window-secs" => {
                soak_window_secs = next(&mut i, "--soak-window-secs")?
                    .parse()
                    .map_err(|e| format!("invalid --soak-window-secs: {e}"))?;
            }
            "--help" | "-h" => {
                print_help();
                process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}` (use --help)")),
        }
        i += 1;
    }

    if warmup_iters < DEFAULT_WARMUP_ITERS {
        return Err(format!(
            "--warmup must be >= {DEFAULT_WARMUP_ITERS} (ADR-0010)"
        ));
    }
    if repeats < 3 && mode != RunMode::Soak {
        return Err("--repeats must be >= 3 (ADR-0010)".to_owned());
    }
    if mode == RunMode::Soak {
        if soak_seconds == 0 {
            return Err("--mode soak requires --soak-seconds > 0".to_owned());
        }
        if soak_rps == 0 {
            return Err("--soak-rps must be > 0".to_owned());
        }
        if soak_window_secs == 0 {
            return Err("--soak-window-secs must be > 0".to_owned());
        }
        // Wall-clock soak emits one continuous series/repeat (ADR-0010 / #113).
        repeats = 1;
    }
    if !is_full_git_sha(&git_sha) {
        return Err(format!(
            "--git-sha must be a full 40-character lowercase hex git commit SHA (got `{git_sha}`)"
        ));
    }

    Ok((
        RunConfig {
            mode,
            seed,
            warmup_iters,
            repeats,
            soak_seconds,
            soak_rps,
            soak_window_secs,
        },
        out_dir,
        git_sha,
        command,
    ))
}

fn print_help() {
    println!(
        "Guanxi #93 Cedar Benchmark (ADR-0010, ADR-0002)\n\
         \n\
         OPTIONS:\n\
         \t--mode <smoke|full|core44|soak|shared-only|per-worker-only>\n\
         \t--out <dir>              Output directory for manifest.json, series.ndjson, samples.ndjson\n\
         \t--git-sha <sha>          Git revision recorded in manifest.json\n\
         \t--seed <u64>             PRNG seed for shuffled series ordering (default: 20261223)\n\
         \t--warmup <usize>         Warmup iterations >= 100 (default: 100)\n\
         \t--repeats <u32>          Repeats per series >= 3 (default: 3)\n\
         \t--soak-seconds <u64>     Required > 0 for opt-in --mode soak\n\
         \t--soak-rps <u64>         Target request rate for --mode soak (default: 100)\n\
         \t--soak-window-secs <u64> Window duration for --mode soak (default: 60)"
    );
}

fn default_sample_inputs() -> Vec<SampleInputDescriptor> {
    vec![
        SampleInputDescriptor {
            name: "std16_file_read_clean".to_owned(),
            policy_name: "standard_16".to_owned(),
            action: "file.read".to_owned(),
            expected_decision: "Allow".to_owned(),
            notes: "Clean L0 ZeroEgress inside canonical allowed path".to_owned(),
        },
        SampleInputDescriptor {
            name: "std16_domain_send_post_ok".to_owned(),
            policy_name: "standard_16".to_owned(),
            action: "domain.send (POST)".to_owned(),
            expected_decision: "Allow".to_owned(),
            notes: "Clean L3 AllowlistedExternal with verified DomainTrustBinding POST".to_owned(),
        },
        SampleInputDescriptor {
            name: "std16_bank_card_deny".to_owned(),
            policy_name: "standard_16".to_owned(),
            action: "file.read".to_owned(),
            expected_decision: "ExplicitForbid".to_owned(),
            notes: "BANK_CARD_DENY mandatory forbid".to_owned(),
        },
        SampleInputDescriptor {
            name: "std16_critical_implicit_deny".to_owned(),
            policy_name: "standard_16".to_owned(),
            action: "critical.op".to_owned(),
            expected_decision: "ImplicitDeny".to_owned(),
            notes: "L3 clean on L4-only action (matches no permit and no forbid)".to_owned(),
        },
    ]
}

fn run() -> Result<(), String> {
    let (cfg, out_dir, git_sha, command) = parse_args()?;
    let started_at_unix_ms = now_unix_ms();
    let mut writer = ArtifactWriter::create(&out_dir)?;
    let outputs = execute_all(&cfg, &mut writer)?;
    let finished_at_unix_ms = now_unix_ms();

    let manifest = RunManifest {
        schema_version: BENCH_SCHEMA_VERSION,
        mode: cfg.mode.as_str().to_owned(),
        git_sha,
        cedar_policy_version: CEDAR_POLICY_VERSION,
        build_profile: if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        os_version: detect_os_version(),
        cpu_count: cpu_count(),
        ram_bytes: total_ram_bytes(),
        rss_metric: if cfg!(target_os = "linux") {
            "ru_maxrss_peak_bytes_and_vmrss"
        } else if cfg!(unix) {
            "ru_maxrss_peak_bytes"
        } else {
            "unavailable"
        },
        workers: 4,
        seed: cfg.seed,
        warmup_iters: cfg.warmup_iters,
        repeats: cfg.repeats,
        soak_seconds: cfg.soak_seconds,
        soak_rps: cfg.soak_rps,
        soak_window_secs: cfg.soak_window_secs,
        no_paid_models: true,
        no_network: true,
        no_mock_engine: true,
        synthetic_only: true,
        adr0002_reference: Adr0002Reference {
            median_us_low: 4,
            median_us_high: 11,
            source: "ADR-0002 / OOPSLA 2024 Cedar benchmark",
            caveat: "Historical median measured by upstream authors under separate schema/hardware/input conditions; not directly comparable to p95/p99 or queued burst SLOs.",
        },
        policy_hashes: outputs.policy_hashes,
        input_sample_hashes: outputs.input_sample_hashes,
        sample_inputs: default_sample_inputs(),
        required_series: outputs.required_series,
        series_order: outputs.series_order,
        open_profiles: outputs.open_profiles,
        command,
        started_at_unix_ms,
        finished_at_unix_ms,
    };
    writer.finish(&manifest)?;
    println!("Wrote benchmark artifacts to {}", out_dir.display());
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("cedar_bench error: {err}");
        process::exit(1);
    }
}
