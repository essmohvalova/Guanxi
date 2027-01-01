//! Shared metrics, deterministic PRNG, platform telemetry, and streaming NDJSON writers
//! for the `#93` Cedar latency and load benchmark (`ADR-0010`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

pub const BENCH_SCHEMA_VERSION: &str = "guanxi.cedar-bench.v1";
pub const CEDAR_POLICY_VERSION: &str = "4.16.0";
pub const DEFAULT_WARMUP_ITERS: usize = 100;

/// Deterministic SplitMix64 PRNG (zero external crates).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        if slice.len() <= 1 {
            return;
        }
        for i in (1..slice.len()).rev() {
            let j = usize::try_from(self.next_u64() % ((i + 1) as u64)).unwrap_or(0);
            slice.swap(i, j);
        }
    }
}

/// Process resource usage snapshot (`getrusage` on Unix, `None` on non-Unix).
#[derive(Debug, Clone, Copy, Default)]
pub struct ResourceUsage {
    pub rss_peak_bytes: Option<u64>,
    pub rss_current_bytes: Option<u64>,
    pub cpu_user_us: Option<u64>,
    pub cpu_sys_us: Option<u64>,
}

#[cfg(unix)]
pub fn sample_resource_usage() -> ResourceUsage {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return ResourceUsage::default();
    }
    let raw_rss = u64::try_from(usage.ru_maxrss.max(0)).unwrap_or(0);
    let rss_peak_bytes = if cfg!(target_os = "macos") {
        Some(raw_rss)
    } else {
        Some(raw_rss.saturating_mul(1024))
    };
    let cpu_user_us = timeval_to_us(usage.ru_utime);
    let cpu_sys_us = timeval_to_us(usage.ru_stime);
    let rss_current_bytes = read_linux_vm_rss_bytes();
    ResourceUsage {
        rss_peak_bytes,
        rss_current_bytes,
        cpu_user_us: Some(cpu_user_us),
        cpu_sys_us: Some(cpu_sys_us),
    }
}

#[cfg(not(unix))]
pub fn sample_resource_usage() -> ResourceUsage {
    ResourceUsage::default()
}

#[cfg(unix)]
fn timeval_to_us(tv: libc::timeval) -> u64 {
    let secs = u64::try_from(tv.tv_sec.max(0)).unwrap_or(0);
    let usecs = u64::try_from(tv.tv_usec.max(0)).unwrap_or(0);
    secs.saturating_mul(1_000_000).saturating_add(usecs)
}

#[cfg(target_os = "linux")]
fn read_linux_vm_rss_bytes() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_linux_vm_rss_bytes() -> Option<u64> {
    None
}

pub fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

#[cfg(target_os = "macos")]
pub fn total_ram_bytes() -> Option<u64> {
    let mut mem: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let name = b"hw.memsize\0";
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            (&mut mem as *mut u64).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len == std::mem::size_of::<u64>() {
        Some(mem)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn total_ram_bytes() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn total_ram_bytes() -> Option<u64> {
    None
}

#[cfg(target_os = "macos")]
pub fn detect_os_version() -> String {
    let Ok(plist) = fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist") else {
        return "macos-unknown".to_owned();
    };
    let mut lines = plist.lines();
    while let Some(line) = lines.next() {
        if line.contains("<key>ProductVersion</key>") {
            if let Some(val_line) = lines.next() {
                let trimmed = val_line.trim();
                if let Some(inner) = trimmed
                    .strip_prefix("<string>")
                    .and_then(|s| s.strip_suffix("</string>"))
                {
                    return format!("macOS {inner}");
                }
            }
        }
    }
    "macos-unknown".to_owned()
}

#[cfg(target_os = "linux")]
pub fn detect_os_version() -> String {
    let Ok(text) = fs::read_to_string("/etc/os-release") else {
        return "linux-unknown".to_owned();
    };
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return val.trim_matches('"').to_owned();
        }
    }
    "linux-unknown".to_owned()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn detect_os_version() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[derive(Debug, Clone, Serialize)]
pub struct Adr0002Reference {
    pub median_us_low: u64,
    pub median_us_high: u64,
    pub source: &'static str,
    pub caveat: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SampleInputDescriptor {
    pub name: String,
    pub policy_name: String,
    pub action: String,
    pub expected_decision: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunManifest {
    pub schema_version: &'static str,
    pub mode: String,
    pub git_sha: String,
    pub cedar_policy_version: &'static str,
    pub build_profile: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub os_version: String,
    pub cpu_count: usize,
    pub ram_bytes: Option<u64>,
    pub rss_metric: &'static str,
    pub workers: usize,
    pub seed: u64,
    pub warmup_iters: usize,
    pub repeats: u32,
    pub soak_seconds: u64,
    pub soak_rps: u64,
    pub soak_window_secs: u64,
    pub no_paid_models: bool,
    pub no_network: bool,
    pub no_mock_engine: bool,
    pub synthetic_only: bool,
    pub adr0002_reference: Adr0002Reference,
    pub policy_hashes: BTreeMap<String, String>,
    pub input_sample_hashes: BTreeMap<String, String>,
    pub sample_inputs: Vec<SampleInputDescriptor>,
    pub required_series: Vec<String>,
    pub series_order: Vec<Vec<String>>,
    pub open_profiles: Vec<String>,
    pub command: String,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: u64,
}

/// One mutually exclusive raw request observation emitted into `samples.ndjson`.
#[derive(Debug, Clone, Serialize)]
pub struct SampleRow {
    pub series_id: String,
    pub repeat_idx: u32,
    pub seq: u64,
    pub class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_method: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    pub outcome: &'static str,
    pub policy_code: &'static str,
    pub expected_code: &'static str,
    pub executor_called: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_execution: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<&'static str>,
    pub late_after_cutoff: bool,
    pub queue_wait_ns: Option<u64>,
    pub prep_ns: Option<u64>,
    pub cedar_ns: Option<u64>,
    pub post_fence_ns: Option<u64>,
    pub e2e_ns: Option<u64>,
    pub file_io_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning_queued_us: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SoakWindowObservation {
    pub window: String,
    pub sampled_at_offset_ns: u64,
    pub submitted: u64,
    pub peak_queue_depth: u64,
    pub rss_current_bytes: Option<u64>,
    pub rss_peak_bytes: Option<u64>,
    pub generation: u64,
    pub bundle_version: String,
    pub swaps_in_window: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GenerationSwapObservation {
    pub at_offset_ns: u64,
    pub window: String,
    pub from_generation: u64,
    pub to_generation: u64,
    pub bundle_version: String,
    pub rss_current_bytes: Option<u64>,
    pub rss_peak_bytes: Option<u64>,
}

/// Summary metadata for one `(series_id, repeat_idx)` execution emitted into `series.ndjson`.
///
/// Overlapping stage counters (`submitted`, `accepted`, `evaluated`) are kept separate from
/// mutually exclusive outcome counters (`rejected + expired_pre_eval + fault + timely + late +
/// incomplete == submitted`) and from non-double-counted `late_after_cutoff`.
#[derive(Debug, Clone, Serialize)]
pub struct SeriesRecord {
    pub series_id: String,
    pub profile: &'static str,
    pub repeat_idx: u32,
    pub timing_scope: &'static str,
    pub policy_name: String,
    pub rule_count: usize,
    pub shape: &'static str,
    pub warmup_iters: usize,
    pub threads: usize,
    pub workers: usize,
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub period_ms: u64,
    pub deadline_ns: u64,
    pub cutoff_ns: u64,
    pub cutoff_after_last_deadline_ns: u64,
    // Overlapping stage counters
    pub submitted: u64,
    pub accepted: u64,
    pub evaluated: u64,
    // Mutually exclusive outcome counters at cutoff (>= last_deadline)
    pub rejected: u64,
    pub expired_pre_eval: u64,
    pub fault: u64,
    pub timely: u64,
    pub late: u64,
    pub incomplete: u64,
    // Separately reported, never double-counted
    pub late_after_cutoff: u64,
    // Safety counters
    pub executor_calls: u64,
    pub late_allow_executor_calls: u64,
    pub stale_gen_allow_executor_calls: u64,
    pub decision_mismatches: u64,
    pub expected_decision_checks: u64,
    // Queue & resource telemetry
    pub peak_queue_depth: u64,
    pub peak_queue_age_ns: u64,
    pub rss_before_bytes: Option<u64>,
    pub rss_after_bytes: Option<u64>,
    pub rss_peak_bytes: Option<u64>,
    pub cpu_user_us: Option<u64>,
    pub cpu_sys_us: Option<u64>,
    pub wall_ns: u64,
    pub load_ns: u64,
    pub submit_rate_rps: f64,
    pub complete_rate_rps: f64,
    pub row_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defect_response_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning_queued_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_side: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effects_completed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retries: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeouts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_elapsed_ns: Option<u64>,
    pub is_accelerated_volume: bool,
    pub skipped_forbids_after_swap: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soak_windows: Option<Vec<SoakWindowObservation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation_swaps: Option<Vec<GenerationSwapObservation>>,
}

/// Streaming artifact writer keeping memory bounded even during large volume/soak runs.
pub struct ArtifactWriter {
    out_dir: std::path::PathBuf,
    series_writer: BufWriter<File>,
    samples_writer: BufWriter<File>,
}

impl ArtifactWriter {
    pub fn create(out_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("failed to create output dir {}: {e}", out_dir.display()))?;
        let series_file = File::create(out_dir.join("series.ndjson"))
            .map_err(|e| format!("failed to create series.ndjson: {e}"))?;
        let samples_file = File::create(out_dir.join("samples.ndjson"))
            .map_err(|e| format!("failed to create samples.ndjson: {e}"))?;
        Ok(Self {
            out_dir: out_dir.to_path_buf(),
            series_writer: BufWriter::with_capacity(256 * 1024, series_file),
            samples_writer: BufWriter::with_capacity(1024 * 1024, samples_file),
        })
    }

    pub fn write_sample(&mut self, row: &impl Serialize) -> Result<(), String> {
        serde_json::to_writer(&mut self.samples_writer, row)
            .map_err(|e| format!("serialize sample row: {e}"))?;
        self.samples_writer
            .write_all(b"\n")
            .map_err(|e| format!("write sample newline: {e}"))
    }

    pub fn write_series(&mut self, rec: &SeriesRecord) -> Result<(), String> {
        serde_json::to_writer(&mut self.series_writer, rec)
            .map_err(|e| format!("serialize series record: {e}"))?;
        self.series_writer
            .write_all(b"\n")
            .map_err(|e| format!("write series newline: {e}"))?;
        let p95_note = format!(
            "[series] {} rep={} N={} timely={} late={} rej={} exp_pre={} fault={} inc={} mismatches={} late_allow_exec={}",
            rec.series_id,
            rec.repeat_idx,
            rec.submitted,
            rec.timely,
            rec.late,
            rec.rejected,
            rec.expired_pre_eval,
            rec.fault,
            rec.incomplete,
            rec.decision_mismatches,
            rec.late_allow_executor_calls
        );
        println!("{p95_note}");
        Ok(())
    }

    pub fn finish(mut self, manifest: &RunManifest) -> Result<(), String> {
        self.samples_writer
            .flush()
            .map_err(|e| format!("flush samples.ndjson: {e}"))?;
        self.series_writer
            .flush()
            .map_err(|e| format!("flush series.ndjson: {e}"))?;
        let manifest_path = self.out_dir.join("manifest.json");
        let file =
            File::create(&manifest_path).map_err(|e| format!("create manifest.json: {e}"))?;
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, manifest)
            .map_err(|e| format!("serialize manifest.json: {e}"))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("write manifest newline: {e}"))?;
        writer
            .flush()
            .map_err(|e| format!("flush manifest.json: {e}"))
    }
}

pub fn rate_rps(count: u64, wall_ns: u64) -> f64 {
    if wall_ns == 0 {
        return 0.0;
    }
    (count as f64) * 1_000_000_000.0 / (wall_ns as f64)
}

pub fn cpu_delta_us(before: ResourceUsage, after: ResourceUsage) -> (Option<u64>, Option<u64>) {
    let u = match (before.cpu_user_us, after.cpu_user_us) {
        (Some(b), Some(a)) => Some(a.saturating_sub(b)),
        _ => None,
    };
    let s = match (before.cpu_sys_us, after.cpu_sys_us) {
        (Some(b), Some(a)) => Some(a.saturating_sub(b)),
        _ => None,
    };
    (u, s)
}
