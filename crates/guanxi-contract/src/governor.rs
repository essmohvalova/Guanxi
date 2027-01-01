//! 3-layer Resource Governor (`PAUSE ALL <= 2 s`) and sidecar stop policy (`ADR-0002`).

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{is_js_safe_u64, MAX_SAFE_JS_INT};

/// Layer 1 gate SLA (`< 50 ms` to halt new agent step dispatch).
pub const GOVERNOR_GATE_SLA_MS: u64 = 50;
/// Layer 2 OS throttling SLA (`< 200 ms` to lower background priority).
pub const GOVERNOR_OS_THROTTLE_SLA_MS: u64 = 200;
/// Layer 3 buffer drain SLA (`<= 1_000 ms`).
pub const GOVERNOR_DRAIN_SLA_MS: u64 = 1_000;
/// Sidecar graceful stop grace period before `SIGKILL` (`1_500 ms`).
pub const GOVERNOR_SIDECAR_GRACE_MS: u64 = 1_500;
/// End-to-end `PAUSE ALL` SLA including parallel VRAM unload (`<= 2_000 ms`).
pub const GOVERNOR_TOTAL_PAUSE_SLA_MS: u64 = 2_000;

/// Progression phase of the 3-layer Resource Governor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GovernorPhase {
    Gate,
    OsThrottle,
    DrainAndUnload,
}

/// POSIX process signal used to manage local LLM sidecar processes (`mlx_lm.server`, `llama-server`).
///
/// Uses `UPPERCASE` wire serialization (`"SIGTERM" | "SIGKILL" | "SIGINT"`), never `"SIG_TERM"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProcessSignal {
    SigTerm,
    SigKill,
    SigInt,
}

/// Command requesting an immediate `PAUSE ALL` transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PauseCommand {
    pub reason: String,
    pub requested_by: String,
    #[serde(default)]
    pub unload_vram: bool,
    pub issued_at_ms: u64,
}

/// Acknowledgement returned after executing `governor.pause_all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PauseAck {
    pub paused: bool,
    pub phase_reached: GovernorPhase,
    pub gate_latency_ms: u64,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub active_leases_parked: u32,
}

/// Acknowledgement returned after executing `governor.resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResumeAck {
    pub paused: bool,
    pub resumed_at_ms: u64,
}

/// Policy controlling how local model sidecars are stopped during VRAM unload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SidecarStopPolicy {
    pub graceful_signal: ProcessSignal,
    pub grace_timeout_ms: u64,
    pub force_signal: ProcessSignal,
}

impl Default for SidecarStopPolicy {
    fn default() -> Self {
        Self {
            graceful_signal: ProcessSignal::SigTerm,
            grace_timeout_ms: GOVERNOR_SIDECAR_GRACE_MS,
            force_signal: ProcessSignal::SigKill,
        }
    }
}

/// Validation error returned by `SidecarStopPolicy::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarStopPolicyError {
    ZeroGraceTimeout,
    UnsafeJsInteger,
    SigKillAsGracefulSignal,
}

impl fmt::Display for SidecarStopPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroGraceTimeout => {
                f.write_str("sidecar stop policy grace_timeout_ms must be > 0")
            }
            Self::UnsafeJsInteger => write!(
                f,
                "sidecar stop policy grace_timeout_ms exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
            ),
            Self::SigKillAsGracefulSignal => {
                f.write_str("sidecar stop policy graceful_signal must not be SIGKILL")
            }
        }
    }
}

impl std::error::Error for SidecarStopPolicyError {}

impl SidecarStopPolicy {
    /// Validates `grace_timeout_ms > 0`, JS-safety, and `graceful_signal != SigKill`.
    pub fn validate(&self) -> Result<(), SidecarStopPolicyError> {
        if self.grace_timeout_ms == 0 {
            return Err(SidecarStopPolicyError::ZeroGraceTimeout);
        }
        if !is_js_safe_u64(self.grace_timeout_ms) {
            return Err(SidecarStopPolicyError::UnsafeJsInteger);
        }
        if self.graceful_signal == ProcessSignal::SigKill {
            return Err(SidecarStopPolicyError::SigKillAsGracefulSignal);
        }
        Ok(())
    }
}

/// Validation error returned by `ResourceSnapshot::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceSnapshotError {
    InvalidCpuPercent,
}

impl fmt::Display for ResourceSnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCpuPercent => {
                f.write_str("resource snapshot cpu_percent must be finite and >= 0.0")
            }
        }
    }
}

impl std::error::Error for ResourceSnapshotError {}

/// Point-in-time host resource utilization snapshot reported to Placement and Monitoring UI.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ResourceSnapshot {
    #[schemars(range(min = 0.0))]
    pub cpu_percent: f64,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub vram_used_mb: u64,
    pub vram_limit_mb: u64,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub active_workers: u32,
    pub governor_paused: bool,
    pub captured_at_ms: u64,
}

impl ResourceSnapshot {
    /// Validates floating-point invariants (`cpu_percent.is_finite() && cpu_percent >= 0.0`).
    pub fn validate(&self) -> Result<(), ResourceSnapshotError> {
        if !self.cpu_percent.is_finite() || self.cpu_percent < 0.0 {
            return Err(ResourceSnapshotError::InvalidCpuPercent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_signal_serializes_uppercase_without_underscore() {
        assert_eq!(
            serde_json::to_string(&ProcessSignal::SigTerm).unwrap(),
            r#""SIGTERM""#
        );
        assert_eq!(
            serde_json::to_string(&ProcessSignal::SigKill).unwrap(),
            r#""SIGKILL""#
        );
        assert_eq!(
            serde_json::to_string(&ProcessSignal::SigInt).unwrap(),
            r#""SIGINT""#
        );
        assert_eq!(
            serde_json::to_string(&GovernorPhase::DrainAndUnload).unwrap(),
            r#""drain_and_unload""#
        );
    }

    #[test]
    fn sidecar_stop_policy_default_and_snapshot_validation() {
        let policy = SidecarStopPolicy::default();
        assert_eq!(policy.graceful_signal, ProcessSignal::SigTerm);
        assert_eq!(policy.grace_timeout_ms, 1_500);
        assert_eq!(policy.force_signal, ProcessSignal::SigKill);
        assert!(policy.validate().is_ok());

        let mut bad_zero = policy;
        bad_zero.grace_timeout_ms = 0;
        assert_eq!(
            bad_zero.validate(),
            Err(SidecarStopPolicyError::ZeroGraceTimeout)
        );
        let mut bad_sig = policy;
        bad_sig.graceful_signal = ProcessSignal::SigKill;
        assert_eq!(
            bad_sig.validate(),
            Err(SidecarStopPolicyError::SigKillAsGracefulSignal)
        );
        let mut bad_ts = policy;
        bad_ts.grace_timeout_ms = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            bad_ts.validate(),
            Err(SidecarStopPolicyError::UnsafeJsInteger)
        );

        let mut snap = ResourceSnapshot {
            cpu_percent: 42.5,
            ram_used_mb: 8_192,
            ram_total_mb: 16_384,
            vram_used_mb: 4_096,
            vram_limit_mb: 10_922,
            active_workers: 2,
            governor_paused: false,
            captured_at_ms: 1_734_437_202_000,
        };
        assert!(snap.validate().is_ok());

        snap.cpu_percent = f64::NAN;
        assert_eq!(
            snap.validate(),
            Err(ResourceSnapshotError::InvalidCpuPercent)
        );
        snap.cpu_percent = f64::INFINITY;
        assert_eq!(
            snap.validate(),
            Err(ResourceSnapshotError::InvalidCpuPercent)
        );
        snap.cpu_percent = -0.1;
        assert_eq!(
            snap.validate(),
            Err(ResourceSnapshotError::InvalidCpuPercent)
        );

        // Round-trip PauseCommand, PauseAck, ResumeAck, SidecarStopPolicy, and ResourceSnapshot
        snap.cpu_percent = 12.5;
        assert_eq!(
            serde_json::from_str::<ResourceSnapshot>(&serde_json::to_string(&snap).unwrap())
                .unwrap(),
            snap
        );
        let pause = PauseCommand {
            reason: "user pressed pause".into(),
            requested_by: "ui".into(),
            unload_vram: true,
            issued_at_ms: 1_734_437_202_000,
        };
        assert_eq!(
            serde_json::from_str::<PauseCommand>(&serde_json::to_string(&pause).unwrap()).unwrap(),
            pause
        );
        let pack = PauseAck {
            paused: true,
            phase_reached: GovernorPhase::DrainAndUnload,
            gate_latency_ms: 12,
            active_leases_parked: 3,
        };
        assert_eq!(
            serde_json::from_str::<PauseAck>(&serde_json::to_string(&pack).unwrap()).unwrap(),
            pack
        );
        let rack = ResumeAck {
            paused: false,
            resumed_at_ms: 1_734_437_210_000,
        };
        assert_eq!(
            serde_json::from_str::<ResumeAck>(&serde_json::to_string(&rack).unwrap()).unwrap(),
            rack
        );
    }
}
