//! Fencing epochs, lease scopes, sleep handoff budgets, peer quotas, and safe upgrade hooks.

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::task_handoff::TaskId;
use crate::{is_clean_identifier, is_js_safe_u64, MAX_SAFE_JS_INT};

/// Maximum zstd-compressed payload delta eligible for `Migratable` sleep handoff (`5 MiB`).
pub const SLEEP_HANDOFF_MAX_PAYLOAD_BYTES: u64 = 5 * 1024 * 1024;
/// Wire overhead multiplier in basis points (`11_500` bps = `1.15x`).
pub const SLEEP_HANDOFF_WIRE_FACTOR_BPS: u32 = 11_500;
/// Default macOS sleep handoff wall-clock budget (`30 s`).
pub const SLEEP_HANDOFF_MACOS_BUDGET_MS: u64 = 30_000;
/// Default Linux sleep handoff wall-clock budget (`5 s`).
pub const SLEEP_HANDOFF_LINUX_BUDGET_MS: u64 = 5_000;
/// Default SLA for revoking a group peer (`500 ms`, Chaos C6).
pub const DEFAULT_PEER_REVOKE_SLA_MS: u64 = 500;

fn default_revoke_sla_ms() -> u64 {
    DEFAULT_PEER_REVOKE_SLA_MS
}

/// Monotonic fencing epoch protecting task leases against stale writers.
///
/// Serializes transparently as a JSON integer while preserving a named `$defs/FencingEpoch`
/// entry in generated JSON Schemas.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct FencingEpoch(pub u64);

impl FencingEpoch {
    /// Constructs a [`FencingEpoch`] from a raw `u64`.
    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    /// Returns the raw numeric epoch value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Increments the epoch by `1`, returning `None` on overflow.
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl fmt::Display for FencingEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl JsonSchema for FencingEpoch {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("FencingEpoch")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::FencingEpoch"))
    }

    fn inline_schema() -> bool {
        false
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "integer",
            "format": "uint64",
            "minimum": 0,
            "description": "Monotonic fencing epoch protecting task leases against stale writers."
        })
    }
}

/// Lease scope separating offline single-node execution from fleet-wide linearizable CAS.
///
/// Preserves frozen S0 PascalCase wire names (`"LocalSingleNode" | "FleetLinearizable"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum LeaseScope {
    LocalSingleNode,
    FleetLinearizable,
}

/// Locality gate classification determining whether a task can migrate during sleep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskLocality {
    Migratable,
    LocalBound,
}

/// Integer-exact budget governing `SleepHandoff` payload size and wire overhead (`1.15x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SleepHandoffBudget {
    pub max_payload_bytes: u64,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub wire_factor_bps: u32,
    pub platform_budget_ms: u64,
}

impl SleepHandoffBudget {
    /// Returns the frozen macOS sleep handoff budget (`5 MiB`, `11_500 bps`, `30_000 ms`).
    pub const fn macos_default() -> Self {
        Self {
            max_payload_bytes: SLEEP_HANDOFF_MAX_PAYLOAD_BYTES,
            wire_factor_bps: SLEEP_HANDOFF_WIRE_FACTOR_BPS,
            platform_budget_ms: SLEEP_HANDOFF_MACOS_BUDGET_MS,
        }
    }

    /// Returns the frozen Linux sleep handoff budget (`5 MiB`, `11_500 bps`, `5_000 ms`).
    pub const fn linux_default() -> Self {
        Self {
            max_payload_bytes: SLEEP_HANDOFF_MAX_PAYLOAD_BYTES,
            wire_factor_bps: SLEEP_HANDOFF_WIRE_FACTOR_BPS,
            platform_budget_ms: SLEEP_HANDOFF_LINUX_BUDGET_MS,
        }
    }

    /// Computes `ceil(payload_bytes * wire_factor_bps / 10_000)` using overflow-checked `u128` math.
    ///
    /// Returns `None` if `wire_factor_bps < 10_000` (sub-1.0x factor is invalid) or if the result
    /// overflows `u64`.
    pub fn effective_wire_bytes(&self, payload_bytes: u64) -> Option<u64> {
        if self.wire_factor_bps < 10_000 {
            return None;
        }
        let numerator = u128::from(payload_bytes)
            .checked_mul(u128::from(self.wire_factor_bps))?
            .checked_add(9_999)?;
        u64::try_from(numerator / 10_000).ok()
    }

    /// Returns `true` when `payload_bytes` fits within `max_payload_bytes` and wire sizing does not
    /// overflow or use an invalid factor.
    pub fn fits_budget(&self, payload_bytes: u64) -> bool {
        payload_bytes <= self.max_payload_bytes
            && self.effective_wire_bytes(payload_bytes).is_some()
    }
}

/// Lifecycle state of an entry in the group peer Quota Ledger (`Reserve -> Execute -> Settle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuotaEntryState {
    Reserved,
    Settled,
    Released,
    Revoked,
}

/// Accounting entry for experimental trusted-group resource sharing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PeerQuotaLedgerEntry {
    pub entry_id: String,
    pub peer_endpoint_id: String,
    #[serde(default)]
    pub task_id: Option<TaskId>,
    pub state: QuotaEntryState,
    pub tokens_reserved: u64,
    pub tokens_settled: u64,
    pub usd_micros: u64,
    pub updated_at_ms: u64,
}

/// Validation error returned by `PeerRevokeCommand::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRevokeCommandError {
    InvalidPeerEndpointId,
    ZeroSlaMs,
    UnsafeJsInteger(&'static str),
}

impl fmt::Display for PeerRevokeCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPeerEndpointId => f.write_str(
                "peer revoke command peer_endpoint_id must be non-empty, trimmed, and free of control characters",
            ),
            Self::ZeroSlaMs => f.write_str("peer revoke command sla_ms must be > 0"),
            Self::UnsafeJsInteger(field) => write!(
                f,
                "peer revoke command field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
            ),
        }
    }
}

impl std::error::Error for PeerRevokeCommandError {}

/// Command instructing Tier-0 to revoke a peer's access within the `< 500 ms` SLA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PeerRevokeCommand {
    pub peer_endpoint_id: String,
    pub reason: String,
    pub issued_at_ms: u64,
    #[serde(default = "default_revoke_sla_ms")]
    pub sla_ms: u64,
}

impl PeerRevokeCommand {
    /// Validates `peer_endpoint_id`, `sla_ms > 0`, and JS-safe timestamps.
    pub fn validate(&self) -> Result<(), PeerRevokeCommandError> {
        if !is_clean_identifier(&self.peer_endpoint_id, 256) {
            return Err(PeerRevokeCommandError::InvalidPeerEndpointId);
        }
        if self.sla_ms == 0 {
            return Err(PeerRevokeCommandError::ZeroSlaMs);
        }
        if !is_js_safe_u64(self.issued_at_ms) {
            return Err(PeerRevokeCommandError::UnsafeJsInteger("issued_at_ms"));
        }
        if !is_js_safe_u64(self.sla_ms) {
            return Err(PeerRevokeCommandError::UnsafeJsInteger("sla_ms"));
        }
        Ok(())
    }
}

/// Acknowledgement returned after revoking a peer via Cedar + connection close + worker kill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PeerRevokeAck {
    pub peer_endpoint_id: String,
    pub revoked: bool,
    pub elapsed_ms: u64,
}

/// Declarative hook executed prior to potentially breaking staged upgrades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupPreHook {
    pub hook_id: String,
    pub target_store: String,
    pub timeout_ms: u64,
}

/// Health probe run after a staged upgrade swap before marking a build `BLESSED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CustomProbe {
    pub probe_id: String,
    pub name: String,
    pub timeout_ms: u64,
    pub critical: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_scope_preserves_pascal_case_wire_names() {
        assert_eq!(
            serde_json::to_string(&LeaseScope::LocalSingleNode).unwrap(),
            r#""LocalSingleNode""#
        );
        assert_eq!(
            serde_json::to_string(&LeaseScope::FleetLinearizable).unwrap(),
            r#""FleetLinearizable""#
        );
    }

    #[test]
    fn sleep_handoff_budget_exact_ceil_and_overflow() {
        let mac = SleepHandoffBudget::macos_default();
        assert_eq!(mac.max_payload_bytes, 5 * 1024 * 1024);
        assert_eq!(mac.wire_factor_bps, 11_500);
        assert_eq!(mac.platform_budget_ms, 30_000);

        let lin = SleepHandoffBudget::linux_default();
        assert_eq!(lin.platform_budget_ms, 5_000);

        assert_eq!(mac.effective_wire_bytes(0), Some(0));
        assert_eq!(mac.effective_wire_bytes(1), Some(2));
        assert_eq!(mac.effective_wire_bytes(10_000), Some(11_500));
        assert_eq!(mac.effective_wire_bytes(5 * 1024 * 1024), Some(6_029_312));
        assert!(mac.fits_budget(5 * 1024 * 1024));
        assert!(!mac.fits_budget(5 * 1024 * 1024 + 1));

        // Overflow protection
        assert_eq!(mac.effective_wire_bytes(u64::MAX), None);
        assert!(!mac.fits_budget(u64::MAX));

        // Invalid wire factor (< 1.0x)
        let bad = SleepHandoffBudget {
            max_payload_bytes: 1_024,
            wire_factor_bps: 9_999,
            platform_budget_ms: 5_000,
        };
        assert_eq!(bad.effective_wire_bytes(100), None);
        assert!(!bad.fits_budget(100));
    }

    #[test]
    fn peer_revoke_command_defaults_sla_to_500ms() {
        let raw = r#"{
            "peer_endpoint_id": "peer-abc",
            "reason": "quota exceeded",
            "issued_at_ms": 1734437202000
        }"#;
        let cmd: PeerRevokeCommand = serde_json::from_str(raw).unwrap();
        assert_eq!(cmd.sla_ms, 500);
        assert!(cmd.validate().is_ok());

        let mut bad_sla = cmd.clone();
        bad_sla.sla_ms = 0;
        assert_eq!(bad_sla.validate(), Err(PeerRevokeCommandError::ZeroSlaMs));
        let mut bad_peer = cmd.clone();
        bad_peer.peer_endpoint_id = "peer-abc ".into();
        assert_eq!(
            bad_peer.validate(),
            Err(PeerRevokeCommandError::InvalidPeerEndpointId)
        );
        let mut bad_ts = cmd;
        bad_ts.issued_at_ms = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            bad_ts.validate(),
            Err(PeerRevokeCommandError::UnsafeJsInteger("issued_at_ms"))
        );
    }

    #[test]
    fn fencing_epoch_round_trip() {
        let epoch = FencingEpoch::new(7);
        assert_eq!(serde_json::to_string(&epoch).unwrap(), "7");
        assert_eq!(serde_json::from_str::<FencingEpoch>("7").unwrap(), epoch);
        assert_eq!(epoch.next(), Some(FencingEpoch::new(8)));
        assert_eq!(FencingEpoch::new(u64::MAX).next(), None);

        let entry = PeerQuotaLedgerEntry {
            entry_id: "q-1".into(),
            peer_endpoint_id: "peer-1".into(),
            task_id: Some(TaskId::new("task-1").unwrap()),
            state: QuotaEntryState::Reserved,
            tokens_reserved: 2_000,
            tokens_settled: 0,
            usd_micros: 500,
            updated_at_ms: 1_734_437_202_000,
        };
        assert_eq!(
            serde_json::from_str::<PeerQuotaLedgerEntry>(&serde_json::to_string(&entry).unwrap())
                .unwrap(),
            entry
        );

        let ack = PeerRevokeAck {
            peer_endpoint_id: "peer-1".into(),
            revoked: true,
            elapsed_ms: 120,
        };
        assert_eq!(
            serde_json::from_str::<PeerRevokeAck>(&serde_json::to_string(&ack).unwrap()).unwrap(),
            ack
        );

        let hook = BackupPreHook {
            hook_id: "b-1".into(),
            target_store: "dendrem.db".into(),
            timeout_ms: 3_000,
        };
        assert_eq!(
            serde_json::from_str::<BackupPreHook>(&serde_json::to_string(&hook).unwrap()).unwrap(),
            hook
        );

        let probe = CustomProbe {
            probe_id: "p-1".into(),
            name: "core-health".into(),
            timeout_ms: 2_000,
            critical: true,
        };
        assert_eq!(
            serde_json::from_str::<CustomProbe>(&serde_json::to_string(&probe).unwrap()).unwrap(),
            probe
        );
    }
}
