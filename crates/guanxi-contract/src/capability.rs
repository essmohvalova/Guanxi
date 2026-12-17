//! Capability discovery, `guanxi cap run` invocation, and Deterministic Skill-Extension Loop.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::policy::{EgressZone, TrustLevel};

/// Installation provenance separating user plugins from `L4` harness self-evolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallScope {
    UserPlugin,
    HarnessSelfEvolution,
}

/// Hardware and model requirements evaluated by the Placement Scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ResourceRequirements {
    #[serde(default)]
    pub min_vram_mb: Option<u64>,
    #[serde(default)]
    pub min_ram_mb: Option<u64>,
    #[serde(default)]
    pub required_models: Vec<String>,
}

/// Abstract placement selector matching capabilities to eligible execution nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilitySelector {
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub resources: ResourceRequirements,
    pub egress_zone: EgressZone,
    #[serde(default)]
    pub prefer_local: bool,
}

/// Static manifest describing an installed capability callable via `guanxi cap run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityManifest {
    pub capability_id: String,
    pub version: String,
    pub description: String,
    pub scope: InstallScope,
    pub required_trust: TrustLevel,
    #[serde(default)]
    pub egress_allowlist: Vec<String>,
    pub entrypoint: String,
}

/// Invocation envelope supporting both CLI `guanxi cap run <id> --json` and typed RPC fallback.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityInvocation {
    CapCliRun {
        capability_id: String,
        args_json: String,
    },
    TypedInvoke {
        capability_id: String,
        payload: serde_json::Value,
    },
}

/// Result returned by executing a capability through Tier-0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityInvocationResult {
    pub capability_id: String,
    pub ok: bool,
    pub output: serde_json::Value,
    #[serde(default)]
    pub stderr: Option<String>,
    pub duration_ms: u64,
}

/// Security permission delta computed by `guanxi plugin check` prior to human approval.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityDiff {
    #[serde(default)]
    pub added_permissions: Vec<String>,
    #[serde(default)]
    pub removed_permissions: Vec<String>,
    #[serde(default)]
    pub changed_egress: Vec<String>,
    pub requires_l4: bool,
}

/// Deterministic verification report emitted by `guanxi plugin check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillCheckReport {
    pub capability_id: String,
    pub passed: bool,
    pub diff: CapabilityDiff,
    #[serde(default)]
    pub findings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_invocation_round_trip_and_tags() {
        let cli = CapabilityInvocation::CapCliRun {
            capability_id: "mock.echo".into(),
            args_json: r#"{"msg":"hi"}"#.into(),
        };
        let val = serde_json::to_value(&cli).unwrap();
        assert_eq!(val["kind"], "cap_cli_run");
        assert_eq!(
            serde_json::from_value::<CapabilityInvocation>(val).unwrap(),
            cli
        );

        let typed = CapabilityInvocation::TypedInvoke {
            capability_id: "mock.echo".into(),
            payload: serde_json::json!({"ok": true}),
        };
        let val = serde_json::to_value(&typed).unwrap();
        assert_eq!(val["kind"], "typed_invoke");
        assert_eq!(
            serde_json::from_value::<CapabilityInvocation>(val).unwrap(),
            typed
        );

        assert_eq!(
            serde_json::to_string(&InstallScope::HarnessSelfEvolution).unwrap(),
            r#""harness_self_evolution""#
        );

        let manifest = CapabilityManifest {
            capability_id: "mock.echo".into(),
            version: "0.9.0".into(),
            description: "Echo tool".into(),
            scope: InstallScope::UserPlugin,
            required_trust: TrustLevel::L0,
            egress_allowlist: vec![],
            entrypoint: "guanxi cap run mock.echo --json".into(),
        };
        assert_eq!(
            serde_json::from_str::<CapabilityManifest>(&serde_json::to_string(&manifest).unwrap())
                .unwrap(),
            manifest
        );

        let selector = CapabilitySelector {
            labels: vec!["apple-silicon".into()],
            resources: ResourceRequirements {
                min_vram_mb: Some(8_192),
                min_ram_mb: Some(16_384),
                required_models: vec!["qwen-32b".into()],
            },
            egress_zone: EgressZone::LocalOnly,
            prefer_local: true,
        };
        assert_eq!(
            serde_json::from_str::<CapabilitySelector>(&serde_json::to_string(&selector).unwrap())
                .unwrap(),
            selector
        );

        let report = SkillCheckReport {
            capability_id: "mock.echo".into(),
            passed: true,
            diff: CapabilityDiff {
                added_permissions: vec!["read_only".into()],
                removed_permissions: vec![],
                changed_egress: vec![],
                requires_l4: false,
            },
            findings: vec![],
        };
        assert_eq!(
            serde_json::from_str::<SkillCheckReport>(&serde_json::to_string(&report).unwrap())
                .unwrap(),
            report
        );
    }
}
