//! Abstract proactive triggers and bounded connector manifests (`<= 100K tokens/day`).

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::policy::BudgetEnvelope;

/// Maximum daily token subquota allowed for a single proactive connector (`100K/day`).
pub const CONNECTOR_MAX_DAILY_TOKENS: u64 = 100_000;

/// Event source triggering a proactive workflow without hardcoding third-party services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerKind {
    Cron { expression: String },
    FileWatch { path_glob: String },
    Webhook { route_id: String },
    LocalEvent { topic: String },
}

/// Declarative specification of a proactive trigger bounded by a [`BudgetEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TriggerSpec {
    pub trigger_id: String,
    pub kind: TriggerKind,
    pub max_budget: BudgetEnvelope,
    #[serde(default)]
    pub zero_token_filter: Option<String>,
    pub enabled: bool,
}

/// Validation error returned by [`ConnectorManifest::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorManifestError {
    DailyTokenSubquotaExceeded {
        requested: u64,
        max_allowed: u64,
    },
}

impl fmt::Display for ConnectorManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DailyTokenSubquotaExceeded {
                requested,
                max_allowed,
            } => write!(
                f,
                "connector daily_token_subquota {requested} exceeds limit {max_allowed}"
            ),
        }
    }
}

impl std::error::Error for ConnectorManifestError {}

/// Declarative manifest of an external/local intake connector with a capped daily token budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectorManifest {
    pub connector_id: String,
    pub display_name: String,
    pub daily_token_subquota: u64,
    #[serde(default)]
    pub egress_allowlist: Vec<String>,
}

impl ConnectorManifest {
    /// Validates that `daily_token_subquota <= CONNECTOR_MAX_DAILY_TOKENS` (`100_000`).
    pub fn validate(&self) -> Result<(), ConnectorManifestError> {
        if self.daily_token_subquota > CONNECTOR_MAX_DAILY_TOKENS {
            return Err(ConnectorManifestError::DailyTokenSubquotaExceeded {
                requested: self.daily_token_subquota,
                max_allowed: CONNECTOR_MAX_DAILY_TOKENS,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_manifest_enforces_100k_daily_cap() {
        let mut manifest = ConnectorManifest {
            connector_id: "local.fs".into(),
            display_name: "Local FS".into(),
            daily_token_subquota: CONNECTOR_MAX_DAILY_TOKENS,
            egress_allowlist: vec![],
        };
        assert!(manifest.validate().is_ok());

        manifest.daily_token_subquota = CONNECTOR_MAX_DAILY_TOKENS + 1;
        assert_eq!(
            manifest.validate(),
            Err(ConnectorManifestError::DailyTokenSubquotaExceeded {
                requested: 100_001,
                max_allowed: 100_000,
            })
        );
    }

    #[test]
    fn trigger_kind_serializes_with_kind_tag() {
        let kind = TriggerKind::FileWatch {
            path_glob: "docs/**/*.md".into(),
        };
        let val = serde_json::to_value(&kind).unwrap();
        assert_eq!(val["kind"], "file_watch");
        assert_eq!(serde_json::from_value::<TriggerKind>(val).unwrap(), kind);

        let spec = TriggerSpec {
            trigger_id: "trig-1".into(),
            kind,
            max_budget: BudgetEnvelope {
                max_usd_micros: 10_000,
                max_tokens: 4_000,
                max_wall_time_ms: 15_000,
                max_steps: 4,
            },
            zero_token_filter: Some("*.md".into()),
            enabled: true,
        };
        assert_eq!(
            serde_json::from_str::<TriggerSpec>(&serde_json::to_string(&spec).unwrap()).unwrap(),
            spec
        );

        let manifest = ConnectorManifest {
            connector_id: "local.fs".into(),
            display_name: "Local FS".into(),
            daily_token_subquota: 50_000,
            egress_allowlist: vec![],
        };
        assert_eq!(
            serde_json::from_str::<ConnectorManifest>(&serde_json::to_string(&manifest).unwrap())
                .unwrap(),
            manifest
        );
    }
}
