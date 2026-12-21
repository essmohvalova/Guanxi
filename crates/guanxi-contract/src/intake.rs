//! Abstract proactive triggers and bounded connector manifests (`<= 100K tokens/day`).

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::is_clean_identifier;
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

/// Validation error returned by `TriggerSpec::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerSpecError {
    InvalidField(&'static str),
    UnsafeBudget,
}

impl fmt::Display for TriggerSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => write!(
                f,
                "invalid trigger spec field {field}: must be non-empty, trimmed, and free of control characters"
            ),
            Self::UnsafeBudget => {
                f.write_str("trigger spec max_budget exceeds MAX_SAFE_JS_INT")
            }
        }
    }
}

impl std::error::Error for TriggerSpecError {}

/// Declarative specification of a proactive trigger bounded by a BudgetEnvelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TriggerSpec {
    pub trigger_id: String,
    pub kind: TriggerKind,
    pub max_budget: BudgetEnvelope,
    #[serde(default)]
    pub zero_token_filter: Option<String>,
    pub enabled: bool,
}

impl TriggerSpec {
    /// Validates `trigger_id`, trigger-kind payload string, and JS-safe `max_budget`.
    pub fn validate(&self) -> Result<(), TriggerSpecError> {
        if !is_clean_identifier(&self.trigger_id, 128) {
            return Err(TriggerSpecError::InvalidField("trigger_id"));
        }
        let kind_value = match &self.kind {
            TriggerKind::Cron { expression } => expression,
            TriggerKind::FileWatch { path_glob } => path_glob,
            TriggerKind::Webhook { route_id } => route_id,
            TriggerKind::LocalEvent { topic } => topic,
        };
        if !is_clean_identifier(kind_value, 512) {
            return Err(TriggerSpecError::InvalidField("kind"));
        }
        if !self.max_budget.is_js_safe() {
            return Err(TriggerSpecError::UnsafeBudget);
        }
        Ok(())
    }
}

/// Validation error returned by `ConnectorManifest::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorManifestError {
    InvalidField(&'static str),
    InvalidEgressAllowlistEntry,
    DailyTokenSubquotaExceeded { requested: u64, max_allowed: u64 },
}

impl fmt::Display for ConnectorManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => write!(
                f,
                "invalid connector manifest field {field}: must be non-empty, trimmed, and free of control characters"
            ),
            Self::InvalidEgressAllowlistEntry => f.write_str(
                "connector manifest egress_allowlist entries must be non-empty, trimmed, and free of control characters",
            ),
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
    #[schemars(range(min = 0u64, max = 100_000u64))]
    pub daily_token_subquota: u64,
    #[serde(default)]
    pub egress_allowlist: Vec<String>,
}

impl ConnectorManifest {
    /// Validates `connector_id`, `display_name`, `egress_allowlist`, and
    /// `daily_token_subquota <= CONNECTOR_MAX_DAILY_TOKENS` (`100_000`).
    pub fn validate(&self) -> Result<(), ConnectorManifestError> {
        if !is_clean_identifier(&self.connector_id, 128) {
            return Err(ConnectorManifestError::InvalidField("connector_id"));
        }
        if !is_clean_identifier(&self.display_name, 256) {
            return Err(ConnectorManifestError::InvalidField("display_name"));
        }
        for entry in &self.egress_allowlist {
            if !is_clean_identifier(entry, 256) {
                return Err(ConnectorManifestError::InvalidEgressAllowlistEntry);
            }
        }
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

        let mut bad_conn = manifest.clone();
        bad_conn.daily_token_subquota = 10;
        bad_conn.connector_id = " ".into();
        assert_eq!(
            bad_conn.validate(),
            Err(ConnectorManifestError::InvalidField("connector_id"))
        );
        let mut bad_name = manifest.clone();
        bad_name.daily_token_subquota = 10;
        bad_name.display_name = "bad\nname".into();
        assert_eq!(
            bad_name.validate(),
            Err(ConnectorManifestError::InvalidField("display_name"))
        );
        let mut bad_egress = manifest;
        bad_egress.daily_token_subquota = 10;
        bad_egress.egress_allowlist = vec!["".into()];
        assert_eq!(
            bad_egress.validate(),
            Err(ConnectorManifestError::InvalidEgressAllowlistEntry)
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
        assert!(spec.validate().is_ok());
        let mut bad_trig = spec;
        bad_trig.trigger_id = "bad\0id".into();
        assert_eq!(
            bad_trig.validate(),
            Err(TriggerSpecError::InvalidField("trigger_id"))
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
