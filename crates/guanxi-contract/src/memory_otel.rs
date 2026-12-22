//! `Dendrem <= 50K` memory tiers (`A-MAC-Lite`), sigmoid ACT-R decay, cold archives, and
//! `OtelRecordV1` (`guanxi.v1.*`) telemetry records.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::task_handoff::TaskId;
use crate::{
    is_clean_identifier, is_js_safe_u64, is_lower_sha256_hex, MAX_SAFE_JS_INT, REDACTED_DEBUG,
    SCHEMA_NAMESPACE,
};

/// Maximum active warm vector window for `Dendrem` (`Warm < 30 ms` target).
pub const MAX_ACTIVE_VECTORS: usize = 50_000;
/// Sigmoid ACT-R base time constant (`tau_0 = 1 hour = 3_600 s`).
pub const ACTR_TAU_ZERO_SECS: u64 = 3_600;

/// Memory admission tiers (`T2Proposed` is quarantined and invisible to LLM prompts).
///
/// Preserves frozen S0 `SCREAMING_SNAKE_CASE` wire names
/// (`"T0" | "T1" | "T2_PROPOSED" | "T2_CONFIRMED"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryTier {
    T0,
    T1,
    T2Proposed,
    T2Confirmed,
}

impl MemoryTier {
    /// `T2_PROPOSED` hypotheses must never leak into prompts before human approval.
    pub fn visible_in_prompt(self) -> bool {
        !matches!(self, MemoryTier::T2Proposed)
    }
}

/// Frozen sigmoid ACT-R decay parameters (`d`, `mu`, `s`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActrDecayParams {
    pub d: f64,
    pub mu: f64,
    pub s: f64,
}

/// Decay class controlling memory retention curve in `Dendrem` (`harness-memory-and-ui.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MemoryDecayClass {
    Episodic,
    Semantic,
    Procedural,
    PinnedHard,
}

impl MemoryDecayClass {
    /// Returns the frozen sigmoid ACT-R decay constants for this memory class.
    pub const fn actr_params(self) -> ActrDecayParams {
        match self {
            Self::Episodic => ActrDecayParams {
                d: 0.65,
                mu: -1.5,
                s: 1.0,
            },
            Self::Semantic => ActrDecayParams {
                d: 0.35,
                mu: -1.0,
                s: 1.0,
            },
            Self::Procedural => ActrDecayParams {
                d: 0.20,
                mu: -0.8,
                s: 0.8,
            },
            Self::PinnedHard => ActrDecayParams {
                d: 0.0,
                mu: 0.0,
                s: 1.0,
            },
        }
    }
}

/// Validation error returned by [`MemoryEntry::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryEntryError {
    InvalidConfidence,
}

impl fmt::Display for MemoryEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfidence => {
                f.write_str("memory entry confidence must be finite and within 0.0..=1.0")
            }
        }
    }
}

impl std::error::Error for MemoryEntryError {}

/// Memory entry persisted in `guanxi-dendrem` (`A-MAC-Lite`).
///
/// The custom Debug implementation redacts `content` (including quarantined `T2_PROPOSED` notes)
/// while keeping JSON serialization lossless.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryEntry {
    pub memory_id: String,
    pub tier: MemoryTier,
    pub decay_class: MemoryDecayClass,
    pub content: String,
    #[serde(default)]
    pub source_task_id: Option<TaskId>,
    #[schemars(range(min = 0.0, max = 1.0))]
    pub confidence: f64,
    pub created_at_ms: u64,
    #[serde(default)]
    pub confirmed_by: Option<String>,
}

impl fmt::Debug for MemoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryEntry")
            .field("memory_id", &self.memory_id)
            .field("tier", &self.tier)
            .field("decay_class", &self.decay_class)
            .field("content", &REDACTED_DEBUG)
            .field("source_task_id", &self.source_task_id)
            .field("confidence", &self.confidence)
            .field("created_at_ms", &self.created_at_ms)
            .field("confirmed_by", &self.confirmed_by)
            .finish()
    }
}

impl MemoryEntry {
    /// Validates that `confidence` is finite and lies in `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), MemoryEntryError> {
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(MemoryEntryError::InvalidConfidence);
        }
        Ok(())
    }
}

/// Validation error returned by `ColdArchiveIndexEntry::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColdArchiveIndexEntryError {
    InvalidArchiveId,
    InvalidSha256,
    UnsafeJsInteger(&'static str),
    InvalidTimestampRange,
}

impl fmt::Display for ColdArchiveIndexEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArchiveId => f.write_str(
                "cold archive index archive_id must be non-empty, trimmed, and free of control characters",
            ),
            Self::InvalidSha256 => {
                f.write_str("cold archive index sha256 must be 64 lowercase ASCII hex characters")
            }
            Self::UnsafeJsInteger(field) => write!(
                f,
                "cold archive index field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
            ),
            Self::InvalidTimestampRange => {
                f.write_str("cold archive index min_ts_ms must be <= max_ts_ms")
            }
        }
    }
}

impl std::error::Error for ColdArchiveIndexEntryError {}

/// Compact cold-archive index entry (`< 50 KiB` total index budget) pointing beyond warm `<= 50K`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ColdArchiveIndexEntry {
    pub archive_id: String,
    pub summary: String,
    pub entry_count: u64,
    pub min_ts_ms: u64,
    pub max_ts_ms: u64,
    pub sha256: String,
}

impl ColdArchiveIndexEntry {
    /// Validates `archive_id`, lowercase SHA-256 digest, JS-safe timestamps, and
    /// `min_ts_ms <= max_ts_ms`.
    pub fn validate(&self) -> Result<(), ColdArchiveIndexEntryError> {
        if !is_clean_identifier(&self.archive_id, 256) {
            return Err(ColdArchiveIndexEntryError::InvalidArchiveId);
        }
        if !is_lower_sha256_hex(&self.sha256) {
            return Err(ColdArchiveIndexEntryError::InvalidSha256);
        }
        if !is_js_safe_u64(self.min_ts_ms) {
            return Err(ColdArchiveIndexEntryError::UnsafeJsInteger("min_ts_ms"));
        }
        if !is_js_safe_u64(self.max_ts_ms) {
            return Err(ColdArchiveIndexEntryError::UnsafeJsInteger("max_ts_ms"));
        }
        if self.min_ts_ms > self.max_ts_ms {
            return Err(ColdArchiveIndexEntryError::InvalidTimestampRange);
        }
        Ok(())
    }
}

/// Validation error returned by `OtelRecordV1::validate`.
///
/// The custom `Debug` implementation redacts untrusted string payloads while keeping fields
/// lossless for programmatic checks.
#[derive(Clone, PartialEq, Eq)]
pub enum OtelRecordError {
    InvalidSchemaNamespace {
        expected: &'static str,
        actual: String,
    },
    InvalidEventName(String),
    ForbiddenGenAiAttributeKey(String),
    UnsafeJsInteger(&'static str),
}

impl fmt::Debug for OtelRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchemaNamespace { expected, .. } => f
                .debug_struct("InvalidSchemaNamespace")
                .field("expected", expected)
                .field("actual", &REDACTED_DEBUG)
                .finish(),
            Self::InvalidEventName(_) => f
                .debug_tuple("InvalidEventName")
                .field(&REDACTED_DEBUG)
                .finish(),
            Self::ForbiddenGenAiAttributeKey(_) => f
                .debug_tuple("ForbiddenGenAiAttributeKey")
                .field(&REDACTED_DEBUG)
                .finish(),
            Self::UnsafeJsInteger(field) => f.debug_tuple("UnsafeJsInteger").field(field).finish(),
        }
    }
}

impl fmt::Display for OtelRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchemaNamespace { expected, .. } => {
                write!(f, "invalid schema_namespace: expected {expected:?}")
            }
            Self::InvalidEventName(_) => f.write_str(
                "invalid event_name: must start with \"guanxi.v1.\" with non-empty suffix and never use \"gen_ai.\"",
            ),
            Self::ForbiddenGenAiAttributeKey(_) => {
                f.write_str("forbidden telemetry attribute key: \"gen_ai.\" prefix is disallowed")
            }
            Self::UnsafeJsInteger(field) => write!(
                f,
                "telemetry record field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
            ),
        }
    }
}

impl std::error::Error for OtelRecordError {}

/// Stable telemetry record persisted to zstd-Parquet / DuckDB under the `guanxi.v1.*` namespace.
///
/// Uses BTreeMap for deterministic serialization across macOS and Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OtelRecordV1 {
    pub schema_namespace: String,
    pub event_name: String,
    pub trace_id: String,
    #[serde(default)]
    pub task_id: Option<TaskId>,
    pub model_id: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub latency_ms: u64,
    pub cost_usd_micros: u64,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl OtelRecordV1 {
    /// Validates `schema_namespace == "guanxi.v1"`, `event_name` prefix `"guanxi.v1.<suffix>"`,
    /// JS-safe `timestamp_ms`, and absence of unstable `"gen_ai."` prefixes (case-insensitive,
    /// trimmed) in `event_name` and `attributes` keys.
    ///
    /// Intentionally does not enforce `cached_tokens <= input_tokens` (e.g., Anthropic reports
    /// uncached input tokens separately).
    pub fn validate(&self) -> Result<(), OtelRecordError> {
        if self.schema_namespace != SCHEMA_NAMESPACE {
            return Err(OtelRecordError::InvalidSchemaNamespace {
                expected: SCHEMA_NAMESPACE,
                actual: self.schema_namespace.clone(),
            });
        }
        const PREFIX: &str = "guanxi.v1.";
        if self
            .event_name
            .trim()
            .to_ascii_lowercase()
            .starts_with("gen_ai.")
            || !self.event_name.starts_with(PREFIX)
            || self.event_name.len() <= PREFIX.len()
            || self.event_name[PREFIX.len()..]
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(OtelRecordError::InvalidEventName(self.event_name.clone()));
        }
        for key in self.attributes.keys() {
            if key.trim().to_ascii_lowercase().starts_with("gen_ai.") {
                return Err(OtelRecordError::ForbiddenGenAiAttributeKey(key.clone()));
            }
        }
        if !is_js_safe_u64(self.timestamp_ms) {
            return Err(OtelRecordError::UnsafeJsInteger("timestamp_ms"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_tier_wire_names_and_quarantine() {
        assert_eq!(serde_json::to_string(&MemoryTier::T0).unwrap(), r#""T0""#);
        assert_eq!(serde_json::to_string(&MemoryTier::T1).unwrap(), r#""T1""#);
        assert_eq!(
            serde_json::to_string(&MemoryTier::T2Proposed).unwrap(),
            r#""T2_PROPOSED""#
        );
        assert_eq!(
            serde_json::to_string(&MemoryTier::T2Confirmed).unwrap(),
            r#""T2_CONFIRMED""#
        );

        assert!(MemoryTier::T0.visible_in_prompt());
        assert!(MemoryTier::T1.visible_in_prompt());
        assert!(!MemoryTier::T2Proposed.visible_in_prompt());
        assert!(MemoryTier::T2Confirmed.visible_in_prompt());
    }

    #[test]
    fn actr_decay_constants_match_spec() {
        assert_eq!(
            MemoryDecayClass::Episodic.actr_params(),
            ActrDecayParams {
                d: 0.65,
                mu: -1.5,
                s: 1.0
            }
        );
        assert_eq!(
            MemoryDecayClass::Semantic.actr_params(),
            ActrDecayParams {
                d: 0.35,
                mu: -1.0,
                s: 1.0
            }
        );
        assert_eq!(
            MemoryDecayClass::Procedural.actr_params(),
            ActrDecayParams {
                d: 0.20,
                mu: -0.8,
                s: 0.8
            }
        );
        assert_eq!(
            MemoryDecayClass::PinnedHard.actr_params(),
            ActrDecayParams {
                d: 0.0,
                mu: 0.0,
                s: 1.0
            }
        );
    }

    #[test]
    fn memory_entry_and_otel_record_validation() {
        let mut entry = MemoryEntry {
            memory_id: "mem-1".into(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Episodic,
            content: "User prefers dark theme".into(),
            source_task_id: Some(TaskId::new("task-1").unwrap()),
            confidence: 0.85,
            created_at_ms: 1_734_437_202_000,
            confirmed_by: None,
        };
        assert!(entry.validate().is_ok());

        for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
            entry.confidence = bad;
            assert_eq!(entry.validate(), Err(MemoryEntryError::InvalidConfidence));
        }

        let mut otel = OtelRecordV1 {
            schema_namespace: SCHEMA_NAMESPACE.into(),
            event_name: "guanxi.v1.llm.turn".into(),
            trace_id: "trace-1".into(),
            task_id: Some(TaskId::new("task-1").unwrap()),
            model_id: "deepseek-flash".into(),
            input_tokens: 1_000,
            output_tokens: 200,
            cached_tokens: 800,
            latency_ms: 350,
            cost_usd_micros: 150,
            timestamp_ms: 1_734_437_202_000,
            attributes: BTreeMap::from([("guanxi.v1.tier".into(), "B".into())]),
        };
        assert!(otel.validate().is_ok());

        let mut bad_ns = otel.clone();
        bad_ns.schema_namespace = "gen_ai.v1".into();
        assert!(matches!(
            bad_ns.validate(),
            Err(OtelRecordError::InvalidSchemaNamespace { .. })
        ));

        for bad_ev in [
            "guanxi.v1.",
            "guanxi.v1.   ",
            "guanxi.v1. foo ",
            "guanxi.v1.a\tb",
            "gen_ai.chat.completion",
            "llm.turn",
        ] {
            let mut rec = otel.clone();
            rec.event_name = bad_ev.into();
            assert!(
                matches!(rec.validate(), Err(OtelRecordError::InvalidEventName(_))),
                "expected invalid event_name for {bad_ev:?}"
            );
        }

        // Round-trip MemoryEntry (redacted Debug), ColdArchiveIndexEntry, and OtelRecordV1
        entry.confidence = 0.85;
        entry.content = "MEMORY_CONTENT_CANARY_4111".into();
        assert!(!format!("{entry:?}").contains("MEMORY_CONTENT_CANARY_4111"));
        assert!(!format!("{entry:#?}").contains("MEMORY_CONTENT_CANARY_4111"));
        assert!(format!("{entry:?}").contains("<redacted>"));
        let entry_json = serde_json::to_string(&entry).unwrap();
        assert!(entry_json.contains("MEMORY_CONTENT_CANARY_4111"));
        assert_eq!(
            serde_json::from_str::<MemoryEntry>(&entry_json).unwrap(),
            entry
        );

        let valid_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let archive = ColdArchiveIndexEntry {
            archive_id: "arch-2026-12".into(),
            summary: "December cold vectors".into(),
            entry_count: 12_000,
            min_ts_ms: 1_734_000_000_000,
            max_ts_ms: 1_734_437_202_000,
            sha256: valid_sha.into(),
        };
        assert!(archive.validate().is_ok());
        assert_eq!(
            serde_json::from_str::<ColdArchiveIndexEntry>(
                &serde_json::to_string(&archive).unwrap()
            )
            .unwrap(),
            archive
        );
        let mut bad_arch_ts = archive.clone();
        bad_arch_ts.min_ts_ms = bad_arch_ts.max_ts_ms + 1;
        assert_eq!(
            bad_arch_ts.validate(),
            Err(ColdArchiveIndexEntryError::InvalidTimestampRange)
        );
        let mut bad_arch_sha = archive;
        bad_arch_sha.sha256 = "deadbeef".into();
        assert_eq!(
            bad_arch_sha.validate(),
            Err(ColdArchiveIndexEntryError::InvalidSha256)
        );

        assert_eq!(
            serde_json::from_str::<OtelRecordV1>(&serde_json::to_string(&otel).unwrap()).unwrap(),
            otel
        );

        // cached_tokens > input_tokens MUST remain valid (Anthropic accounting)
        let mut anthropic_otel = otel.clone();
        anthropic_otel.input_tokens = 100;
        anthropic_otel.cached_tokens = 900;
        assert!(anthropic_otel.validate().is_ok());

        let mut bad_ts_otel = otel.clone();
        bad_ts_otel.timestamp_ms = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            bad_ts_otel.validate(),
            Err(OtelRecordError::UnsafeJsInteger("timestamp_ms"))
        );

        let key_canary = " GEN_AI.CANARY_SECRET_KEY";
        otel.attributes.insert(key_canary.into(), "gpt".into());
        let err = otel.validate().unwrap_err();
        assert!(matches!(
            err,
            OtelRecordError::ForbiddenGenAiAttributeKey(_)
        ));
        assert!(!err.to_string().contains("CANARY_SECRET_KEY"));
        assert!(!format!("{err:?}").contains("CANARY_SECRET_KEY"));
        assert!(!format!("{err:#?}").contains("CANARY_SECRET_KEY"));
        assert!(format!("{err:?}").contains("<redacted>"));

        let ns_err = OtelRecordError::InvalidSchemaNamespace {
            expected: SCHEMA_NAMESPACE,
            actual: "NS_CANARY_4111".into(),
        };
        assert!(!format!("{ns_err:?}").contains("NS_CANARY_4111"));
        assert!(format!("{ns_err:?}").contains("<redacted>"));
        let ev_err = OtelRecordError::InvalidEventName("EV_CANARY_4111".into());
        assert!(!format!("{ev_err:?}").contains("EV_CANARY_4111"));
        assert!(format!("{ev_err:?}").contains("<redacted>"));
    }
}
