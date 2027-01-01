//! Task lifecycle, journal entries, verifier verdicts, and verifiable context handoff (`M3`).

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::mesh_ops::{FencingEpoch, LeaseScope, TaskLocality};
use crate::policy::BudgetEnvelope;

/// Error returned when constructing or deserializing an invalid [`TaskId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskIdError {
    message: String,
}

impl TaskIdError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TaskIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TaskIdError {}

/// Validated non-empty task identifier without leading or trailing whitespace.
///
/// Validation runs automatically during `serde` deserialization via `try_from = "String"`.
///
/// ```
/// use guanxi_contract::task_handoff::TaskId;
///
/// let id = TaskId::new("task-42").expect("valid task id");
/// assert_eq!(id.as_str(), "task-42");
/// assert!(serde_json::from_str::<TaskId>(r#""""#).is_err());
/// assert!(serde_json::from_str::<TaskId>(r#"" padded ""#).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TaskId(String);

impl TaskId {
    /// Creates a new [`TaskId`] after validating that it is non-empty and trimmed.
    pub fn new(raw: impl Into<String>) -> Result<Self, TaskIdError> {
        Self::try_from(raw.into())
    }

    /// Returns the underlying string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TaskId {
    type Error = TaskIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty() {
            return Err(TaskIdError::new("invalid task_id: must not be empty"));
        }
        if value.trim() != value {
            return Err(TaskIdError::new(
                "invalid task_id: must not have leading or trailing whitespace",
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(TaskIdError::new(
                "invalid task_id: must not contain control characters",
            ));
        }
        Ok(Self(value))
    }
}

impl TryFrom<&str> for TaskId {
    type Error = TaskIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl From<TaskId> for String {
    fn from(value: TaskId) -> Self {
        value.0
    }
}

impl AsRef<str> for TaskId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JsonSchema for TaskId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("TaskId")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::TaskId"))
    }

    fn inline_schema() -> bool {
        false
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "description": "Validated non-empty task identifier without leading/trailing whitespace or control characters."
        })
    }
}

/// Role of the actor that emitted a TaskJournalEntry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    Planner,
    Executor,
    Verifier,
    System,
    Human,
}

/// Execution lifecycle state of a task tracked by `guanxid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Pending,
    Running,
    PausedOnSleep,
    PausedByGovernor,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

/// Specification of a task submitted to the execution harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskSpec {
    pub task_id: TaskId,
    #[serde(default)]
    pub parent_task_id: Option<TaskId>,
    pub goal: String,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    pub budget: BudgetEnvelope,
    pub locality: TaskLocality,
    pub lease_scope: LeaseScope,
    #[serde(default)]
    pub constraints: Vec<String>,
}

/// Decision emitted by the verifier stage of the Gen-1 loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifierOutcome {
    Pass,
    Retry,
    Escalate,
}

/// Structured verdict explaining whether an execution step met acceptance criteria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifierVerdict {
    pub outcome: VerifierOutcome,
    pub reason: String,
    #[serde(default)]
    pub checks_passed: Vec<String>,
    #[serde(default)]
    pub checks_failed: Vec<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

/// Accounting summary produced when compacting conversation context between cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompactionSummary {
    pub original_tokens: u64,
    pub compacted_tokens: u64,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub preserved_requirements_count: u32,
    #[serde(default)]
    pub dropped_noise_notes: Vec<String>,
}

/// Immutable append-only journal entry recording verified progress for a task step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskJournalEntry {
    pub entry_id: String,
    pub task_id: TaskId,
    pub step_index: u64,
    pub fencing_epoch: FencingEpoch,
    pub actor_role: ActorRole,
    pub summary: String,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub verdict: Option<VerifierVerdict>,
    pub timestamp_ms: u64,
}

/// Validation error returned by `HandoffEnvelope::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffEnvelopeError {
    InvalidCycleOrder,
}

impl fmt::Display for HandoffEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCycleOrder => {
                f.write_str("handoff envelope to_cycle must be greater than or equal to from_cycle")
            }
        }
    }
}

impl std::error::Error for HandoffEnvelopeError {}

/// Verifiable handoff payload transferring confirmed progress across cycles or nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HandoffEnvelope {
    pub task_id: TaskId,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub from_cycle: u32,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub to_cycle: u32,
    #[serde(default)]
    pub confirmed_progress: Vec<String>,
    #[serde(default)]
    pub open_requirements: Vec<String>,
    #[serde(default)]
    pub artifact_refs: Vec<String>,
    pub compaction: CompactionSummary,
    pub fencing_epoch: FencingEpoch,
}

impl HandoffEnvelope {
    /// Validates monotonic cycle ordering (`to_cycle >= from_cycle`).
    ///
    /// Does not enforce `compacted_tokens <= original_tokens` because small summaries may expand
    /// with structural framing metadata.
    pub fn validate(&self) -> Result<(), HandoffEnvelopeError> {
        if self.to_cycle < self.from_cycle {
            return Err(HandoffEnvelopeError::InvalidCycleOrder);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_id_rejects_empty_and_untrimmed_on_serde() {
        assert!(serde_json::from_str::<TaskId>(r#""""#).is_err());
        assert!(serde_json::from_str::<TaskId>(r#""   ""#).is_err());
        assert!(serde_json::from_str::<TaskId>(r#"" leading""#).is_err());
        assert!(serde_json::from_str::<TaskId>(r#""trailing ""#).is_err());
        assert!(serde_json::from_str::<TaskId>(r#""\ttab""#).is_err());
        assert!(serde_json::from_str::<TaskId>(r#""\u0000""#).is_err());
        assert!(serde_json::from_str::<TaskId>(r#""task\n1""#).is_err());

        let parsed: TaskId = serde_json::from_str(r#""task-001""#).expect("valid task id");
        assert_eq!(parsed.as_str(), "task-001");
        assert_eq!(serde_json::to_string(&parsed).unwrap(), r#""task-001""#);
    }

    #[test]
    fn task_handoff_round_trip_and_n_minus_1_defaults() {
        let minimal_spec = r#"{
            "task_id": "task-1",
            "goal": "Implement contract",
            "budget": {
                "max_usd_micros": 1000000,
                "max_tokens": 50000,
                "max_wall_time_ms": 60000,
                "max_steps": 16
            },
            "locality": "migratable",
            "lease_scope": "LocalSingleNode",
            "future_v1_field": true
        }"#;
        let spec: TaskSpec = serde_json::from_str(minimal_spec).expect("N-1 task spec");
        assert_eq!(spec.parent_task_id, None);
        assert!(spec.acceptance_criteria.is_empty());
        assert!(spec.constraints.is_empty());

        let handoff = HandoffEnvelope {
            task_id: spec.task_id.clone(),
            from_cycle: 1,
            to_cycle: 2,
            confirmed_progress: vec!["Step 1 green".into()],
            open_requirements: vec!["Step 2".into()],
            artifact_refs: vec!["artifact://step1".into()],
            compaction: CompactionSummary {
                original_tokens: 40_000,
                compacted_tokens: 6_500,
                preserved_requirements_count: 5,
                dropped_noise_notes: vec!["dropped verbose logs".into()],
            },
            fencing_epoch: FencingEpoch::new(3),
        };
        let encoded = serde_json::to_string(&handoff).unwrap();
        let decoded: HandoffEnvelope = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, handoff);
        assert!(decoded.validate().is_ok());
        let mut bad_cycle = handoff;
        bad_cycle.from_cycle = 3;
        bad_cycle.to_cycle = 2;
        assert_eq!(
            bad_cycle.validate(),
            Err(HandoffEnvelopeError::InvalidCycleOrder)
        );
    }

    #[test]
    fn wire_names_for_actor_role_task_state_and_verifier_outcome() {
        assert_eq!(
            serde_json::to_string(&ActorRole::Verifier).unwrap(),
            r#""verifier""#
        );
        assert_eq!(
            serde_json::to_string(&TaskState::PausedOnSleep).unwrap(),
            r#""paused_on_sleep""#
        );
        assert_eq!(
            serde_json::to_string(&TaskState::PausedByGovernor).unwrap(),
            r#""paused_by_governor""#
        );
        assert_eq!(
            serde_json::to_string(&VerifierOutcome::Escalate).unwrap(),
            r#""escalate""#
        );
    }
}
