//! Sanitized policy outcome codes, audit events, repeat grouping, and client alert formatting.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Instant;

use guanxi_contract::vault_ipc::contains_bank_card_input;
use serde::{Deserialize, Serialize};

/// Maximum length for sanitized identifier labels emitted into audit events (matches bundle
/// metadata limit `MAX_META_ID_LEN = 128`).
const MAX_AUDIT_ACTION_LEN: usize = 128;
/// Default cap on distinct grouped fault entries kept by [`InMemoryAuditSink`].
pub const DEFAULT_MAX_AUDIT_GROUPS: usize = 1_024;

/// Stable high-level authorization outcome codes (`#80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOutcomeCode {
    /// Cedar returned `Allow` with zero diagnostic errors, fresh policy, and unchanged generation.
    Allow,
    /// Cedar returned `Deny` with empty `reason()` and zero diagnostic errors.
    ImplicitDeny,
    /// Cedar returned `Deny` with at least one deciding forbid rule and zero diagnostic errors.
    ExplicitForbid,
    /// Evaluation, schema/fact check, freshness, generation, revocation, or deadline failed.
    EvaluationFault,
}

impl PolicyOutcomeCode {
    /// Returns the stable wire-safe string code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::ImplicitDeny => "ImplicitDeny",
            Self::ExplicitForbid => "ExplicitForbid",
            Self::EvaluationFault => "EvaluationFault",
        }
    }
}

/// Closed, sanitized error classification enum for [`PolicyAuditEvent`].
///
/// Raw Cedar diagnostic text is never stored or returned to clients so secret attributes or
/// untrusted strings cannot leak into logs, responses, or warning cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyErrorClass {
    MissingAttribute,
    MissingEntity,
    IntegerOverflow,
    TypeError,
    ExtensionError,
    EngineEvaluationError,
    MissingRequiredFact,
    InvalidRequest,
    NoActivePolicy,
    PolicyExpired,
    ScopeNotCovered,
    RevokedScope,
    FreshnessUnconfirmed,
    StaleGeneration,
    TimeoutOrLateResult,
    ReconciliationRequired,
    InternalLockError,
}

impl PolicyErrorClass {
    /// Returns the stable snake_case identifier for this error class.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingAttribute => "missing_attribute",
            Self::MissingEntity => "missing_entity",
            Self::IntegerOverflow => "integer_overflow",
            Self::TypeError => "type_error",
            Self::ExtensionError => "extension_error",
            Self::EngineEvaluationError => "engine_evaluation_error",
            Self::MissingRequiredFact => "missing_required_fact",
            Self::InvalidRequest => "invalid_request",
            Self::NoActivePolicy => "no_active_policy",
            Self::PolicyExpired => "policy_expired",
            Self::ScopeNotCovered => "scope_not_covered",
            Self::RevokedScope => "revoked_scope",
            Self::FreshnessUnconfirmed => "freshness_unconfirmed",
            Self::StaleGeneration => "stale_generation",
            Self::TimeoutOrLateResult => "timeout_or_late_result",
            Self::ReconciliationRequired => "reconciliation_required",
            Self::InternalLockError => "internal_lock_error",
        }
    }

    /// Classifies the inner Cedar evaluation error message (after stripping the
    /// `error occurred while evaluating policy` envelope and quoted/backticked identifiers) into
    /// a closed enum without retaining raw text.
    pub(crate) fn from_cedar_inner_error_display(inner_msg: &str) -> Self {
        let skeleton = strip_quoted_and_backticked_lower(inner_msg);
        if skeleton.starts_with("integer overflow") {
            Self::IntegerOverflow
        } else if skeleton.starts_with("entity does not exist")
            || skeleton.starts_with("unspecified entity")
        {
            Self::MissingEntity
        } else if skeleton.contains("does not have the attribute")
            || skeleton.contains("does not have the required attribute")
            || skeleton.starts_with("record does not have")
            || (skeleton.starts_with("attribute") && skeleton.contains("not found"))
        {
            Self::MissingAttribute
        } else if skeleton.starts_with("type error")
            || skeleton.starts_with("unexpected type")
            || skeleton.contains("type error:")
        {
            Self::TypeError
        } else if skeleton.starts_with("extension function")
            || skeleton.starts_with("error while calling")
            || skeleton.starts_with("error while evaluating")
        {
            Self::ExtensionError
        } else {
            Self::EngineEvaluationError
        }
    }
}

/// Extracts a known faulting policy ID and classifies the stripped inner Cedar diagnostic message.
///
/// Prevents policy IDs (e.g. `forbid_email_overflow_limit`), entity IDs, or attribute names from
/// poisoning error classification and avoids attributing errors to unrelated `reason()` policies.
pub(crate) fn classify_cedar_error_display(
    display: &str,
    known_policy_ids: &BTreeSet<String>,
) -> (Option<String>, PolicyErrorClass) {
    let (policy_id, inner) = extract_cedar_error_parts(display, known_policy_ids);
    (
        policy_id,
        PolicyErrorClass::from_cedar_inner_error_display(inner),
    )
}

pub(crate) fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn extract_cedar_error_parts<'a>(
    display: &'a str,
    known_policy_ids: &BTreeSet<String>,
) -> (Option<String>, &'a str) {
    let Some(rest) = display
        .strip_prefix("error occurred while evaluating policy `")
        .or_else(|| display.strip_prefix("error while evaluating policy `"))
    else {
        return (None, display);
    };
    let mut best: Option<(&String, &'a str)> = None;
    for known_id in known_policy_ids {
        if let Some(after_id) = rest.strip_prefix(known_id.as_str()) {
            if let Some(inner) = after_id.strip_prefix("`: ") {
                if best.is_none_or(|(prev, _)| known_id.len() > prev.len()) {
                    best = Some((known_id, inner));
                }
            }
        }
    }
    if let Some((id, inner)) = best {
        return (Some(id.clone()), inner);
    }
    if let Some(end) = rest.find("`: ") {
        return (None, &rest[end + 3..]);
    }
    (None, rest)
}

/// Removes backtick- and double-quote-delimited spans (handling `\"` escapes) and collapses ASCII
/// whitespace into single lowercase tokens so untrusted identifiers never skew error matching.
fn strip_quoted_and_backticked_lower(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut in_backtick = false;
    let mut in_double_quote = false;
    let mut escaped = false;
    let mut last_was_space = true;

    for ch in msg.chars() {
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double_quote = false;
            }
            continue;
        }
        if in_backtick {
            if ch == '`' {
                in_backtick = false;
            }
            continue;
        }
        if ch == '"' {
            in_double_quote = true;
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }
        if ch == '`' {
            in_backtick = true;
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_was_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Sanitized audit event emitted when policy authorization fails or cannot be proven safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAuditEvent {
    pub event_id: u64,
    pub bundle_version: String,
    pub policy_id: Option<String>,
    pub error_class: PolicyErrorClass,
    pub action_type: String,
    /// Monotonic duration (microseconds) from evaluation start to response/alert enqueue.
    /// Strictly excludes any human wait time.
    pub duration_us: u64,
    /// Number of times this `(bundle_version, policy_id, error_class, action_type, scope)`
    /// group has been observed (`>= 1`).
    pub repeat_count: u64,
    /// Scope associated with the evaluated action (empty when none was provided).
    pub scope: String,
    /// Generation active when the fault was detected (`None` if no generation was loaded).
    pub generation: Option<u64>,
    /// Preserves secondary reason when Cedar returned `Deny` alongside diagnostic error(s).
    pub secondary_reason: Option<String>,
    /// Monotonic elapsed microseconds until the event was enqueued into the audit sink.
    pub warning_queued_us: u64,
}

/// Input submitted to [`AuditSink::record_fault`] before repeat grouping assigns `event_id`
/// and `repeat_count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultRecordInput {
    pub bundle_version: String,
    pub policy_id: Option<String>,
    pub error_class: PolicyErrorClass,
    pub action_type: String,
    pub scope: String,
    pub generation: Option<u64>,
    pub duration_us: u64,
    pub secondary_reason: Option<String>,
    pub warning_queued_us: u64,
    /// Optional monotonic start instant used by sinks to stamp exact post-enqueue
    /// `warning_queued_us` on both stored and returned events.
    pub started: Option<Instant>,
}

/// Audit sink boundary consumed by [`super::CedarAuthorizer`].
///
/// Implementations must group repeated identical faults preserving `repeat_count` and must never
/// leak secrets or panic on poison/capacity pressure.
pub trait AuditSink: Send + Sync {
    /// Records a sanitized policy fault and returns the grouped [`PolicyAuditEvent`] carrying
    /// the stable `event_id` and updated `repeat_count`.
    fn record_fault(&self, input: FaultRecordInput) -> PolicyAuditEvent;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AuditGroupKey {
    bundle_version: String,
    policy_id: Option<String>,
    error_class: PolicyErrorClass,
    action_type: String,
    scope: String,
    secondary_reason: Option<String>,
}

struct InMemoryAuditState {
    next_event_id: u64,
    groups: BTreeMap<AuditGroupKey, PolicyAuditEvent>,
    evicted_events: u64,
}

/// Thread-safe, bounded in-memory [`AuditSink`] that groups repeated faults by
/// `(bundle_version, policy_id, error_class, action_type, scope, secondary_reason)`.
pub struct InMemoryAuditSink {
    max_groups: usize,
    state: Mutex<InMemoryAuditState>,
}

impl InMemoryAuditSink {
    /// Creates an [`InMemoryAuditSink`] starting event IDs at `1`.
    pub fn new(max_groups: usize) -> Self {
        Self::with_start_id(1, max_groups)
    }

    /// Creates an [`InMemoryAuditSink`] starting event IDs at `start_event_id`.
    pub fn with_start_id(start_event_id: u64, max_groups: usize) -> Self {
        Self {
            max_groups: max_groups.max(1),
            state: Mutex::new(InMemoryAuditState {
                next_event_id: start_event_id.max(1),
                groups: BTreeMap::new(),
                evicted_events: 0,
            }),
        }
    }

    /// Returns a deterministic snapshot of all grouped audit events sorted by `event_id`.
    pub fn events(&self) -> Vec<PolicyAuditEvent> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        let mut out: Vec<PolicyAuditEvent> = guard.groups.values().cloned().collect();
        out.sort_by_key(|ev| ev.event_id);
        out
    }

    /// Returns the total count of fault occurrences across active groups (sum of `repeat_count`).
    pub fn total_occurrences(&self) -> u64 {
        let Ok(guard) = self.state.lock() else {
            return 0;
        };
        guard
            .groups
            .values()
            .fold(0u64, |acc, ev| acc.saturating_add(ev.repeat_count))
    }

    /// Returns how many older groups were evicted due to `max_groups`.
    pub fn evicted_events(&self) -> u64 {
        let Ok(guard) = self.state.lock() else {
            return 0;
        };
        guard.evicted_events
    }
}

impl Default for InMemoryAuditSink {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_AUDIT_GROUPS)
    }
}

impl AuditSink for InMemoryAuditSink {
    fn record_fault(&self, input: FaultRecordInput) -> PolicyAuditEvent {
        let safe_bundle = sanitize_audit_label(&input.bundle_version, "unknown");
        let safe_policy = input
            .policy_id
            .as_deref()
            .map(|p| sanitize_audit_label(p, "redacted_policy"));
        let safe_action = sanitize_audit_label(&input.action_type, "unknown_action");
        let safe_scope = if input.scope.is_empty() {
            String::new()
        } else {
            sanitize_audit_label(&input.scope, "redacted_scope")
        };
        let safe_secondary = input
            .secondary_reason
            .as_deref()
            .map(|r| sanitize_secondary_reason(r).to_owned());

        let key = AuditGroupKey {
            bundle_version: safe_bundle.clone(),
            policy_id: safe_policy.clone(),
            error_class: input.error_class,
            action_type: safe_action.clone(),
            scope: safe_scope.clone(),
            secondary_reason: safe_secondary.clone(),
        };

        let Ok(mut guard) = self.state.lock() else {
            let queued_us = input
                .started
                .map_or(input.warning_queued_us, elapsed_us)
                .max(input.duration_us);
            return PolicyAuditEvent {
                event_id: 0,
                bundle_version: safe_bundle,
                policy_id: safe_policy,
                error_class: input.error_class,
                action_type: safe_action,
                duration_us: input.duration_us,
                repeat_count: 1,
                scope: safe_scope,
                generation: input.generation,
                secondary_reason: safe_secondary,
                warning_queued_us: queued_us,
            };
        };

        if let Some(existing) = guard.groups.get_mut(&key) {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.duration_us = input.duration_us;
            existing.generation = input.generation;
            existing.warning_queued_us = input
                .started
                .map_or(input.warning_queued_us, elapsed_us)
                .max(input.duration_us);
            #[cfg(test)]
            super::reaction::warned(super::reaction::Warning::Update);
            return existing.clone();
        }

        if guard.groups.len() >= self.max_groups {
            if let Some(oldest_key) = guard
                .groups
                .iter()
                .min_by_key(|(_, ev)| ev.event_id)
                .map(|(k, _)| k.clone())
            {
                if guard.groups.remove(&oldest_key).is_some() {
                    guard.evicted_events = guard.evicted_events.saturating_add(1);
                }
            }
        }

        let event_id = guard.next_event_id;
        guard.next_event_id = guard.next_event_id.saturating_add(1);
        let mut event = PolicyAuditEvent {
            event_id,
            bundle_version: safe_bundle,
            policy_id: safe_policy,
            error_class: input.error_class,
            action_type: safe_action,
            duration_us: input.duration_us,
            repeat_count: 1,
            scope: safe_scope,
            generation: input.generation,
            secondary_reason: safe_secondary,
            warning_queued_us: input.warning_queued_us,
        };
        guard.groups.insert(key.clone(), event.clone());
        #[cfg(test)]
        super::reaction::warned(super::reaction::Warning::Insert);
        let queued_us = input
            .started
            .map_or(input.warning_queued_us, elapsed_us)
            .max(input.duration_us);
        event.warning_queued_us = queued_us;
        if let Some(stored) = guard.groups.get_mut(&key) {
            stored.warning_queued_us = queued_us;
        }
        event
    }
}

/// Sanitizes an identifier before placing it into audit metadata or client-visible errors.
///
/// Only `[A-Za-z0-9._:-]` strings up to [`MAX_AUDIT_ACTION_LEN`] bytes that do not look like
/// bank card inputs are retained; anything else is mapped to `fallback`.
pub(crate) fn sanitize_audit_label(raw: &str, fallback: &'static str) -> String {
    if raw.is_empty() || raw.len() > MAX_AUDIT_ACTION_LEN {
        return fallback.to_owned();
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return fallback.to_owned();
    }
    if contains_bank_card_input(raw) {
        return fallback.to_owned();
    }
    raw.to_owned()
}

fn sanitize_secondary_reason(raw: &str) -> &'static str {
    match raw {
        "implicit_deny" => "implicit_deny",
        "explicit_forbid" => "explicit_forbid",
        "cedar_allow_suppressed_by_error" => "cedar_allow_suppressed_by_error",
        _ => "redacted_reason",
    }
}

/// Produces a sanitized Russian client notification matching the `#80` contract.
///
/// Never interpolates raw request arguments, paths, entity attributes, or Cedar error strings.
pub fn format_client_message(
    code: PolicyOutcomeCode,
    error_class: Option<PolicyErrorClass>,
    action_type: &str,
    event_id: Option<u64>,
) -> String {
    match code {
        PolicyOutcomeCode::Allow => "Действие разрешено проверкой политики.".to_owned(),
        PolicyOutcomeCode::ImplicitDeny => {
            "Действие остановлено. Для него нет разрешающего правила.".to_owned()
        }
        PolicyOutcomeCode::ExplicitForbid => {
            "Действие остановлено явным запретом политики.".to_owned()
        }
        PolicyOutcomeCode::EvaluationFault => {
            let subject = action_subject_ru(action_type);
            let reason = match error_class {
                Some(PolicyErrorClass::ReconciliationRequired) => {
                    "Возможный внешний эффект требует сверки исхода перед повтором."
                }
                Some(PolicyErrorClass::RevokedScope) => {
                    "Полномочия или набор правил были отозваны."
                }
                Some(PolicyErrorClass::PolicyExpired) => {
                    "Срок действия активного набора правил истёк."
                }
                Some(PolicyErrorClass::NoActivePolicy) => {
                    "Нет подтверждённого активного набора правил."
                }
                Some(PolicyErrorClass::FreshnessUnconfirmed) => {
                    "Не удалось подтвердить актуальность правил и отзывов."
                }
                Some(PolicyErrorClass::StaleGeneration) => {
                    "Состояние правил изменилось во время проверки. Требуется повторная проверка."
                }
                Some(PolicyErrorClass::TimeoutOrLateResult) => {
                    "Ответ проверки поступил слишком поздно и был отброшен."
                }
                Some(PolicyErrorClass::MissingRequiredFact) => {
                    "Не хватает обязательных данных для безопасной проверки."
                }
                Some(PolicyErrorClass::ScopeNotCovered) => {
                    "Выбранная область действия не покрыта активной политикой."
                }
                _ => "Не удалось проверить правило назначения.",
            };
            match event_id {
                Some(id) => format!("{subject} остановлена. {reason} Событие {id}."),
                None => format!("{subject} остановлена. {reason}"),
            }
        }
    }
}

fn action_subject_ru(action_type: &str) -> &'static str {
    let lower = action_type.to_ascii_lowercase();
    if lower.contains("send") || lower.contains("egress") || lower.contains("email") {
        "Отправка"
    } else if lower.contains("write") || lower.contains("edit") || lower.contains("delete") {
        "Операция записи"
    } else {
        "Операция"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_cedar_error_parts_prefers_longest_known_policy_id() {
        let known: BTreeSet<String> = ["p1".to_owned(), "p1`: nested".to_owned()]
            .into_iter()
            .collect();
        let display = "error occurred while evaluating policy `p1`: nested`: entity does not exist";
        let (pid, inner) = extract_cedar_error_parts(display, &known);
        assert_eq!(pid.as_deref(), Some("p1`: nested"));
        assert_eq!(inner, "entity does not exist");
        assert_eq!(
            PolicyErrorClass::from_cedar_inner_error_display(inner),
            PolicyErrorClass::MissingEntity
        );
    }

    #[test]
    fn sanitize_audit_label_accepts_up_to_128_bytes() {
        let id_128 = "a".repeat(128);
        let id_129 = "a".repeat(129);
        assert_eq!(sanitize_audit_label(&id_128, "fallback"), id_128);
        assert_eq!(sanitize_audit_label(&id_129, "fallback"), "fallback");
    }
}
