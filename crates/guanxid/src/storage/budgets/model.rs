//! Trusted input validation, account normalization, time windows, and material fingerprints
//! for local budget accounting (`#105` stage 1).

use guanxi_contract::policy::BudgetEnvelope;
use guanxi_contract::{is_clean_identifier, is_lower_sha256_hex, MAX_SAFE_JS_INT};
use sha2::{Digest, Sha256};

use crate::storage::StorageError;

/// Maximum number of grant records accepted in one trusted ancestor chain.
pub const MAX_BUDGET_CHAIN_DEPTH: usize = 32;
pub(crate) const MAX_BUDGET_ACCOUNTS: usize = MAX_BUDGET_CHAIN_DEPTH + 2;
const MAX_ID_LEN: usize = 256;
const MAX_POLICY_LEN: usize = 512;
const FINGERPRINT_DOMAIN: &str = "guanxi.budget.reservation.v1";

/// Integer-exact budget dimensions. Microdollars, tokens, and steps are cumulative counters;
/// `wall_time_ms` is a wall-clock period checked against fixed ancestor deadlines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetUsage {
    pub usd_micros: u64,
    pub tokens: u64,
    pub wall_time_ms: u64,
    pub steps: u64,
}

impl BudgetUsage {
    /// Converts a contract [`BudgetEnvelope`] into validated integer dimensions.
    pub fn from_envelope(envelope: &BudgetEnvelope) -> Result<Self, StorageError> {
        if envelope.max_usd_micros > MAX_SAFE_JS_INT
            || envelope.max_tokens > MAX_SAFE_JS_INT
            || envelope.max_wall_time_ms > MAX_SAFE_JS_INT
        {
            return Err(invalid("budget dimension exceeds MAX_SAFE_JS_INT"));
        }
        Ok(Self {
            usd_micros: envelope.max_usd_micros,
            tokens: envelope.max_tokens,
            wall_time_ms: envelope.max_wall_time_ms,
            steps: u64::from(envelope.max_steps),
        })
    }

    pub(crate) fn validate(self) -> Result<Self, StorageError> {
        if self.usd_micros > MAX_SAFE_JS_INT
            || self.tokens > MAX_SAFE_JS_INT
            || self.wall_time_ms > MAX_SAFE_JS_INT
            || self.steps > MAX_SAFE_JS_INT
        {
            return Err(invalid("budget usage exceeds MAX_SAFE_JS_INT"));
        }
        Ok(self)
    }

    pub(crate) fn fits_within(self, limit: Self) -> bool {
        self.usd_micros <= limit.usd_micros
            && self.tokens <= limit.tokens
            && self.wall_time_ms <= limit.wall_time_ms
            && self.steps <= limit.steps
    }

    pub(crate) fn conservative_max(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.max(other.usd_micros),
            tokens: self.tokens.max(other.tokens),
            wall_time_ms: self.wall_time_ms.max(other.wall_time_ms),
            steps: self.steps.max(other.steps),
        }
    }

    pub(crate) fn cumulative_delta_to(self, target: Self) -> Self {
        Self {
            usd_micros: target.usd_micros.saturating_sub(self.usd_micros),
            tokens: target.tokens.saturating_sub(self.tokens),
            wall_time_ms: 0,
            steps: target.steps.saturating_sub(self.steps),
        }
    }

    pub(crate) fn has_cumulative(self) -> bool {
        self.usd_micros > 0 || self.tokens > 0 || self.steps > 0
    }
}

/// Checks `spent + active_reserved + request_max <= limit` for cumulative dimensions
/// (`usd_micros`, `tokens`, `steps`). Wall time is checked separately against fixed deadlines.
pub(crate) fn cumulative_fits(
    spent: BudgetUsage,
    reserved: BudgetUsage,
    request_max: BudgetUsage,
    limit: BudgetUsage,
) -> Result<bool, StorageError> {
    let usd = spent
        .usd_micros
        .checked_add(reserved.usd_micros)
        .and_then(|v| v.checked_add(request_max.usd_micros))
        .ok_or_else(|| invalid("usd cumulative overflow"))?;
    let tokens = spent
        .tokens
        .checked_add(reserved.tokens)
        .and_then(|v| v.checked_add(request_max.tokens))
        .ok_or_else(|| invalid("tokens cumulative overflow"))?;
    let steps = spent
        .steps
        .checked_add(reserved.steps)
        .and_then(|v| v.checked_add(request_max.steps))
        .ok_or_else(|| invalid("steps cumulative overflow"))?;
    Ok(usd <= limit.usd_micros && tokens <= limit.tokens && steps <= limit.steps)
}

/// Trusted fixed budget limit for one grant in the admitted ancestor chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedGrant {
    pub grant_id: String,
    pub grant_version: u64,
    pub limit: BudgetEnvelope,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
}

/// Trusted fixed budget limit for the shared source funding the action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedSource {
    pub source_id: String,
    pub limit: BudgetEnvelope,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
}

/// Trusted current `DomainTrustBinding` limit snapshot supplied by the inner kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedBinding {
    pub binding_id: String,
    pub binding_version: u64,
    pub limit: BudgetEnvelope,
    pub verified_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub revoked: bool,
}

/// Trusted actor binding from `#104` admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedActorBinding {
    pub owner_user_id: String,
    pub profile_id: String,
    pub task_id: String,
    pub session_id: String,
    pub executor_id: String,
    pub executor_version: String,
    pub artifact_sha256: String,
}

/// Trusted admitted grant/action identity from `#104` admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAdmittedAction {
    pub grant_id: String,
    pub grant_version: u64,
    pub action_id: String,
    pub action_sha256: String,
    pub target_digest: String,
    pub policy: String,
    pub chain_sha256: [u8; 32],
    pub actor: TrustedActorBinding,
}

/// Trusted tariff identity and justified upper price bound for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedTariff {
    pub tariff_id: String,
    pub tariff_version: u64,
    pub max_price: BudgetEnvelope,
}

/// Pre-verified local budget context supplied to one reservation attempt or send transition.
///
/// This is an internal trusted Rust boundary, not an RPC DTO. The inner kernel must obtain it
/// from `#102`/`#104`/`#106` before calling [`super::reserve_budget`] or
/// [`super::mark_possible_send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedBudgetContext {
    pub owner_id: String,
    pub profile_id: String,
    pub authority_revision: u64,
    pub method: String,
    pub operation_key: String,
    pub params_schema_version: u32,
    pub canonical_payload_sha256: String,
    pub action: TrustedAdmittedAction,
    pub source: TrustedSource,
    pub grants: Vec<TrustedGrant>,
    pub binding: Option<TrustedBinding>,
    pub tariff: TrustedTariff,
    pub revoked: bool,
}

/// Request to reserve all applicable limits for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveBudgetRequest {
    pub context: TrustedBudgetContext,
    pub now_ms: u64,
}

/// Request to persist the send-attempt marker after re-validating fresh trusted context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkPossibleSendRequest {
    pub context: TrustedBudgetContext,
    pub now_ms: u64,
}

/// Scoped operation lookup (`owner_id`, `profile_id`, `method`, `operation_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationLookup {
    pub owner_id: String,
    pub profile_id: String,
    pub method: String,
    pub operation_key: String,
}

/// Request to record a confirmed recipient result or reconciliation outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmUsageRequest {
    pub owner_id: String,
    pub profile_id: String,
    pub method: String,
    pub operation_key: String,
    pub confirmation_id: String,
    pub actual: BudgetUsage,
    pub now_ms: u64,
}

/// Evidence accepted for closing a reservation without charging it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelProof {
    /// The transport proves no external byte was sent before the possible-send marker.
    BeforeSend,
    /// External reconciliation proves the recipient applied no effect.
    ReconciledNoEffect { evidence_id: String },
}

/// Request to release a reservation using confirmed absence of effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelReservationRequest {
    pub owner_id: String,
    pub profile_id: String,
    pub method: String,
    pub operation_key: String,
    pub proof: CancelProof,
    pub now_ms: u64,
}

/// Persisted state of one budget reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    Reserved,
    PossibleSend,
    Settled,
    Cancelled,
    Disputed,
}

impl ReservationState {
    pub(crate) const fn as_db_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::PossibleSend => "possible_send",
            Self::Settled => "settled",
            Self::Cancelled => "cancelled",
            Self::Disputed => "disputed",
        }
    }

    pub(crate) fn parse_db(raw: &str) -> Result<Self, StorageError> {
        match raw {
            "reserved" => Ok(Self::Reserved),
            "possible_send" => Ok(Self::PossibleSend),
            "settled" => Ok(Self::Settled),
            "cancelled" => Ok(Self::Cancelled),
            "disputed" => Ok(Self::Disputed),
            _ => Err(invalid("unknown persisted reservation state")),
        }
    }
}

/// Reason why affected accounts were persistently locked in a disputed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisputeReason {
    Overrun,
    ConflictingConfirmation,
    ConfirmationBeforeSendMarker,
    ConfirmationAfterRelease,
    ConflictingCancellation,
    ArithmeticOverflow,
}

impl DisputeReason {
    pub(crate) const fn as_db_str(self) -> &'static str {
        match self {
            Self::Overrun => "overrun",
            Self::ConflictingConfirmation => "conflicting_confirmation",
            Self::ConfirmationBeforeSendMarker => "confirmation_before_send_marker",
            Self::ConfirmationAfterRelease => "confirmation_after_release",
            Self::ConflictingCancellation => "conflicting_cancellation",
            Self::ArithmeticOverflow => "arithmetic_overflow",
        }
    }

    pub(crate) fn parse_db(raw: &str) -> Result<Self, StorageError> {
        match raw {
            "overrun" => Ok(Self::Overrun),
            "conflicting_confirmation" => Ok(Self::ConflictingConfirmation),
            "confirmation_before_send_marker" => Ok(Self::ConfirmationBeforeSendMarker),
            "confirmation_after_release" => Ok(Self::ConfirmationAfterRelease),
            "conflicting_cancellation" => Ok(Self::ConflictingCancellation),
            "arithmetic_overflow" => Ok(Self::ArithmeticOverflow),
            _ => Err(invalid("unknown persisted dispute reason")),
        }
    }
}

/// Persisted reservation status returned by replay, settlement, cancellation, and reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationStatus {
    pub state: ReservationState,
    pub actual: Option<BudgetUsage>,
    pub dispute: Option<DisputeReason>,
}

/// Read-only coverage view of a still-active reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetCoverage {
    pub state: ReservationState,
    pub binding_usage_excluding_self: Option<BudgetUsage>,
    pub binding_deadline_ms: Option<u64>,
}

/// Outcome of a reservation attempt. `Replay` never creates a new reserve or send permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveOutcome {
    Reserved(ReservationStatus),
    Replay(ReservationStatus),
}

/// Reason why a possible-send transition was refused without writing a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendDenyReason {
    Revoked,
    Expired,
    NotReserved,
    AccountLocked,
    LimitExceeded,
}

/// Outcome of a possible-send transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    Marked,
    AlreadyMarked,
    Denied(SendDenyReason),
}

/// Outcome of confirmed cost recording or reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmOutcome {
    Settled(ReservationStatus),
    AlreadySettled(ReservationStatus),
    Disputed(ReservationStatus),
}

/// Outcome of releasing a reservation with proof of no effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
    Released(ReservationStatus),
    AlreadyReleased(ReservationStatus),
    HeldUnknown(ReservationStatus),
    Disputed(ReservationStatus),
}

/// Account namespace inside one profile database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccountKind {
    Source,
    Grant,
    Binding,
}

impl AccountKind {
    pub(crate) const fn as_db_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Grant => "grant",
            Self::Binding => "binding",
        }
    }

    pub(crate) fn parse_db(raw: &str) -> Result<Self, StorageError> {
        match raw {
            "source" => Ok(Self::Source),
            "grant" => Ok(Self::Grant),
            "binding" => Ok(Self::Binding),
            _ => Err(invalid("unknown persisted account kind")),
        }
    }
}

/// Stable account reference used by read helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAccountRef {
    pub kind: AccountKind,
    pub account_id: String,
}

/// Ledger view of one account within the current transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAccountBalance {
    pub limit: BudgetUsage,
    pub spent: BudgetUsage,
    pub reserved: BudgetUsage,
    pub available_usd_micros: u64,
    pub available_tokens: u64,
    pub available_steps: u64,
    pub wall_deadline_ms: u64,
    pub locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedAccount {
    pub kind: AccountKind,
    pub account_id: String,
    pub limit: BudgetUsage,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedContext {
    pub accounts: Vec<NormalizedAccount>,
    pub max_price: BudgetUsage,
    pub material_digest: String,
}

pub(crate) enum WindowCheck {
    Fits,
    BeforeStart,
    Expired,
}

pub(crate) fn invalid(reason: &str) -> StorageError {
    StorageError::TransactionFailed(format!("budget invariant: {reason}"))
}

pub(crate) fn validate_profile_id(profile_id: &str) -> Result<(), StorageError> {
    if !is_clean_identifier(profile_id, MAX_ID_LEN) {
        return Err(invalid("profile_id must be a clean bounded identifier"));
    }
    Ok(())
}

pub(crate) fn validate_scope(
    owner_id: &str,
    profile_id: &str,
    method: &str,
    operation_key: &str,
) -> Result<(), StorageError> {
    if !is_clean_identifier(owner_id, MAX_ID_LEN)
        || !is_clean_identifier(method, MAX_ID_LEN)
        || !is_clean_identifier(operation_key, MAX_ID_LEN)
    {
        return Err(invalid(
            "operation scope identifiers must be clean and bounded",
        ));
    }
    validate_profile_id(profile_id)
}

pub(crate) fn validate_evidence_id(evidence_id: &str) -> Result<(), StorageError> {
    if !is_clean_identifier(evidence_id, MAX_ID_LEN) {
        return Err(invalid("evidence_id must be a clean bounded identifier"));
    }
    Ok(())
}

pub(crate) fn validate_account_id(account_id: &str) -> Result<(), StorageError> {
    if !is_clean_identifier(account_id, MAX_ID_LEN) {
        return Err(invalid("account_id must be a clean bounded identifier"));
    }
    Ok(())
}

pub(crate) fn validate_now(now_ms: u64) -> Result<u64, StorageError> {
    if now_ms > MAX_SAFE_JS_INT {
        return Err(invalid("now_ms exceeds MAX_SAFE_JS_INT"));
    }
    Ok(now_ms)
}

fn validate_version(version: u64, field: &str) -> Result<(), StorageError> {
    if version > MAX_SAFE_JS_INT {
        return Err(invalid(&format!("{field} exceeds MAX_SAFE_JS_INT")));
    }
    Ok(())
}

fn validate_time_window(
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> Result<(), StorageError> {
    if started_at_ms > MAX_SAFE_JS_INT {
        return Err(invalid("started_at_ms exceeds MAX_SAFE_JS_INT"));
    }
    if let Some(expires) = expires_at_ms {
        if expires > MAX_SAFE_JS_INT {
            return Err(invalid("expires_at_ms exceeds MAX_SAFE_JS_INT"));
        }
        if expires <= started_at_ms {
            return Err(invalid("expires_at_ms must be greater than started_at_ms"));
        }
    }
    Ok(())
}

pub(crate) fn effective_deadline(
    limit: BudgetUsage,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> Result<u64, StorageError> {
    let wall_deadline = started_at_ms
        .checked_add(limit.wall_time_ms)
        .ok_or_else(|| invalid("wall-time deadline overflow"))?;
    let deadline = match expires_at_ms {
        Some(expires) => wall_deadline.min(expires),
        None => wall_deadline,
    };
    if deadline > MAX_SAFE_JS_INT {
        return Err(invalid("wall-time deadline exceeds MAX_SAFE_JS_INT"));
    }
    Ok(deadline)
}

/// Validates that an operation starting at `now_ms` with the requested maximum wall time fits
/// inside the fixed wall-time/expiry window of an account.
pub(crate) fn check_operation_window(
    limit: BudgetUsage,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
    now_ms: u64,
    operation_wall_time_ms: u64,
) -> Result<WindowCheck, StorageError> {
    if now_ms > MAX_SAFE_JS_INT || operation_wall_time_ms > MAX_SAFE_JS_INT {
        return Err(invalid("time value exceeds MAX_SAFE_JS_INT"));
    }
    let operation_end = now_ms
        .checked_add(operation_wall_time_ms)
        .ok_or_else(|| invalid("operation wall-time overflow"))?;
    if operation_end > MAX_SAFE_JS_INT {
        return Err(invalid("operation wall-time end exceeds MAX_SAFE_JS_INT"));
    }
    if now_ms < started_at_ms {
        return Ok(WindowCheck::BeforeStart);
    }
    let deadline = effective_deadline(limit, started_at_ms, expires_at_ms)?;
    if now_ms >= deadline || operation_end > deadline {
        return Ok(WindowCheck::Expired);
    }
    Ok(WindowCheck::Fits)
}

pub(crate) fn normalize_context(
    context: &TrustedBudgetContext,
) -> Result<NormalizedContext, StorageError> {
    validate_scope(
        &context.owner_id,
        &context.profile_id,
        &context.method,
        &context.operation_key,
    )?;
    validate_version(context.authority_revision, "authority_revision")?;
    if !is_lower_sha256_hex(&context.canonical_payload_sha256) {
        return Err(invalid(
            "canonical_payload_sha256 must be lowercase SHA-256",
        ));
    }
    validate_action_and_actor(context)?;
    validate_tariff(&context.tariff)?;

    if !is_clean_identifier(&context.source.source_id, MAX_ID_LEN) {
        return Err(invalid("source_id must be a clean bounded identifier"));
    }
    let source_limit = BudgetUsage::from_envelope(&context.source.limit)?;
    validate_time_window(context.source.started_at_ms, context.source.expires_at_ms)?;
    let source = NormalizedAccount {
        kind: AccountKind::Source,
        account_id: context.source.source_id.clone(),
        limit: source_limit,
        started_at_ms: context.source.started_at_ms,
        expires_at_ms: context.source.expires_at_ms,
    };

    let grants = normalize_grants(context, &source)?;
    let binding = normalize_binding(context)?;

    let max_price = BudgetUsage::from_envelope(&context.tariff.max_price)?;
    let material_digest = fingerprint(context, &source, &grants.raw, binding.as_ref())?;

    let binding_count = if binding.is_some() { 1 } else { 0 };
    let mut accounts = Vec::with_capacity(1 + grants.effective.len() + binding_count);
    accounts.push(source);
    accounts.extend(grants.effective);
    if let Some(binding) = binding {
        accounts.push(binding);
    }
    if accounts.len() > MAX_BUDGET_ACCOUNTS {
        return Err(invalid("too many budget accounts in request"));
    }

    Ok(NormalizedContext {
        accounts,
        max_price,
        material_digest,
    })
}

fn validate_action_and_actor(context: &TrustedBudgetContext) -> Result<(), StorageError> {
    let action = &context.action;
    if !is_clean_identifier(&action.grant_id, MAX_ID_LEN)
        || !is_clean_identifier(&action.action_id, MAX_ID_LEN)
        || !is_clean_identifier(&action.policy, MAX_POLICY_LEN)
    {
        return Err(invalid(
            "admitted action identifiers must be clean and bounded",
        ));
    }
    validate_version(action.grant_version, "grant_version")?;
    if !is_lower_sha256_hex(&action.action_sha256) || !is_lower_sha256_hex(&action.target_digest) {
        return Err(invalid(
            "action_sha256 and target_digest must be lowercase SHA-256",
        ));
    }
    let actor = &action.actor;
    if !is_clean_identifier(&actor.owner_user_id, MAX_ID_LEN)
        || !is_clean_identifier(&actor.profile_id, MAX_ID_LEN)
        || !is_clean_identifier(&actor.task_id, MAX_ID_LEN)
        || !is_clean_identifier(&actor.session_id, MAX_ID_LEN)
        || !is_clean_identifier(&actor.executor_id, MAX_ID_LEN)
    {
        return Err(invalid(
            "trusted actor binding identifiers must be clean and bounded",
        ));
    }
    if !is_clean_identifier(&actor.executor_version, MAX_ID_LEN) {
        return Err(invalid(
            "executor_version must be a clean bounded identifier",
        ));
    }
    if !is_lower_sha256_hex(&actor.artifact_sha256) {
        return Err(invalid("artifact_sha256 must be lowercase SHA-256"));
    }
    if actor.owner_user_id != context.owner_id || actor.profile_id != context.profile_id {
        return Err(invalid(
            "trusted actor binding does not match scope owner/profile",
        ));
    }
    Ok(())
}

fn validate_tariff(tariff: &TrustedTariff) -> Result<(), StorageError> {
    if !is_clean_identifier(&tariff.tariff_id, MAX_ID_LEN) {
        return Err(invalid("tariff_id must be a clean bounded identifier"));
    }
    validate_version(tariff.tariff_version, "tariff_version")
}

struct NormalizedGrants {
    /// Raw deduplicated grants used for `material_digest` so changes to raw `expires_at_ms`
    /// still produce idempotency conflicts even when the effective account deadline is capped.
    raw: Vec<(NormalizedAccount, u64)>,
    /// Grants whose `expires_at_ms` is capped to the minimum effective deadline along the chain.
    effective: Vec<NormalizedAccount>,
}

fn normalize_grants(
    context: &TrustedBudgetContext,
    source: &NormalizedAccount,
) -> Result<NormalizedGrants, StorageError> {
    if context.grants.is_empty() || context.grants.len() > MAX_BUDGET_CHAIN_DEPTH {
        return Err(invalid("grant chain length is outside the allowed bound"));
    }
    let mut raw: Vec<(NormalizedAccount, u64)> = Vec::with_capacity(context.grants.len());
    for grant in &context.grants {
        if !is_clean_identifier(&grant.grant_id, MAX_ID_LEN) {
            return Err(invalid("grant_id must be a clean bounded identifier"));
        }
        validate_version(grant.grant_version, "grant_version")?;
        let limit = BudgetUsage::from_envelope(&grant.limit)?;
        validate_time_window(grant.started_at_ms, grant.expires_at_ms)?;
        let account = NormalizedAccount {
            kind: AccountKind::Grant,
            account_id: grant.grant_id.clone(),
            limit,
            started_at_ms: grant.started_at_ms,
            expires_at_ms: grant.expires_at_ms,
        };
        if let Some((previous, previous_version)) = raw
            .iter()
            .find(|entry| entry.0.account_id == account.account_id)
        {
            if previous.limit == account.limit
                && previous.started_at_ms == account.started_at_ms
                && previous.expires_at_ms == account.expires_at_ms
                && *previous_version == grant.grant_version
            {
                continue;
            }
            return Err(invalid("conflicting duplicate grant account in chain"));
        }
        raw.push((account, grant.grant_version));
    }
    let Some((tail, tail_version)) = raw.last() else {
        return Err(invalid("empty grant chain"));
    };
    if tail.account_id.as_str() != context.action.grant_id.as_str()
        || *tail_version != context.action.grant_version
    {
        return Err(invalid("admitted action grant does not match chain tail"));
    }

    let mut previous_start = source.started_at_ms;
    let mut previous_deadline =
        effective_deadline(source.limit, source.started_at_ms, source.expires_at_ms)?;
    let mut previous_limit = source.limit;
    let mut previous_grant_expires: Option<u64> = None;
    let mut effective_accounts = Vec::with_capacity(raw.len());
    for (index, (grant, _)) in raw.iter().enumerate() {
        if grant.started_at_ms < previous_start {
            return Err(invalid("grant starts before its ancestor"));
        }
        if !grant.limit.fits_within(previous_limit) {
            return Err(invalid("grant widens its ancestor budget"));
        }
        if index > 0
            && previous_grant_expires
                .zip(grant.expires_at_ms)
                .is_some_and(|(prev_exp, cur_exp)| cur_exp > prev_exp)
        {
            return Err(invalid("grant extends its ancestor expiry"));
        }
        let own_deadline =
            effective_deadline(grant.limit, grant.started_at_ms, grant.expires_at_ms)?;
        let effective = own_deadline.min(previous_deadline);
        if effective <= grant.started_at_ms {
            return Err(invalid("grant starts at or after its ancestor deadline"));
        }
        let mut capped = grant.clone();
        if effective < own_deadline {
            capped.expires_at_ms = Some(effective);
        }
        previous_start = grant.started_at_ms;
        previous_deadline = effective;
        previous_limit = grant.limit;
        previous_grant_expires = match (previous_grant_expires, grant.expires_at_ms) {
            (Some(prev), Some(cur)) => Some(prev.min(cur)),
            (Some(prev), None) => Some(prev),
            (None, Some(cur)) => Some(cur),
            (None, None) => None,
        };
        effective_accounts.push(capped);
    }
    Ok(NormalizedGrants {
        raw,
        effective: effective_accounts,
    })
}

fn normalize_binding(
    context: &TrustedBudgetContext,
) -> Result<Option<NormalizedAccount>, StorageError> {
    let Some(binding) = &context.binding else {
        return Ok(None);
    };
    if !is_clean_identifier(&binding.binding_id, MAX_ID_LEN) {
        return Err(invalid("binding_id must be a clean bounded identifier"));
    }
    validate_version(binding.binding_version, "binding_version")?;
    let limit = BudgetUsage::from_envelope(&binding.limit)?;
    validate_time_window(binding.verified_at_ms, binding.expires_at_ms)?;
    Ok(Some(NormalizedAccount {
        kind: AccountKind::Binding,
        account_id: binding.binding_id.clone(),
        limit,
        started_at_ms: binding.verified_at_ms,
        expires_at_ms: binding.expires_at_ms,
    }))
}

struct Fingerprint {
    hasher: Sha256,
}

impl Fingerprint {
    fn start() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    fn field(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.hasher.update(value.to_be_bytes());
    }

    fn optional_u64(&mut self, value: Option<u64>) {
        match value {
            Some(value) => {
                self.bytes(b"some");
                self.u64(value);
            }
            None => self.bytes(b"none"),
        }
    }

    fn usage(&mut self, usage: BudgetUsage) {
        for value in [
            usage.usd_micros,
            usage.tokens,
            usage.wall_time_ms,
            usage.steps,
        ] {
            self.u64(value);
        }
    }

    fn finish_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(64);
        for &byte in digest.iter() {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }
}

fn fingerprint(
    context: &TrustedBudgetContext,
    source: &NormalizedAccount,
    grants: &[(NormalizedAccount, u64)],
    binding: Option<&NormalizedAccount>,
) -> Result<String, StorageError> {
    let mut fp = Fingerprint::start();
    fp.field(FINGERPRINT_DOMAIN);
    fp.field(&context.owner_id);
    fp.field(&context.profile_id);
    fp.field(&context.method);
    fp.field(&context.operation_key);
    fp.field(&context.canonical_payload_sha256);
    fp.u64(u64::from(context.params_schema_version));
    fp.u64(context.authority_revision);
    fp.field(&context.action.grant_id);
    fp.u64(context.action.grant_version);
    fp.field(&context.action.action_id);
    fp.field(&context.action.action_sha256);
    fp.field(&context.action.target_digest);
    fp.field(&context.action.policy);
    fp.bytes(&context.action.chain_sha256);
    fp.field(&context.action.actor.owner_user_id);
    fp.field(&context.action.actor.profile_id);
    fp.field(&context.action.actor.task_id);
    fp.field(&context.action.actor.session_id);
    fp.field(&context.action.actor.executor_id);
    fp.field(&context.action.actor.executor_version);
    fp.field(&context.action.actor.artifact_sha256);
    fp.field(&source.account_id);
    fp.usage(source.limit);
    fp.u64(source.started_at_ms);
    fp.optional_u64(source.expires_at_ms);
    fp.u64(grants.len() as u64);
    for (grant, version) in grants {
        fp.field(&grant.account_id);
        fp.u64(*version);
        fp.usage(grant.limit);
        fp.u64(grant.started_at_ms);
        fp.optional_u64(grant.expires_at_ms);
    }
    match binding {
        Some(binding) => {
            fp.bytes(b"binding");
            fp.field(&binding.account_id);
            fp.usage(binding.limit);
            fp.u64(binding.started_at_ms);
            fp.optional_u64(binding.expires_at_ms);
        }
        None => fp.bytes(b"no-binding"),
    }
    if let Some(binding) = &context.binding {
        fp.u64(binding.binding_version);
    }
    fp.field(&context.tariff.tariff_id);
    fp.u64(context.tariff.tariff_version);
    fp.usage(BudgetUsage::from_envelope(&context.tariff.max_price)?);
    Ok(fp.finish_hex())
}
