//! Fact validation, RFC 3986 path hardening, intent/body binding, taint/peer/BankCard guards,
//! Outbox retry checks, preflight pinning, and `TrustedBudgetContext` construction (`#106`).

use std::fmt;

use guanxi_contract::policy::{
    is_path_within_allowed, BudgetEnvelope, EgressZone, PolicyRequestContext, TaintLevel,
    TrustLevel,
};
use guanxi_contract::vault_ipc::{
    contains_bank_card_input, is_canonical_https_origin, is_sensitive_card_field,
    DataSensitivityClass, DomainTrustBinding, PeerTrustScope, VaultRef,
};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, is_lower_sha256_hex};

use crate::authorization::crypto::CanonicalWriter;
use crate::authorization::{
    constant_time_eq, is_canonical_rfc3986_path, strictest_taint, taint_rank, to_lower_hex,
    DomainDispatchFacts, OwnerContext,
};
use crate::storage::budgets::{
    self, BudgetUsage, TrustedActorBinding as BudgetActorBinding, TrustedAdmittedAction,
    TrustedBinding, TrustedBudgetContext, TrustedSource, TrustedTariff,
};
use crate::storage::grants::{AdmittedGrant, PolicyBinding, TrustedActorBinding};
use crate::storage::trust::TRUST_METHOD_USE;
use crate::storage::{OperationKey, ProfileId, StorageError};

const REDACTED: &str = "[REDACTED]";
const ACTION_DIGEST_DOMAIN: &[u8] = b"guanxi.finalgate.action.v1\0";
const PREFLIGHT_DIGEST_DOMAIN: &[u8] = b"guanxi.finalgate.preflight.v1\0";
const MAX_OPERATION_INTENT_LEN: usize = 256;
const MAX_ID_LEN: usize = 256;
const MAX_PATH_LEN: usize = 4096;

/// Target transport channel classification used for unconditional `BankCard` enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DispatchTargetKind {
    DomainHttp,
    LlmPrompt,
    CdpBrowser,
}

impl DispatchTargetKind {
    const fn tag(self) -> &'static str {
        match self {
            Self::DomainHttp => "domain_http",
            Self::LlmPrompt => "llm_prompt",
            Self::CdpBrowser => "cdp_browser",
        }
    }
}

/// Closed sanitized denial codes returned by the `#106` final admission barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalDenyCode {
    MissingRequiredFact,
    InvalidOrigin,
    InvalidMethod,
    InvalidPath,
    IntentMismatch,
    PeerScopeDenied,
    OwnerOrChannelMismatch,
    TaintDenied,
    BankCardDenied,
    RetryDeniedTaint,
    RetryDeniedBudgetInvalid,
    RetryDeniedNotIdempotent,
    PreflightMismatch,
    PolicyMismatchOrFault,
    Revoked,
    Stopped,
    DeadlineExpired,
    HmacUnavailable,
    HmacOrBindingInvalid,
    GrantDenied,
    BudgetExceeded,
    BudgetMismatch,
    AccountLocked,
    IdempotencyConflict,
    AlreadyMarkedReconciliationRequired,
    ReservationNotActive,
    ForcedFault,
    StorageError,
    QueueRejected,
    CancelledBeforeStart,
}

impl FinalDenyCode {
    pub(crate) const fn as_tag(self) -> &'static str {
        match self {
            Self::MissingRequiredFact => "missing_required_fact",
            Self::InvalidOrigin => "invalid_origin",
            Self::InvalidMethod => "invalid_method",
            Self::InvalidPath => "invalid_path",
            Self::IntentMismatch => "intent_mismatch",
            Self::PeerScopeDenied => "peer_scope_denied",
            Self::OwnerOrChannelMismatch => "owner_or_channel_mismatch",
            Self::TaintDenied => "taint_denied",
            Self::BankCardDenied => "bank_card_denied",
            Self::RetryDeniedTaint => "retry_denied_taint",
            Self::RetryDeniedBudgetInvalid => "retry_denied_budget_invalid",
            Self::RetryDeniedNotIdempotent => "retry_denied_not_idempotent",
            Self::PreflightMismatch => "preflight_mismatch",
            Self::PolicyMismatchOrFault => "policy_mismatch_or_fault",
            Self::Revoked => "revoked",
            Self::Stopped => "stopped",
            Self::DeadlineExpired => "deadline_expired",
            Self::HmacUnavailable => "hmac_unavailable",
            Self::HmacOrBindingInvalid => "hmac_or_binding_invalid",
            Self::GrantDenied => "grant_denied",
            Self::BudgetExceeded => "budget_exceeded",
            Self::BudgetMismatch => "budget_mismatch",
            Self::AccountLocked => "account_locked",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::AlreadyMarkedReconciliationRequired => "already_marked_reconciliation_required",
            Self::ReservationNotActive => "reservation_not_active",
            Self::ForcedFault => "forced_fault",
            Self::StorageError => "storage_error",
            Self::QueueRejected => "queue_rejected",
            Self::CancelledBeforeStart => "cancelled_before_start",
        }
    }

    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "missing_required_fact" => Some(Self::MissingRequiredFact),
            "invalid_origin" => Some(Self::InvalidOrigin),
            "invalid_method" => Some(Self::InvalidMethod),
            "invalid_path" => Some(Self::InvalidPath),
            "intent_mismatch" => Some(Self::IntentMismatch),
            "peer_scope_denied" => Some(Self::PeerScopeDenied),
            "owner_or_channel_mismatch" => Some(Self::OwnerOrChannelMismatch),
            "taint_denied" => Some(Self::TaintDenied),
            "bank_card_denied" => Some(Self::BankCardDenied),
            "retry_denied_taint" => Some(Self::RetryDeniedTaint),
            "retry_denied_budget_invalid" => Some(Self::RetryDeniedBudgetInvalid),
            "retry_denied_not_idempotent" => Some(Self::RetryDeniedNotIdempotent),
            "preflight_mismatch" => Some(Self::PreflightMismatch),
            "policy_mismatch_or_fault" => Some(Self::PolicyMismatchOrFault),
            "revoked" => Some(Self::Revoked),
            "stopped" => Some(Self::Stopped),
            "deadline_expired" => Some(Self::DeadlineExpired),
            "hmac_unavailable" => Some(Self::HmacUnavailable),
            "hmac_or_binding_invalid" => Some(Self::HmacOrBindingInvalid),
            "grant_denied" => Some(Self::GrantDenied),
            "budget_exceeded" => Some(Self::BudgetExceeded),
            "budget_mismatch" => Some(Self::BudgetMismatch),
            "account_locked" => Some(Self::AccountLocked),
            "idempotency_conflict" => Some(Self::IdempotencyConflict),
            "already_marked_reconciliation_required" => {
                Some(Self::AlreadyMarkedReconciliationRequired)
            }
            "reservation_not_active" => Some(Self::ReservationNotActive),
            "forced_fault" => Some(Self::ForcedFault),
            "storage_error" => Some(Self::StorageError),
            "queue_rejected" => Some(Self::QueueRejected),
            "cancelled_before_start" => Some(Self::CancelledBeforeStart),
            _ => None,
        }
    }
}

/// Authenticated owner, profile, and node identity established by the trusted IPC channel.
#[derive(Clone)]
pub(crate) struct TrustedChannelFacts {
    pub owner: OwnerContext,
    pub profile_id: ProfileId,
    pub node_id: String,
    pub actor: TrustedActorBinding,
}

impl fmt::Debug for TrustedChannelFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedChannelFacts")
            .field("owner_user_id", &REDACTED)
            .field("profile_id", &REDACTED)
            .field("node_id", &REDACTED)
            .field("is_owner_local", &self.owner.is_owner_local)
            .field("has_peer_id", &self.owner.peer_id.is_some())
            .finish()
    }
}

/// Actual dispatch parameters extracted by the prepared executor (never from an untrusted DTO).
#[derive(Clone)]
pub(crate) struct PreparedExecutorRequest {
    pub origin: String,
    pub method: String,
    pub path: String,
    pub operation_intent: String,
    pub body_sha256: String,
    pub target_kind: DispatchTargetKind,
    pub vault_refs: Vec<VaultRef>,
    pub peer_scope: PeerTrustScope,
    pub input_field_hint: Option<String>,
    pub input_text_preview: Option<String>,
}

impl fmt::Debug for PreparedExecutorRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedExecutorRequest")
            .field("origin", &REDACTED)
            .field("method", &self.method)
            .field("path", &REDACTED)
            .field("operation_intent", &REDACTED)
            .field("body_sha256", &REDACTED)
            .field("target_kind", &self.target_kind)
            .field("vault_refs_len", &self.vault_refs.len())
            .field("peer_scope", &self.peer_scope)
            .field("input_field_hint", &REDACTED)
            .field("input_text_preview", &REDACTED)
            .finish()
    }
}

/// Trusted expectations from the approved action source against which the prepared request is
/// checked. Distinguishes distinct operations sharing the same `/graphql` path.
#[derive(Clone)]
pub(crate) struct ExpectedOperationFacts {
    pub origin: String,
    pub method: String,
    pub path: String,
    pub operation_intent: String,
    pub body_sha256: String,
    pub sensitivity_class: Option<DataSensitivityClass>,
    pub taint_level: Option<TaintLevel>,
    pub taint_fact_present: bool,
    pub web_tainted: bool,
    pub peer_scope: PeerTrustScope,
    pub target_kind: DispatchTargetKind,
    pub required_trust: TrustLevel,
    pub egress_zone: EgressZone,
}

impl fmt::Debug for ExpectedOperationFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpectedOperationFacts")
            .field("origin", &REDACTED)
            .field("method", &self.method)
            .field("path", &REDACTED)
            .field("operation_intent", &REDACTED)
            .field("body_sha256", &REDACTED)
            .field("sensitivity_class", &self.sensitivity_class)
            .field("taint_fact_present", &self.taint_fact_present)
            .field("peer_scope", &self.peer_scope)
            .field("target_kind", &self.target_kind)
            .field("required_trust", &self.required_trust)
            .field("egress_zone", &self.egress_zone)
            .finish()
    }
}

/// Conditions required for a trusted idempotent Outbox retry (`ADR-0009`, `#106`).
#[derive(Clone, Debug)]
pub(crate) struct OutboxRetryFacts {
    pub idempotency_confirmed: bool,
    pub budget_envelope: Option<BudgetEnvelope>,
    pub budget_expires_at_ms: Option<u64>,
}

/// Immutable snapshot captured at preflight and verified at final admission to defeat TOCTOU.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PreflightSnapshot {
    pub digest_sha256: String,
    pub policy: PolicyBinding,
    pub revocation_epoch: u64,
    pub binding_version: u64,
    pub grant_version: u64,
    pub authority_revision: u64,
}

impl fmt::Debug for PreflightSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreflightSnapshot")
            .field("digest_sha256", &REDACTED)
            .field("policy_generation", &self.policy.generation)
            .field("revocation_epoch", &self.revocation_epoch)
            .field("binding_version", &self.binding_version)
            .field("grant_version", &self.grant_version)
            .field("authority_revision", &self.authority_revision)
            .finish()
    }
}

/// Full input to the `#106` final admission barrier.
#[derive(Clone)]
pub(crate) struct FinalAdmissionRequest {
    pub channel: TrustedChannelFacts,
    pub prepared: PreparedExecutorRequest,
    pub expected: ExpectedOperationFacts,
    pub action_id: String,
    pub grant_id: String,
    pub expected_grant_version: u64,
    pub binding_id: String,
    pub expected_binding_version: u64,
    pub expected_policy: PolicyBinding,
    pub authority_revision: u64,
    pub operation_key: OperationKey,
    pub source: TrustedSource,
    pub tariff: TrustedTariff,
    pub request_budget: BudgetEnvelope,
    pub retry: Option<OutboxRetryFacts>,
    pub preflight: Option<PreflightSnapshot>,
    pub deadline_ms: u64,
}

impl fmt::Debug for FinalAdmissionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FinalAdmissionRequest")
            .field("channel", &self.channel)
            .field("prepared", &self.prepared)
            .field("expected", &self.expected)
            .field("action_id", &self.action_id)
            .field("grant_id", &REDACTED)
            .field("expected_grant_version", &self.expected_grant_version)
            .field("binding_id", &REDACTED)
            .field("expected_binding_version", &self.expected_binding_version)
            .field("policy_generation", &self.expected_policy.generation)
            .field("authority_revision", &self.authority_revision)
            .field("operation_key", &REDACTED)
            .field("is_retry", &self.retry.is_some())
            .field("has_preflight", &self.preflight.is_some())
            .field("deadline_ms", &self.deadline_ms)
            .finish()
    }
}

/// Validated, normalized facts derived from [`FinalAdmissionRequest`] before opening SQLCipher.
pub(crate) struct ValidatedFacts {
    pub sensitivity_class: DataSensitivityClass,
    pub effective_taint: TaintLevel,
    pub action_sha256: String,
    pub target_resource: String,
    pub dispatch: DomainDispatchFacts,
}

/// Validates RFC 3986 §3.3 path syntax strictly beyond `is_canonical_rfc3986_path`.
pub(crate) fn is_rfc3986_path_strict(path: &str) -> bool {
    if path.len() > MAX_PATH_LEN || !is_canonical_rfc3986_path(path) {
        return false;
    }
    path.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b'-'
                    | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'='
                    | b':'
                    | b'@'
            )
    })
}

fn is_strict_http_method(method: &str) -> bool {
    !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase())
}

fn sensitivity_tag(cls: DataSensitivityClass) -> Option<&'static str> {
    match cls {
        DataSensitivityClass::SecretCredential => Some("secret_credential"),
        DataSensitivityClass::BankCard => Some("bank_card"),
        DataSensitivityClass::GovIdDocument => Some("gov_id_document"),
        DataSensitivityClass::TaxId => Some("tax_id"),
        DataSensitivityClass::SocialInsuranceId => Some("social_insurance_id"),
        DataSensitivityClass::FinancialAccount => Some("financial_account"),
        DataSensitivityClass::PersonalPii => Some("personal_pii"),
        DataSensitivityClass::AuthOtp2Fa => Some("auth_otp_2fa"),
        _ => None,
    }
}

fn peer_scope_tag(scope: PeerTrustScope) -> &'static str {
    match scope {
        PeerTrustScope::OwnerLocalOnly => "owner_local_only",
        _ => "unsupported_peer_scope",
    }
}

fn raw_bank_card_detected(req: &FinalAdmissionRequest) -> bool {
    contains_bank_card_input(&req.prepared.origin)
        || is_sensitive_card_field(&req.prepared.origin)
        || contains_bank_card_input(&req.prepared.path)
        || contains_bank_card_input(&req.prepared.operation_intent)
        || is_sensitive_card_field(&req.prepared.operation_intent)
        || contains_bank_card_input(&req.action_id)
        || req
            .prepared
            .input_field_hint
            .as_deref()
            .is_some_and(|h| contains_bank_card_input(h) || is_sensitive_card_field(h))
        || req
            .prepared
            .input_text_preview
            .as_deref()
            .is_some_and(contains_bank_card_input)
        || req
            .prepared
            .vault_refs
            .iter()
            .any(|v| contains_bank_card_input(v.as_str()) || is_sensitive_card_field(v.as_str()))
}

fn resolve_effective_taint(expected: &ExpectedOperationFacts) -> Result<TaintLevel, FinalDenyCode> {
    if !expected.taint_fact_present {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    let Some(taint_level) = expected.taint_level else {
        return Err(FinalDenyCode::MissingRequiredFact);
    };
    let ctx = PolicyRequestContext {
        grant_id: None,
        web_tainted: expected.web_tainted,
        taint_level,
        egress_zone: expected.egress_zone,
        worktree_path: None,
        canonical_target_path: None,
        peer_id: None,
        target_origin: None,
        sensitivity_class: expected.sensitivity_class,
        input_field_hint: None,
        input_text_preview: None,
    };
    Ok(strictest_taint(ctx.effective_taint(), taint_level))
}

/// Validates all mandatory facts, origin/method/path/intent/body, channel/peer isolation,
/// `effective_taint()`, unconditional `BankCard` rules, budget parity, and Outbox retry rules.
pub(crate) fn validate_request_facts(
    req: &FinalAdmissionRequest,
    now_ms: u64,
) -> Result<ValidatedFacts, FinalDenyCode> {
    if !is_js_safe_u64(now_ms)
        || now_ms == 0
        || !is_js_safe_u64(req.deadline_ms)
        || req.deadline_ms == 0
    {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    if now_ms >= req.deadline_ms {
        return Err(FinalDenyCode::DeadlineExpired);
    }

    // 1. Validate mandatory trusted channel, identifiers, policy, and version facts.
    if !is_clean_identifier(&req.action_id, MAX_ID_LEN)
        || !is_clean_identifier(&req.grant_id, MAX_ID_LEN)
        || !is_clean_identifier(&req.binding_id, MAX_ID_LEN)
        || !is_clean_identifier(&req.channel.node_id, MAX_ID_LEN)
        || !is_clean_identifier(&req.channel.owner.user_id, MAX_ID_LEN)
        || !is_clean_identifier(&req.channel.owner.profile_id, MAX_ID_LEN)
        || req.expected_grant_version == 0
        || !is_js_safe_u64(req.expected_grant_version)
        || req.expected_binding_version == 0
        || !is_js_safe_u64(req.expected_binding_version)
        || req.authority_revision == 0
        || !is_js_safe_u64(req.authority_revision)
        || req.expected_policy.generation == 0
        || !is_js_safe_u64(req.expected_policy.generation)
        || !is_lower_sha256_hex(&req.expected_policy.bundle_sha256)
    {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    if req.channel.owner.profile_id != req.channel.profile_id.as_str()
        || req.channel.actor.owner_user_id != req.channel.owner.user_id
        || req.channel.actor.profile_id != req.channel.profile_id.as_str()
        || req.channel.actor.project_id != req.channel.owner.project_id
        || req.channel.actor.node_id != req.channel.node_id
    {
        return Err(FinalDenyCode::OwnerOrChannelMismatch);
    }

    // 2. Mandatory sensitivity class and taint presence checks (fail closed before secret use).
    let Some(sensitivity_class) = req.expected.sensitivity_class else {
        return Err(FinalDenyCode::MissingRequiredFact);
    };
    if sensitivity_tag(sensitivity_class).is_none() {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    let effective_taint = resolve_effective_taint(&req.expected)?;

    // 3. Unconditional BANK_CARD_DENY for raw PAN/CVV fields and any BankCard toward LLM/CDP.
    if raw_bank_card_detected(req) {
        return Err(FinalDenyCode::BankCardDenied);
    }
    if sensitivity_class == DataSensitivityClass::BankCard
        && matches!(
            req.prepared.target_kind,
            DispatchTargetKind::LlmPrompt | DispatchTargetKind::CdpBrowser
        )
    {
        return Err(FinalDenyCode::BankCardDenied);
    }

    // 4. Mandatory operation intent and payload digest checks (blocks /graphql operation swap).
    if !is_clean_identifier(&req.prepared.operation_intent, MAX_OPERATION_INTENT_LEN)
        || !is_clean_identifier(&req.expected.operation_intent, MAX_OPERATION_INTENT_LEN)
        || !is_lower_sha256_hex(&req.prepared.body_sha256)
        || !is_lower_sha256_hex(&req.expected.body_sha256)
    {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    if req.prepared.target_kind != req.expected.target_kind
        || !constant_time_eq(
            req.prepared.operation_intent.as_bytes(),
            req.expected.operation_intent.as_bytes(),
        )
        || !constant_time_eq(
            req.prepared.body_sha256.as_bytes(),
            req.expected.body_sha256.as_bytes(),
        )
    {
        return Err(FinalDenyCode::IntentMismatch);
    }

    // 5. HTTPS origin, HTTP method, and strict RFC 3986 path checks.
    if req.prepared.origin.is_empty() || req.expected.origin.is_empty() {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    if !is_canonical_https_origin(&req.prepared.origin)
        || !is_canonical_https_origin(&req.expected.origin)
        || req.prepared.origin != req.expected.origin
    {
        return Err(FinalDenyCode::InvalidOrigin);
    }
    if req.prepared.method.is_empty() || req.expected.method.is_empty() {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    if !is_strict_http_method(&req.prepared.method)
        || !is_strict_http_method(&req.expected.method)
        || req.prepared.method != req.expected.method
    {
        return Err(FinalDenyCode::InvalidMethod);
    }
    if req.prepared.path.is_empty() || req.expected.path.is_empty() {
        return Err(FinalDenyCode::MissingRequiredFact);
    }
    if !is_rfc3986_path_strict(&req.prepared.path)
        || !is_rfc3986_path_strict(&req.expected.path)
        || req.prepared.path != req.expected.path
    {
        return Err(FinalDenyCode::InvalidPath);
    }

    // 6. OwnerLocalOnly peer scope isolation (Chaos C6).
    if req.prepared.peer_scope != PeerTrustScope::OwnerLocalOnly
        || req.expected.peer_scope != PeerTrustScope::OwnerLocalOnly
        || !req.channel.owner.is_owner_local
        || req.channel.owner.peer_id.is_some()
    {
        return Err(FinalDenyCode::PeerScopeDenied);
    }

    // 7. Outbox retry rules run with explicit denial reasons before generic taint checks.
    if let Some(retry) = &req.retry {
        if effective_taint != TaintLevel::CleanUserIntent {
            return Err(FinalDenyCode::RetryDeniedTaint);
        }
        if !retry.idempotency_confirmed {
            return Err(FinalDenyCode::RetryDeniedNotIdempotent);
        }
        let Some(envelope) = retry.budget_envelope else {
            return Err(FinalDenyCode::RetryDeniedBudgetInvalid);
        };
        if !envelope.is_js_safe()
            || !req.request_budget.is_js_safe()
            || !req.request_budget.is_narrower_or_equal(&envelope)
            || retry
                .budget_expires_at_ms
                .is_none_or(|exp| !is_js_safe_u64(exp) || now_ms >= exp)
        {
            return Err(FinalDenyCode::RetryDeniedBudgetInvalid);
        }
    }

    // 8. Effective taint restrictions for outbound traffic, L3/L4, and sensitive classes.
    if effective_taint != TaintLevel::CleanUserIntent {
        return Err(FinalDenyCode::TaintDenied);
    }
    if req.prepared.target_kind != DispatchTargetKind::DomainHttp {
        return Err(FinalDenyCode::IntentMismatch);
    }
    if req.expected.egress_zone != EgressZone::AllowlistedExternal {
        return Err(FinalDenyCode::GrantDenied);
    }

    // 9. Exact integer budget parity between dispatch request and trusted tariff.
    if !req.request_budget.is_js_safe() || !req.tariff.max_price.is_js_safe() {
        return Err(FinalDenyCode::BudgetExceeded);
    }
    if req.request_budget != req.tariff.max_price {
        return Err(FinalDenyCode::BudgetMismatch);
    }

    let target_resource = format!("{}{}", req.prepared.origin, req.prepared.path);
    let action_sha256 = compute_action_sha256(req, sensitivity_class, effective_taint);
    let dispatch = DomainDispatchFacts {
        target_origin: req.prepared.origin.clone(),
        method: req.prepared.method.clone(),
        path: req.prepared.path.clone(),
        sensitivity_class,
        policy_sha256: req.expected_policy.bundle_sha256.clone(),
        request_budget: req.request_budget,
        peer_scope: req.prepared.peer_scope,
    };

    Ok(ValidatedFacts {
        sensitivity_class,
        effective_taint,
        action_sha256,
        target_resource,
        dispatch,
    })
}

/// Checks path membership against binding prefixes using RFC 3986 segment bounds.
pub(crate) fn binding_allows_strict_path(binding: &DomainTrustBinding, path: &str) -> bool {
    is_rfc3986_path_strict(path)
        && !binding.path_prefixes.is_empty()
        && binding
            .path_prefixes
            .iter()
            .any(|prefix| is_rfc3986_path_strict(prefix) && is_path_within_allowed(path, prefix))
}

/// Captures a canonical preflight snapshot bound to exact facts, versions, policy, and epoch.
pub(crate) fn capture_preflight_snapshot(
    req: &FinalAdmissionRequest,
    revocation_epoch: u64,
    now_ms: u64,
) -> Result<PreflightSnapshot, FinalDenyCode> {
    let validated = validate_request_facts(req, now_ms)?;
    let digest_sha256 = compute_preflight_digest(req, &validated, revocation_epoch);
    Ok(PreflightSnapshot {
        digest_sha256,
        policy: req.expected_policy.clone(),
        revocation_epoch,
        binding_version: req.expected_binding_version,
        grant_version: req.expected_grant_version,
        authority_revision: req.authority_revision,
    })
}

/// Verifies that no target, authority, version, policy, or epoch field mutated since preflight.
pub(crate) fn verify_preflight_snapshot(
    preflight: &PreflightSnapshot,
    req: &FinalAdmissionRequest,
    validated: &ValidatedFacts,
    revocation_epoch: u64,
) -> Result<(), FinalDenyCode> {
    if preflight.policy != req.expected_policy
        || preflight.revocation_epoch != revocation_epoch
        || preflight.binding_version != req.expected_binding_version
        || preflight.grant_version != req.expected_grant_version
        || preflight.authority_revision != req.authority_revision
    {
        return Err(FinalDenyCode::PreflightMismatch);
    }
    let expected_digest = compute_preflight_digest(req, validated, revocation_epoch);
    if !constant_time_eq(
        preflight.digest_sha256.as_bytes(),
        expected_digest.as_bytes(),
    ) {
        return Err(FinalDenyCode::PreflightMismatch);
    }
    Ok(())
}

/// Converts a read-only `BudgetUsage` returned by `binding_usage_excluding_self` into
/// `BudgetEnvelope`, failing closed if `wall_time_ms` is non-zero or `steps` overflows `u32`.
pub(crate) fn usage_to_envelope(usage: BudgetUsage) -> Result<BudgetEnvelope, FinalDenyCode> {
    if usage.wall_time_ms != 0 {
        return Err(FinalDenyCode::StorageError);
    }
    let max_steps = u32::try_from(usage.steps).map_err(|_| FinalDenyCode::BudgetExceeded)?;
    let env = BudgetEnvelope {
        max_usd_micros: usage.usd_micros,
        max_tokens: usage.tokens,
        max_wall_time_ms: 0,
        max_steps,
    };
    if !env.is_js_safe() {
        return Err(FinalDenyCode::BudgetExceeded);
    }
    Ok(env)
}

/// Builds a `TrustedBudgetContext` and binds it to the freshly admitted `#104` grant chain
/// through [`budgets::bind_admitted_grant`] (`#105`).
///
/// Passes an empty `grants` list so `#105` populates and validates the full ancestor chain from
/// `admitted.chain_limits()`, uses canonical `"{generation}:{bundle_sha256}"` policy labeling,
/// feeds request-side identity/actor/policy/tariff/source facts for real parity verification, and
/// enforces `#106`-owned `binding_id` and `binding_version` checks.
pub(crate) fn build_trusted_budget_context(
    req: &FinalAdmissionRequest,
    binding: &DomainTrustBinding,
    admitted: &AdmittedGrant,
) -> Result<TrustedBudgetContext, FinalDenyCode> {
    if binding.binding_id != req.binding_id
        || req.expected_binding_version == 0
        || !is_js_safe_u64(req.expected_binding_version)
    {
        return Err(FinalDenyCode::HmacOrBindingInvalid);
    }
    let Some(binding_limit) = binding.max_budget else {
        return Err(FinalDenyCode::BudgetExceeded);
    };
    let policy_label = format!(
        "{}:{}",
        req.expected_policy.generation, req.expected_policy.bundle_sha256
    );
    let context = TrustedBudgetContext {
        owner_id: req.channel.owner.user_id.clone(),
        profile_id: req.channel.profile_id.as_str().to_owned(),
        authority_revision: req.authority_revision,
        method: TRUST_METHOD_USE.to_owned(),
        operation_key: req.operation_key.as_str().to_owned(),
        params_schema_version: 1,
        canonical_payload_sha256: admitted.action_sha256().to_owned(),
        action: TrustedAdmittedAction {
            grant_id: req.grant_id.clone(),
            grant_version: req.expected_grant_version,
            action_id: req.action_id.clone(),
            action_sha256: admitted.action_sha256().to_owned(),
            target_digest: admitted.target_digest().to_owned(),
            policy: policy_label,
            chain_sha256: admitted.chain_sha256(),
            actor: BudgetActorBinding {
                owner_user_id: req.channel.actor.owner_user_id.clone(),
                profile_id: req.channel.actor.profile_id.clone(),
                task_id: req.channel.actor.task_id.clone(),
                session_id: req.channel.actor.session_id.clone(),
                executor_id: req.channel.actor.executor_id.clone(),
                executor_version: req.channel.actor.executor_version.clone(),
                artifact_sha256: req.channel.actor.artifact_sha256.clone(),
            },
        },
        source: req.source.clone(),
        grants: Vec::new(),
        binding: Some(TrustedBinding {
            binding_id: binding.binding_id.clone(),
            binding_version: req.expected_binding_version,
            limit: binding_limit,
            verified_at_ms: binding.verified_at_ms,
            expires_at_ms: binding.expires_at_ms,
            revoked: binding.revoked,
        }),
        tariff: req.tariff.clone(),
        revoked: binding.revoked,
    };
    budgets::bind_admitted_grant(context, admitted).map_err(map_bind_error)
}

fn map_bind_error(err: StorageError) -> FinalDenyCode {
    match err {
        StorageError::TransactionFailed(msg) => match msg.as_str() {
            "budget invariant: context binding is revoked" => FinalDenyCode::Revoked,
            "budget invariant: context scope does not match admitted actor"
            | "budget invariant: context actor does not match admitted actor"
            | "budget invariant: trusted actor binding does not match scope owner/profile" => {
                FinalDenyCode::OwnerOrChannelMismatch
            }
            "budget invariant: admitted policy binding is invalid" => {
                FinalDenyCode::PolicyMismatchOrFault
            }
            "budget invariant: context tariff max_price does not match admitted requested_budget"
            | "budget invariant: context tariff max_price does not match admitted domain budget" => {
                FinalDenyCode::BudgetMismatch
            }
            "budget invariant: context binding does not match admitted domain binding"
            | "budget invariant: context binding is required for admitted domain action"
            | "budget invariant: context binding is not allowed for non-domain admission" => {
                FinalDenyCode::HmacOrBindingInvalid
            }
            "budget invariant: budget dimension exceeds MAX_SAFE_JS_INT"
            | "budget invariant: grant widens its ancestor budget"
            | "budget invariant: too many budget accounts in request" => {
                FinalDenyCode::BudgetExceeded
            }
            "budget invariant: grant extends its ancestor expiry"
            | "budget invariant: grant starts before its ancestor"
            | "budget invariant: grant starts at or after its ancestor deadline"
            | "budget invariant: started_at_ms exceeds MAX_SAFE_JS_INT"
            | "budget invariant: expires_at_ms exceeds MAX_SAFE_JS_INT"
            | "budget invariant: expires_at_ms must be greater than started_at_ms"
            | "budget invariant: wall-time deadline overflow"
            | "budget invariant: wall-time deadline exceeds MAX_SAFE_JS_INT" => {
                FinalDenyCode::DeadlineExpired
            }
            "budget invariant: context action does not match admitted grant"
            | "budget invariant: context grants do not match admitted grant chain"
            | "budget invariant: admitted grant chain length is outside the allowed bound"
            | "budget invariant: grant chain length is outside the allowed bound"
            | "budget invariant: admitted grant version must be >= 1"
            | "budget invariant: admitted chain_sha256 must be non-zero"
            | "budget invariant: admitted chain grant version must be >= 1"
            | "budget invariant: admitted grant chain tail mismatch" => {
                FinalDenyCode::GrantDenied
            }
            _ => FinalDenyCode::BudgetMismatch,
        },
        _ => FinalDenyCode::BudgetMismatch,
    }
}

fn write_opt_str(w: &mut CanonicalWriter, value: Option<&str>) {
    match value {
        Some(s) => {
            w.write_bool(true);
            w.write_str(s);
        }
        None => w.write_bool(false),
    }
}

fn write_budget(w: &mut CanonicalWriter, b: &BudgetEnvelope) {
    w.write_u64(b.max_usd_micros);
    w.write_u64(b.max_tokens);
    w.write_u64(b.max_wall_time_ms);
    w.write_u64(u64::from(b.max_steps));
}

fn compute_action_sha256(
    req: &FinalAdmissionRequest,
    sensitivity_class: DataSensitivityClass,
    effective_taint: TaintLevel,
) -> String {
    let mut w = CanonicalWriter::new(ACTION_DIGEST_DOMAIN);
    w.write_str(&req.channel.owner.user_id);
    w.write_str(req.channel.profile_id.as_str());
    write_opt_str(&mut w, req.channel.owner.project_id.as_deref());
    w.write_str(&req.channel.node_id);
    w.write_bool(req.channel.owner.is_owner_local);
    write_opt_str(&mut w, req.channel.owner.peer_id.as_deref());
    w.write_str(&req.action_id);
    w.write_str(&req.grant_id);
    w.write_u64(req.expected_grant_version);
    w.write_str(&req.binding_id);
    w.write_u64(req.expected_binding_version);
    w.write_str(req.prepared.target_kind.tag());
    w.write_str(&req.prepared.origin);
    w.write_str(&req.prepared.method);
    w.write_str(&req.prepared.path);
    w.write_str(&req.prepared.operation_intent);
    w.write_str(&req.prepared.body_sha256);
    w.write_str(sensitivity_tag(sensitivity_class).unwrap_or("unknown"));
    w.write_str(peer_scope_tag(req.prepared.peer_scope));
    w.write_u64(u64::from(req.expected.required_trust as u8));
    w.write_u64(u64::from(taint_rank(effective_taint)));
    w.write_u64(req.expected_policy.generation);
    w.write_str(&req.expected_policy.bundle_sha256);
    w.write_u64(req.authority_revision);
    w.write_str(req.operation_key.as_str());
    write_budget(&mut w, &req.request_budget);
    w.write_str(&req.tariff.tariff_id);
    w.write_u64(req.tariff.tariff_version);
    match &req.retry {
        Some(retry) => {
            w.write_bool(true);
            w.write_bool(retry.idempotency_confirmed);
            match &retry.budget_envelope {
                Some(env) => {
                    w.write_bool(true);
                    write_budget(&mut w, env);
                }
                None => w.write_bool(false),
            }
            match retry.budget_expires_at_ms {
                Some(exp) => {
                    w.write_bool(true);
                    w.write_u64(exp);
                }
                None => w.write_bool(false),
            }
        }
        None => w.write_bool(false),
    }
    let mut refs: Vec<&str> = req
        .prepared
        .vault_refs
        .iter()
        .map(VaultRef::as_str)
        .collect();
    refs.sort_unstable();
    w.write_u64(refs.len() as u64);
    for v in refs {
        w.write_str(v);
    }
    to_lower_hex(&w.finish_sha256())
}

fn compute_preflight_digest(
    req: &FinalAdmissionRequest,
    validated: &ValidatedFacts,
    revocation_epoch: u64,
) -> String {
    let mut w = CanonicalWriter::new(PREFLIGHT_DIGEST_DOMAIN);
    w.write_str(&validated.action_sha256);
    w.write_u64(req.expected_policy.generation);
    w.write_str(&req.expected_policy.bundle_sha256);
    w.write_u64(revocation_epoch);
    w.write_u64(req.expected_binding_version);
    w.write_u64(req.expected_grant_version);
    w.write_u64(req.authority_revision);
    w.write_u64(req.deadline_ms);
    w.write_u64(req.channel.owner.membership_revision);
    w.write_str(&req.channel.actor.session_id);
    w.write_str(&req.channel.actor.task_id);
    w.write_str(&req.channel.actor.executor_id);
    w.write_str(&req.channel.actor.executor_version);
    w.write_str(&req.channel.actor.artifact_sha256);
    w.write_str(&req.source.source_id);
    write_budget(&mut w, &req.source.limit);
    w.write_u64(req.source.started_at_ms);
    match req.source.expires_at_ms {
        Some(exp) => {
            w.write_bool(true);
            w.write_u64(exp);
        }
        None => w.write_bool(false),
    }
    to_lower_hex(&w.finish_sha256())
}
