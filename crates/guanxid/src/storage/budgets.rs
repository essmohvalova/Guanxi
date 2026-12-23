//! Internal local domain logic for cumulative budget accounting (`#105` stage 1).
//!
//! # Trusted local Rust API
//! This module is an internal Tier-0 boundary inside one profile's SQLCipher transaction.
//! It is **not** an RPC/wire surface and must never be exposed across IPC or to agents.
//! Stage 2 composes it inside the same transaction with `#102` command/receipt/Outbox,
//! `#104`/`#106` admission and binding lookup, and `#107` delivery marker handling.
//!
//! Every working function takes `&mut StorageTx<'_>` and returns `Result<_, StorageError>`.
//! There is no separate connection, writer, queue, `COMMIT`, or `ROLLBACK` here: the caller
//! owns the transaction and rolls back on `Err`. All state mutations are committed together
//! with the caller's command state, receipt, journal, and Outbox entries.
//!
//! Accounting invariants:
//! - accounts are keyed by stable `(profile_id, kind, id)` and bound to the actual profile file
//!   via `_guanxi_storage_meta`;
//! - spent USD microdollars, tokens, and steps are checked integers; the wall-time dimension is
//!   a fixed deadline (`started_at_ms + max_wall_time_ms` capped by `expires_at_ms`) that does
//!   not pause, extend on a new child, or reset on restart;
//! - a reservation checks the shared source, every deduplicated ancestor grant, parent direct
//!   spend, and the shared `DomainTrustBinding` account plus its single-request cap;
//! - the same scoped operation key with identical normalized material replays persisted status
//!   without a new reserve or send permission; substituted material is a conflict;
//! - confirmed settlement, proven no-send cancellation, unknown possible-send, and persistent
//!   overrun/contradiction disputes are explicit states.

mod ledger;
mod model;
#[cfg(test)]
mod tests;

use guanxi_contract::{is_lower_sha256_hex, MAX_SAFE_JS_INT};

pub use self::model::{
    AccountKind, BudgetAccountBalance, BudgetAccountRef, BudgetCoverage, BudgetUsage,
    CancelOutcome, CancelProof, CancelReservationRequest, ConfirmOutcome, ConfirmUsageRequest,
    DisputeReason, MarkPossibleSendRequest, OperationLookup, ReservationState, ReservationStatus,
    ReserveBudgetRequest, ReserveOutcome, SendDenyReason, SendOutcome, TrustedActorBinding,
    TrustedAdmittedAction, TrustedBinding, TrustedBudgetContext, TrustedGrant, TrustedSource,
    TrustedTariff, MAX_BUDGET_CHAIN_DEPTH,
};

use self::model::{
    invalid, validate_evidence_id, validate_now, validate_profile_id, validate_scope,
};

use crate::storage::{StorageError, StorageTx};

struct ActiveCoverage {
    binding_usage_excluding_self: Option<BudgetUsage>,
    binding_deadline_ms: Option<u64>,
}

enum CoverageRejection {
    Revoked,
    Expired,
    AccountLocked,
    LimitExceeded,
    Invalid(StorageError),
}

/// Binds a trusted budget context to a freshly admitted `#104` grant chain.
///
/// Every identifier and digest already carried by `context` must match `admitted`, including
/// `action.policy` in canonical `"{generation}:{bundle_sha256}"` form. When `admitted` carries a
/// `requested_budget`, `context.tariff.max_price` must match it exactly. When `admitted` carries
/// a verified `DomainTrustBinding` snapshot (`ExternalWrite`), `context.binding` must be present,
/// unrevoked, and match `binding_id`, `max_budget`, `verified_at_ms`, `expires_at_ms`, and
/// `request_budget`; non-domain admissions reject `context.binding = Some(_)`. An empty
/// `context.grants` list is allowed before binding and is populated strictly from
/// `admitted.chain_limits()`; a non-empty list must match it exactly so authority limits can
/// never be substituted. `DestinationTrustStore` and `binding_version` remain owned by `#106`,
/// and no callbacks into `#106` are performed here.
pub fn bind_admitted_grant(
    mut context: TrustedBudgetContext,
    admitted: &crate::storage::grants::AdmittedGrant,
) -> Result<TrustedBudgetContext, StorageError> {
    let policy = admitted.policy();
    if policy.generation == 0
        || policy.generation > MAX_SAFE_JS_INT
        || !is_lower_sha256_hex(&policy.bundle_sha256)
    {
        return Err(invalid("admitted policy binding is invalid"));
    }
    let expected_policy = format!("{}:{}", policy.generation, policy.bundle_sha256);
    if admitted.grant_version() == 0 {
        return Err(invalid("admitted grant version must be >= 1"));
    }
    if admitted.chain_sha256() == [0u8; 32] {
        return Err(invalid("admitted chain_sha256 must be non-zero"));
    }

    let actor = admitted.binding();
    if context.owner_id != actor.owner_user_id || context.profile_id != actor.profile_id {
        return Err(invalid("context scope does not match admitted actor"));
    }
    let action = &context.action;
    if action.grant_id != admitted.grant_id()
        || action.grant_version != admitted.grant_version()
        || action.action_id != admitted.action_id()
        || action.action_sha256 != admitted.action_sha256()
        || action.target_digest != admitted.target_digest()
        || action.policy != expected_policy
        || action.chain_sha256 != admitted.chain_sha256()
    {
        return Err(invalid("context action does not match admitted grant"));
    }
    if action.actor.owner_user_id != actor.owner_user_id
        || action.actor.profile_id != actor.profile_id
        || action.actor.task_id != actor.task_id
        || action.actor.session_id != actor.session_id
        || action.actor.executor_id != actor.executor_id
        || action.actor.executor_version != actor.executor_version
        || action.actor.artifact_sha256 != actor.artifact_sha256
    {
        return Err(invalid("context actor does not match admitted actor"));
    }

    let chain_limits = admitted.chain_limits();
    if chain_limits.is_empty() || chain_limits.len() > MAX_BUDGET_CHAIN_DEPTH {
        return Err(invalid(
            "admitted grant chain length is outside the allowed bound",
        ));
    }
    if chain_limits.iter().any(|entry| entry.grant_version == 0) {
        return Err(invalid("admitted chain grant version must be >= 1"));
    }
    let leaf = chain_limits
        .last()
        .ok_or_else(|| invalid("admitted grant chain is empty"))?;
    if leaf.grant_id != admitted.grant_id() || leaf.grant_version != admitted.grant_version() {
        return Err(invalid("admitted grant chain tail mismatch"));
    }
    let admitted_grants: Vec<TrustedGrant> = chain_limits
        .iter()
        .map(|entry| TrustedGrant {
            grant_id: entry.grant_id.clone(),
            grant_version: entry.grant_version,
            limit: entry.limit,
            started_at_ms: entry.started_at_ms,
            expires_at_ms: entry.expires_at_ms,
        })
        .collect();
    if !context.grants.is_empty() && context.grants != admitted_grants {
        return Err(invalid("context grants do not match admitted grant chain"));
    }
    if let Some(admitted_budget) = admitted.requested_budget() {
        if context.tariff.max_price != admitted_budget {
            return Err(invalid(
                "context tariff max_price does not match admitted requested_budget",
            ));
        }
    }
    match (admitted.domain_binding(), context.binding.as_ref()) {
        (Some(domain), Some(binding)) => {
            if binding.revoked {
                return Err(invalid("context binding is revoked"));
            }
            if binding.binding_id != domain.binding_id
                || binding.limit != domain.max_budget
                || binding.verified_at_ms != domain.verified_at_ms
                || binding.expires_at_ms != Some(domain.expires_at_ms)
            {
                return Err(invalid(
                    "context binding does not match admitted domain binding",
                ));
            }
            if admitted.requested_budget() != Some(domain.request_budget)
                || context.tariff.max_price != domain.request_budget
            {
                return Err(invalid(
                    "context tariff max_price does not match admitted domain budget",
                ));
            }
        }
        (Some(_), None) => {
            return Err(invalid(
                "context binding is required for admitted domain action",
            ));
        }
        (None, Some(_)) => {
            return Err(invalid(
                "context binding is not allowed for non-domain admission",
            ));
        }
        (None, None) => {}
    }
    context.grants = admitted_grants;
    let _normalized = model::normalize_context(&context)?;
    Ok(context)
}

/// Idempotently initializes internal budget tables and the profile clock row.
///
/// Repeated calls preserve all existing accounts, spending, locks, reservations, and clocks.
/// The requested `profile_id` must match metadata of the actual profile file.
pub fn ensure_budget_schema(tx: &mut StorageTx<'_>, profile_id: &str) -> Result<(), StorageError> {
    let profile_id = ledger::bind_profile(tx, profile_id)?;
    ledger::ensure_schema(tx, &profile_id)
}

/// Reserves all applicable limits for one operation, or replays an existing operation key.
///
/// Returns `Ok(Replay(_))` without mutation when the same scoped key and material match a
/// persisted reservation, including after restart and after revocation. Any material mismatch
/// for the same scoped key is rejected. A fresh operation either inserts a complete reservation
/// and write-clock update, or returns `Err` so the caller's transaction rolls back without a
/// partial reservation.
pub fn reserve_budget(
    tx: &mut StorageTx<'_>,
    request: &ReserveBudgetRequest,
) -> Result<ReserveOutcome, StorageError> {
    let context = &request.context;
    let profile_id = ledger::bind_profile(tx, &context.profile_id)?;
    let normalized = model::normalize_context(context)?;
    let now_ms = validate_now(request.now_ms)?;
    ledger::ensure_schema(tx, &profile_id)?;

    if let Some(existing) = ledger::load_reservation(
        tx,
        &profile_id,
        &context.owner_id,
        &context.method,
        &context.operation_key,
    )? {
        if existing.material_digest != normalized.material_digest {
            return Err(invalid(
                "operation key reused with different material parameters",
            ));
        }
        return Ok(ReserveOutcome::Replay(existing.status()));
    }

    if context.revoked
        || context
            .binding
            .as_ref()
            .is_some_and(|binding| binding.revoked)
    {
        return Err(invalid("budget authority or binding is revoked"));
    }
    ledger::ensure_monotonic(tx, &profile_id, now_ms)?;

    let mut accounts = Vec::with_capacity(normalized.accounts.len());
    for account in &normalized.accounts {
        let stored = ledger::ensure_account(tx, &profile_id, account)?;
        if stored.locked {
            return Err(invalid("budget account is locked by a dispute"));
        }
        accounts.push(stored);
    }

    for stored in &accounts {
        match model::check_operation_window(
            stored.limit,
            stored.started_at_ms,
            stored.expires_at_ms,
            now_ms,
            normalized.max_price.wall_time_ms,
        )? {
            model::WindowCheck::Fits => {}
            model::WindowCheck::BeforeStart => {
                return Err(invalid("operation starts before fixed ancestor start"));
            }
            model::WindowCheck::Expired => {
                return Err(invalid("operation exceeds fixed ancestor wall-time window"));
            }
        }
        if stored.kind == AccountKind::Binding && !normalized.max_price.fits_within(stored.limit) {
            return Err(invalid("binding single-request limit exceeded"));
        }
        let reserved = ledger::active_reserved(tx, &profile_id, stored.kind, &stored.account_id)?;
        if !model::cumulative_fits(stored.spent, reserved, normalized.max_price, stored.limit)? {
            return Err(invalid("cumulative budget limit exceeded"));
        }
    }

    ledger::insert_reservation(
        tx,
        &profile_id,
        context,
        normalized.max_price,
        &normalized.material_digest,
        now_ms,
        &normalized.accounts,
    )?;
    ledger::write_last_time(tx, &profile_id, now_ms)?;
    Ok(ReserveOutcome::Reserved(ReservationStatus {
        state: ReservationState::Reserved,
        actual: None,
        dispute: None,
    }))
}

/// Re-validates fresh trusted context and deadline, then persists the possible-send marker.
///
/// Only the transition from `Reserved` to `PossibleSend` writes the marker. A context mismatch
/// is rejected; revocation, expiry, lock, or narrowed limits deny the transition without writing
/// a marker. Repeating on an already marked reservation returns `AlreadyMarked` without creating
/// another reservation or send permission.
pub fn mark_possible_send(
    tx: &mut StorageTx<'_>,
    request: &MarkPossibleSendRequest,
) -> Result<SendOutcome, StorageError> {
    let context = &request.context;
    let profile_id = ledger::bind_profile(tx, &context.profile_id)?;
    let normalized = model::normalize_context(context)?;
    let now_ms = validate_now(request.now_ms)?;
    ledger::ensure_schema(tx, &profile_id)?;

    let Some(existing) = ledger::load_reservation(
        tx,
        &profile_id,
        &context.owner_id,
        &context.method,
        &context.operation_key,
    )?
    else {
        return Err(invalid("unknown budget reservation"));
    };
    if existing.material_digest != normalized.material_digest {
        return Err(invalid("fresh context does not match reserved material"));
    }
    match existing.state {
        ReservationState::PossibleSend => return Ok(SendOutcome::AlreadyMarked),
        ReservationState::Reserved => {}
        _ => return Ok(SendOutcome::Denied(SendDenyReason::NotReserved)),
    }
    match validate_active_coverage(
        tx,
        &profile_id,
        context,
        &normalized,
        existing.request_max,
        now_ms,
    ) {
        Ok(_) => {}
        Err(CoverageRejection::Revoked) => return Ok(SendOutcome::Denied(SendDenyReason::Revoked)),
        Err(CoverageRejection::Expired) => return Ok(SendOutcome::Denied(SendDenyReason::Expired)),
        Err(CoverageRejection::AccountLocked) => {
            return Ok(SendOutcome::Denied(SendDenyReason::AccountLocked))
        }
        Err(CoverageRejection::LimitExceeded) => {
            return Ok(SendOutcome::Denied(SendDenyReason::LimitExceeded))
        }
        Err(CoverageRejection::Invalid(err)) => return Err(err),
    }
    ledger::mark_possible_send(
        tx,
        &profile_id,
        &context.owner_id,
        &context.method,
        &context.operation_key,
        now_ms,
    )?;
    ledger::write_last_time(tx, &profile_id, now_ms)?;
    Ok(SendOutcome::Marked)
}

fn validate_active_coverage(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    context: &TrustedBudgetContext,
    normalized: &model::NormalizedContext,
    request_max: BudgetUsage,
    now_ms: u64,
) -> Result<ActiveCoverage, CoverageRejection> {
    if context.revoked
        || context
            .binding
            .as_ref()
            .is_some_and(|binding| binding.revoked)
    {
        return Err(CoverageRejection::Revoked);
    }
    let keys = ledger::reservation_account_keys(
        tx,
        profile_id,
        &context.owner_id,
        &context.method,
        &context.operation_key,
    )
    .map_err(CoverageRejection::Invalid)?;
    let mut expected: Vec<(AccountKind, String)> = normalized
        .accounts
        .iter()
        .map(|account| (account.kind, account.account_id.clone()))
        .collect();
    expected.sort();
    let mut actual = keys.clone();
    actual.sort();
    if actual != expected {
        return Err(CoverageRejection::Invalid(invalid(
            "reservation account set does not match normalized context",
        )));
    }
    let mut accounts = Vec::with_capacity(keys.len());
    for (kind, account_id) in &keys {
        let Some(stored) = ledger::load_account(tx, profile_id, *kind, account_id)
            .map_err(CoverageRejection::Invalid)?
        else {
            return Err(CoverageRejection::Invalid(invalid(
                "reservation account missing",
            )));
        };
        accounts.push(stored);
    }
    if accounts.iter().any(|account| account.locked) {
        return Err(CoverageRejection::AccountLocked);
    }
    for account in &accounts {
        match model::check_operation_window(
            account.limit,
            account.started_at_ms,
            account.expires_at_ms,
            now_ms,
            request_max.wall_time_ms,
        )
        .map_err(CoverageRejection::Invalid)?
        {
            model::WindowCheck::Fits => {}
            model::WindowCheck::BeforeStart | model::WindowCheck::Expired => {
                return Err(CoverageRejection::Expired);
            }
        }
        let reserved = ledger::active_reserved(tx, profile_id, account.kind, &account.account_id)
            .map_err(CoverageRejection::Invalid)?;
        if !ledger::active_covers_limit(account.spent, reserved, account.limit)
            .map_err(CoverageRejection::Invalid)?
        {
            return Err(CoverageRejection::LimitExceeded);
        }
        if account.kind == AccountKind::Binding && !request_max.fits_within(account.limit) {
            return Err(CoverageRejection::LimitExceeded);
        }
    }
    ledger::ensure_monotonic(tx, profile_id, now_ms).map_err(CoverageRejection::Invalid)?;

    let mut binding_usage_excluding_self = None;
    let mut binding_deadline_ms = None;
    if context.binding.is_some() {
        let Some(binding_account) = accounts
            .iter()
            .find(|account| account.kind == AccountKind::Binding)
        else {
            return Err(CoverageRejection::Invalid(invalid(
                "reservation binding account missing",
            )));
        };
        let usage =
            ledger::usage_including_spent(tx, profile_id, binding_account, Some(request_max))
                .map_err(CoverageRejection::Invalid)?;
        let deadline = model::effective_deadline(
            binding_account.limit,
            binding_account.started_at_ms,
            binding_account.expires_at_ms,
        )
        .map_err(CoverageRejection::Invalid)?;
        binding_usage_excluding_self = Some(usage);
        binding_deadline_ms = Some(deadline);
    }
    Ok(ActiveCoverage {
        binding_usage_excluding_self,
        binding_deadline_ms,
    })
}

fn coverage_error(rejection: CoverageRejection) -> StorageError {
    match rejection {
        CoverageRejection::Revoked => invalid("budget authority or binding is revoked"),
        CoverageRejection::Expired => invalid("reservation exceeds fixed wall-time window"),
        CoverageRejection::AccountLocked => invalid("budget account is locked by a dispute"),
        CoverageRejection::LimitExceeded => {
            invalid("existing reservation no longer fits current limits")
        }
        CoverageRejection::Invalid(err) => err,
    }
}

/// Read-only preflight sum of `spent + active reserved/possible_send` for a binding account.
///
/// If `lookup` names an active reservation of this exact profile scope attached to this exact
/// `binding_id`, its own active hold is excluded. Spent amounts, other scopes, other bindings,
/// and inactive reservations are never subtracted. `wall_time_ms` is always `0`. A missing
/// binding account yields zero usage; a locked account is rejected. This is not admission.
pub fn binding_usage_excluding_self(
    tx: &mut StorageTx<'_>,
    lookup: &OperationLookup,
    binding_id: &str,
) -> Result<BudgetUsage, StorageError> {
    let profile_id = ledger::bind_profile(tx, &lookup.profile_id)?;
    validate_scope(
        &lookup.owner_id,
        &lookup.profile_id,
        &lookup.method,
        &lookup.operation_key,
    )?;
    model::validate_account_id(binding_id)?;
    ledger::verify_schema(tx, &profile_id)?;
    let Some(account) = ledger::load_account(tx, &profile_id, AccountKind::Binding, binding_id)?
    else {
        return Ok(BudgetUsage::default());
    };
    if account.locked {
        return Err(invalid("budget account is locked by a dispute"));
    }
    let mut exclude_self = None;
    if let Some(reservation) = ledger::load_reservation(
        tx,
        &profile_id,
        &lookup.owner_id,
        &lookup.method,
        &lookup.operation_key,
    )? {
        if matches!(
            reservation.state,
            ReservationState::Reserved | ReservationState::PossibleSend
        ) {
            let keys = ledger::reservation_account_keys(
                tx,
                &profile_id,
                &lookup.owner_id,
                &lookup.method,
                &lookup.operation_key,
            )?;
            if keys
                .iter()
                .any(|(kind, id)| *kind == AccountKind::Binding && id == binding_id)
            {
                exclude_self = Some(reservation.request_max);
            }
        }
    }
    ledger::usage_including_spent(tx, &profile_id, &account, exclude_self)
}

/// Re-validates fresh trusted context and returns read-only coverage for an active reservation.
///
/// Only `Reserved` and `PossibleSend` reservations are covered. Fingerprint, revocation, full
/// account-key correspondence, account existence, locks, deadlines/versions, cumulative limits
/// including the existing hold, binding single-request cap, and monotonic time are re-checked
/// without writing markers, clock updates, permissions, or any state. Missing/expired/locked/
/// limit-narrowed or settled/cancelled reservations return an error. Duplicate effect and
/// payment prevention for retries remains the responsibility of `#107`.
pub fn check_coverage(
    tx: &mut StorageTx<'_>,
    request: &MarkPossibleSendRequest,
) -> Result<BudgetCoverage, StorageError> {
    let context = &request.context;
    let profile_id = ledger::bind_profile(tx, &context.profile_id)?;
    let normalized = model::normalize_context(context)?;
    let now_ms = validate_now(request.now_ms)?;
    ledger::verify_schema(tx, &profile_id)?;
    let Some(existing) = ledger::load_reservation(
        tx,
        &profile_id,
        &context.owner_id,
        &context.method,
        &context.operation_key,
    )?
    else {
        return Err(invalid("unknown budget reservation"));
    };
    if existing.material_digest != normalized.material_digest {
        return Err(invalid("fresh context does not match reserved material"));
    }
    if !matches!(
        existing.state,
        ReservationState::Reserved | ReservationState::PossibleSend
    ) {
        return Err(invalid("reservation is not active for budget coverage"));
    }
    let coverage = validate_active_coverage(
        tx,
        &profile_id,
        context,
        &normalized,
        existing.request_max,
        now_ms,
    )
    .map_err(coverage_error)?;
    Ok(BudgetCoverage {
        state: existing.state,
        binding_usage_excluding_self: coverage.binding_usage_excluding_self,
        binding_deadline_ms: coverage.binding_deadline_ms,
    })
}

/// Records confirmed actual usage or reconciliation, without requiring fresh authority.
///
/// A duplicate confirmation for an already settled reservation is idempotent
/// (`AlreadySettled`). Overrun, missing send marker, confirmation after release, or conflicting
/// duplicate confirmation persistently marks the reservation `Disputed` and locks all affected
/// accounts; conflicting ACKs retain the component-wise maximum and charge only the positive
/// cumulative delta once. This returns `Ok(Disputed(_))` so the caller can commit the durable
/// lock. The expense is recorded once and never doubled by duplicate ACKs.
pub fn confirm_usage(
    tx: &mut StorageTx<'_>,
    request: &ConfirmUsageRequest,
) -> Result<ConfirmOutcome, StorageError> {
    let profile_id = ledger::bind_profile(tx, &request.profile_id)?;
    validate_scope(
        &request.owner_id,
        &request.profile_id,
        &request.method,
        &request.operation_key,
    )?;
    validate_evidence_id(&request.confirmation_id)?;
    let actual = request.actual.validate()?;
    let now_ms = validate_now(request.now_ms)?;
    ledger::ensure_schema(tx, &profile_id)?;

    let Some(existing) = ledger::load_reservation(
        tx,
        &profile_id,
        &request.owner_id,
        &request.method,
        &request.operation_key,
    )?
    else {
        return Err(invalid("unknown budget reservation"));
    };
    let keys = ledger::reservation_account_keys(
        tx,
        &profile_id,
        &request.owner_id,
        &request.method,
        &request.operation_key,
    )?;
    let scope = ledger::ScopeRef {
        profile_id: &profile_id,
        owner_id: &request.owner_id,
        method: &request.method,
        operation_key: &request.operation_key,
    };

    match existing.state {
        ReservationState::Disputed => {
            let base = existing.actual.unwrap_or_default();
            let conservative = base.conservative_max(actual);
            if existing.actual == Some(conservative) {
                return Ok(ConfirmOutcome::Disputed(existing.status()));
            }
            let default_reason = existing
                .dispute
                .unwrap_or(DisputeReason::ConflictingConfirmation);
            apply_conservative_confirmation(tx, scope, &keys, &existing, default_reason, request)
        }
        ReservationState::Settled => {
            let same_confirmation = existing.actual == Some(actual)
                && existing.confirmation_id.as_deref() == Some(request.confirmation_id.as_str());
            if same_confirmation {
                return Ok(ConfirmOutcome::AlreadySettled(existing.status()));
            }
            apply_conservative_confirmation(
                tx,
                scope,
                &keys,
                &existing,
                DisputeReason::ConflictingConfirmation,
                request,
            )
        }
        ReservationState::PossibleSend => {
            ledger::ensure_monotonic(tx, &profile_id, now_ms)?;
            let within_bound = actual.fits_within(existing.request_max);
            let overflow = ledger::charge_accounts(tx, &profile_id, &keys, actual)?;
            if within_bound && !overflow {
                ledger::mark_settled(tx, scope, actual, &request.confirmation_id, now_ms)?;
                ledger::write_last_time(tx, &profile_id, now_ms)?;
                Ok(ConfirmOutcome::Settled(ReservationStatus {
                    state: ReservationState::Settled,
                    actual: Some(actual),
                    dispute: None,
                }))
            } else {
                let reason = if within_bound {
                    DisputeReason::ArithmeticOverflow
                } else {
                    DisputeReason::Overrun
                };
                ledger::mark_disputed_with_actual(
                    tx,
                    scope,
                    actual,
                    &request.confirmation_id,
                    reason,
                    now_ms,
                )?;
                ledger::lock_accounts(tx, &profile_id, &keys, reason)?;
                ledger::write_last_time(tx, &profile_id, now_ms)?;
                Ok(ConfirmOutcome::Disputed(ReservationStatus {
                    state: ReservationState::Disputed,
                    actual: Some(actual),
                    dispute: Some(reason),
                }))
            }
        }
        ReservationState::Reserved | ReservationState::Cancelled => {
            ledger::ensure_monotonic(tx, &profile_id, now_ms)?;
            let overflow = ledger::charge_accounts(tx, &profile_id, &keys, actual)?;
            let default_reason = if existing.state == ReservationState::Reserved {
                DisputeReason::ConfirmationBeforeSendMarker
            } else {
                DisputeReason::ConfirmationAfterRelease
            };
            let reason = if overflow {
                DisputeReason::ArithmeticOverflow
            } else {
                default_reason
            };
            ledger::mark_disputed_with_actual(
                tx,
                scope,
                actual,
                &request.confirmation_id,
                reason,
                now_ms,
            )?;
            ledger::lock_accounts(tx, &profile_id, &keys, reason)?;
            ledger::write_last_time(tx, &profile_id, now_ms)?;
            Ok(ConfirmOutcome::Disputed(ReservationStatus {
                state: ReservationState::Disputed,
                actual: Some(actual),
                dispute: Some(reason),
            }))
        }
    }
}

fn apply_conservative_confirmation(
    tx: &mut StorageTx<'_>,
    scope: ledger::ScopeRef<'_>,
    keys: &[(AccountKind, String)],
    existing: &ledger::StoredReservation,
    default_reason: DisputeReason,
    request: &ConfirmUsageRequest,
) -> Result<ConfirmOutcome, StorageError> {
    let base = existing.actual.unwrap_or_default();
    let conservative = base.conservative_max(request.actual);
    let delta = base.cumulative_delta_to(conservative);
    let now_ms = request.now_ms;
    ledger::ensure_monotonic(tx, scope.profile_id, now_ms)?;
    let overflow = if delta.has_cumulative() {
        ledger::charge_accounts(tx, scope.profile_id, keys, delta)?
    } else {
        false
    };
    let reason = if overflow {
        DisputeReason::ArithmeticOverflow
    } else {
        default_reason
    };
    if existing.actual != Some(conservative) {
        ledger::mark_disputed_conservative(
            tx,
            scope,
            conservative,
            &request.confirmation_id,
            reason,
            now_ms,
        )?;
    } else {
        ledger::mark_disputed_preserve(
            tx,
            scope.profile_id,
            scope.owner_id,
            scope.method,
            scope.operation_key,
            reason,
            now_ms,
        )?;
    }
    ledger::lock_accounts(tx, scope.profile_id, keys, reason)?;
    ledger::write_last_time(tx, scope.profile_id, now_ms)?;
    Ok(ConfirmOutcome::Disputed(ReservationStatus {
        state: ReservationState::Disputed,
        actual: Some(conservative),
        dispute: Some(reason),
    }))
}

/// Releases a reservation only with proof of no send/effect; otherwise retains the reserve.
///
/// `BeforeSend` releases `Reserved` but returns `HeldUnknown` for `PossibleSend`.
/// `ReconciledNoEffect` releases either `Reserved` or `PossibleSend` after reconciliation proves
/// no recipient effect. Contradiction with already settled spend persistently disputes/locks.
pub fn cancel_reservation(
    tx: &mut StorageTx<'_>,
    request: &CancelReservationRequest,
) -> Result<CancelOutcome, StorageError> {
    let profile_id = ledger::bind_profile(tx, &request.profile_id)?;
    validate_scope(
        &request.owner_id,
        &request.profile_id,
        &request.method,
        &request.operation_key,
    )?;
    let evidence = match &request.proof {
        CancelProof::BeforeSend => "before_send".to_owned(),
        CancelProof::ReconciledNoEffect { evidence_id } => {
            validate_evidence_id(evidence_id)?;
            evidence_id.clone()
        }
    };
    let now_ms = validate_now(request.now_ms)?;
    ledger::ensure_schema(tx, &profile_id)?;

    let Some(existing) = ledger::load_reservation(
        tx,
        &profile_id,
        &request.owner_id,
        &request.method,
        &request.operation_key,
    )?
    else {
        return Err(invalid("unknown budget reservation"));
    };

    match existing.state {
        ReservationState::Reserved => {
            ledger::ensure_monotonic(tx, &profile_id, now_ms)?;
            ledger::mark_cancelled(
                tx,
                &profile_id,
                &request.owner_id,
                &request.method,
                &request.operation_key,
                &evidence,
                now_ms,
            )?;
            ledger::write_last_time(tx, &profile_id, now_ms)?;
            Ok(CancelOutcome::Released(ReservationStatus {
                state: ReservationState::Cancelled,
                actual: None,
                dispute: None,
            }))
        }
        ReservationState::PossibleSend => match &request.proof {
            CancelProof::BeforeSend => Ok(CancelOutcome::HeldUnknown(existing.status())),
            CancelProof::ReconciledNoEffect { .. } => {
                ledger::ensure_monotonic(tx, &profile_id, now_ms)?;
                ledger::mark_cancelled(
                    tx,
                    &profile_id,
                    &request.owner_id,
                    &request.method,
                    &request.operation_key,
                    &evidence,
                    now_ms,
                )?;
                ledger::write_last_time(tx, &profile_id, now_ms)?;
                Ok(CancelOutcome::Released(ReservationStatus {
                    state: ReservationState::Cancelled,
                    actual: None,
                    dispute: None,
                }))
            }
        },
        ReservationState::Cancelled => Ok(CancelOutcome::AlreadyReleased(existing.status())),
        ReservationState::Settled => {
            let keys = ledger::reservation_account_keys(
                tx,
                &profile_id,
                &request.owner_id,
                &request.method,
                &request.operation_key,
            )?;
            ledger::ensure_monotonic(tx, &profile_id, now_ms)?;
            ledger::mark_disputed_preserve(
                tx,
                &profile_id,
                &request.owner_id,
                &request.method,
                &request.operation_key,
                DisputeReason::ConflictingCancellation,
                now_ms,
            )?;
            ledger::lock_accounts(
                tx,
                &profile_id,
                &keys,
                DisputeReason::ConflictingCancellation,
            )?;
            ledger::write_last_time(tx, &profile_id, now_ms)?;
            Ok(CancelOutcome::Disputed(ReservationStatus {
                state: ReservationState::Disputed,
                actual: existing.actual,
                dispute: Some(DisputeReason::ConflictingCancellation),
            }))
        }
        ReservationState::Disputed => Ok(CancelOutcome::Disputed(existing.status())),
    }
}

/// Returns persisted status for a scoped operation key, or `None` if no reservation exists.
pub fn reservation_status(
    tx: &mut StorageTx<'_>,
    lookup: &OperationLookup,
) -> Result<Option<ReservationStatus>, StorageError> {
    let profile_id = ledger::bind_profile(tx, &lookup.profile_id)?;
    validate_scope(
        &lookup.owner_id,
        &lookup.profile_id,
        &lookup.method,
        &lookup.operation_key,
    )?;
    ledger::ensure_schema(tx, &profile_id)?;
    Ok(ledger::load_reservation(
        tx,
        &profile_id,
        &lookup.owner_id,
        &lookup.method,
        &lookup.operation_key,
    )?
    .map(|reservation| reservation.status()))
}

/// Reads ledger limit, spending, active reserve, availability, deadline, and lock state.
pub fn account_balance(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    account: &BudgetAccountRef,
) -> Result<Option<BudgetAccountBalance>, StorageError> {
    let profile_id = ledger::bind_profile(tx, profile_id)?;
    validate_profile_id(&profile_id)?;
    model::validate_account_id(&account.account_id)?;
    ledger::ensure_schema(tx, &profile_id)?;
    let Some(stored) = ledger::load_account(tx, &profile_id, account.kind, &account.account_id)?
    else {
        return Ok(None);
    };
    Ok(Some(ledger::create_balance(tx, &profile_id, &stored)?))
}
