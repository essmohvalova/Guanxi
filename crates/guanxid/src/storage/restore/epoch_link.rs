//! Internal `pub(crate)` bridge connecting `#108` monotonic profile generation epochs to `#106`
//! (`finalgate`) admission and `#107` (`dispatch`) delivery/reconciliation on the single SQLCipher
//! transaction (`StorageTx`).
//!
//! # Invariants
//! - Zero in-memory epoch caching: every check reads `restore_meta` / `restore_boot` directly
//!   inside the caller's open `StorageTx` via `schema::load_state` and `check_epoch_tx`.
//! - Zero public API expansion, zero second writer, zero second rollback mechanism.
//! - Dispatch generation synchronization strictly delegates to `dispatch::advance_generation_tx`.
//! - Missing or partial restore migration fails closed whenever an operation claims a generation
//!   epoch, when `EpochCheckedDispatchGuard::new` runs, when any `restore_*` table exists, or when
//!   prior restore/generation history exists. Completely uninitialized legacy profiles with no
//!   expected generation and no restore/generation history continue to work (including through
//!   `EpochCheckedDispatchGuard::new_for_dispatch`).
//! - Already-started `#107` attempts keep authorized settlement (`confirm_usage`) and proven
//!   no-effect reconciliation (`cancel_reservation`) available after rollback or closed admission.

use std::sync::Arc;

use guanxi_contract::is_js_safe_u64;

use crate::authorization::{CedarAuthorizer, PolicyClock, PolicyStore};
use crate::storage::atomic::TrustedContext;
use crate::storage::dispatch::{
    self, AttemptFacts, CancelReservation, CoverageOutcome, DispatchGuard, EpochDecision,
    MarkPossibleSend, MarkPossibleSendOutcome, RetryCoverageRequest, UsageConfirmation,
    Verification, DISPATCH_SCHEMA_VERSION,
};
use crate::storage::finalgate::{self, CommittedAdmission, FinalAdmissionRequest};
use crate::storage::trust::{DestinationTrustHmacKey, TrustFreshness};
use crate::storage::{AdmissionGate, SqlValue, StorageError, StorageTx};

use super::lifecycle::check_epoch_tx;
use super::schema;
use super::service::{RESTORE_METHOD_SWITCH, RESTORE_OUTBOX_TOPIC};
use super::types::{fail, TrustedChannel};

const RESTORE_TABLE_COUNT_SQL: &str = "SELECT COUNT(*) FROM main.sqlite_schema
 WHERE type = 'table' AND name IN (
     'restore_meta', 'restore_boot', 'restore_build', 'restore_artifact', 'restore_journal'
 );";

const DISPATCH_TABLE_COUNT_SQL: &str = "SELECT COUNT(*) FROM main.sqlite_schema
 WHERE type = 'table' AND name IN (
     '_guanxi_dispatch_meta', 'dispatch_events', 'dispatch_attempts', 'dispatch_settlements'
 );";

const DISPATCH_TABLE_COUNT: i64 = 4;

/// Expected `#108` profile generation and monotonic epoch carried by a caller-bound request or
/// deferred consent.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpectedGeneration<'a> {
    pub generation_id: &'a str,
    pub generation_epoch: u64,
}

fn restore_tables_present_tx(tx: &StorageTx<'_>) -> Result<i64, StorageError> {
    tx.query_row(RESTORE_TABLE_COUNT_SQL, &[])?.get_i64(0)
}

fn require_core_restore_tables_tx(tx: &StorageTx<'_>) -> Result<(), StorageError> {
    if !schema::table_exists(tx, "restore_meta")? {
        return Err(fail("not_initialized"));
    }
    if !schema::table_exists(tx, "restore_boot")?
        || !schema::table_exists(tx, "restore_build")?
        || !schema::table_exists(tx, "restore_artifact")?
    {
        return Err(fail("state_corrupt"));
    }
    Ok(())
}

fn read_dispatch_generation_if_present_tx(tx: &StorageTx<'_>) -> Result<Option<u64>, StorageError> {
    let tables = tx.query_row(DISPATCH_TABLE_COUNT_SQL, &[])?.get_i64(0)?;
    if tables == 0 {
        return Ok(None);
    }
    if tables != DISPATCH_TABLE_COUNT {
        return Err(fail("state_corrupt"));
    }
    let meta_count = tx
        .query_row(
            "SELECT COUNT(*) FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
            &[],
        )?
        .get_i64(0)?;
    if meta_count != 1 {
        return Err(fail("state_corrupt"));
    }
    let row = tx.query_row(
        "SELECT schema_version, generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
        &[],
    )?;
    if row.get_i64(0)? != i64::from(DISPATCH_SCHEMA_VERSION) {
        return Err(fail("state_corrupt"));
    }
    let generation = u64::try_from(row.get_i64(1)?).map_err(|_| fail("state_corrupt"))?;
    if generation == 0 || !is_js_safe_u64(generation) {
        return Err(fail("state_corrupt"));
    }
    Ok(Some(generation))
}

fn has_prior_restore_records_tx(tx: &StorageTx<'_>) -> Result<bool, StorageError> {
    if schema::table_exists(tx, "atomic_authority")? {
        let auth_rows = tx
            .query_row(
                "SELECT COUNT(*) FROM atomic_authority WHERE method = ?1;",
                &[SqlValue::Text(RESTORE_METHOD_SWITCH.to_owned())],
            )?
            .get_i64(0)?;
        if auth_rows > 0 {
            return Ok(true);
        }
    }
    if schema::table_exists(tx, "atomic_receipts")? {
        let receipt_rows = tx
            .query_row(
                "SELECT COUNT(*) FROM atomic_receipts WHERE method = ?1;",
                &[SqlValue::Text(RESTORE_METHOD_SWITCH.to_owned())],
            )?
            .get_i64(0)?;
        if receipt_rows > 0 {
            return Ok(true);
        }
    }
    if schema::table_exists(tx, "atomic_outbox")? {
        let outbox_rows = tx
            .query_row(
                "SELECT COUNT(*) FROM atomic_outbox WHERE topic = ?1;",
                &[SqlValue::Text(RESTORE_OUTBOX_TOPIC.to_owned())],
            )?
            .get_i64(0)?;
        if outbox_rows > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_prior_generation_history_tx(tx: &StorageTx<'_>) -> Result<bool, StorageError> {
    if let Some(dispatch_gen) = read_dispatch_generation_if_present_tx(tx)? {
        if dispatch_gen > 1 {
            return Ok(true);
        }
        let advanced_events = tx
            .query_row(
                "SELECT COUNT(*) FROM dispatch_events WHERE generation > 1;",
                &[],
            )?
            .get_i64(0)?;
        if advanced_events > 0 {
            return Ok(true);
        }
    }
    has_prior_restore_records_tx(tx)
}

fn verify_epoch_internal_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    expected_generation_id: Option<&str>,
    expected_epoch: Option<u64>,
    require_initialized: bool,
) -> Result<Option<u64>, StorageError> {
    let restore_count = restore_tables_present_tx(tx)?;
    if restore_count == 0 {
        if require_initialized || has_prior_generation_history_tx(tx)? {
            return Err(fail("not_initialized"));
        }
        return Ok(None);
    }
    require_core_restore_tables_tx(tx)?;
    let channel = TrustedChannel::new(ctx.profile_id().clone(), ctx.owner_id())?;
    let state = schema::load_state(tx, &channel)?;
    let gen_id = expected_generation_id.unwrap_or(state.active_generation_id.as_str());
    let epoch = expected_epoch.unwrap_or(state.generation_epoch);
    check_epoch_tx(tx, &channel, gen_id, epoch)?;
    if let Some(dispatch_gen) = read_dispatch_generation_if_present_tx(tx)? {
        if dispatch_gen > state.generation_epoch {
            return Err(fail("state_corrupt"));
        }
        if dispatch_gen < state.generation_epoch {
            return Err(fail("fencing_conflict"));
        }
    }
    Ok(Some(state.generation_epoch))
}

/// Verifies the single durable `#108` epoch inside the caller's `StorageTx` for `#106` admission.
///
/// Returns `Ok(None)` only for a genuinely uninitialized legacy profile when `expected` is `None`
/// and no partial restore schema or prior restore/generation history exists. Returns
/// `Ok(Some(active_epoch))` when `#108` is initialized, confirmed open, not protected, consistent
/// with `_guanxi_dispatch_meta` (if present), and matches `expected` (when provided).
pub(crate) fn verify_admission_epoch_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    expected: Option<ExpectedGeneration<'_>>,
) -> Result<Option<u64>, StorageError> {
    let (expected_gen_id, expected_epoch, require_initialized) = match expected {
        Some(exp) => (Some(exp.generation_id), Some(exp.generation_epoch), true),
        None => (None, None, false),
    };
    verify_epoch_internal_tx(
        tx,
        ctx,
        expected_gen_id,
        expected_epoch,
        require_initialized,
    )
}

/// Advances `_guanxi_dispatch_meta.generation` via `dispatch::advance_generation_tx` to match the
/// persisted `#108` `restore_meta.generation_epoch` inside the same `StorageTx`.
///
/// Returns `Ok(())` immediately if dispatch tables are not migrated or already match. Fails closed
/// on partial dispatch schema or when dispatch generation exceeds the restore epoch.
pub(crate) fn sync_dispatch_generation_if_present_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    now_ms: u64,
) -> Result<(), StorageError> {
    let channel = TrustedChannel::new(ctx.profile_id().clone(), ctx.owner_id())?;
    require_core_restore_tables_tx(tx)?;
    let state = schema::load_state(tx, &channel)?;
    let Some(dispatch_gen) = read_dispatch_generation_if_present_tx(tx)? else {
        return Ok(());
    };
    if dispatch_gen == state.generation_epoch {
        return Ok(());
    }
    if dispatch_gen > state.generation_epoch {
        return Err(fail("state_corrupt"));
    }
    match dispatch::advance_generation_tx(tx, ctx, dispatch_gen, state.generation_epoch, now_ms)? {
        EpochDecision::Advanced => Ok(()),
        EpochDecision::Refused(_) => Err(fail("fencing_conflict")),
    }
}

/// Advances `_guanxi_dispatch_meta.generation` via `dispatch::advance_generation_tx` without
/// allowing a service caller to bypass or outrun an initialized `#108` `restore_meta` epoch.
///
/// Uninitialized legacy profiles with no `restore_*` tables and no prior restore records keep
/// using `dispatch::advance_generation_tx`. Partial restore schemas, dropped restore tables with
/// prior restore records, or a dispatch generation ahead of `restore_meta.generation_epoch` fail
/// closed.
pub(crate) fn advance_dispatch_generation_checked_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    expected_generation: u64,
    new_generation: u64,
    now_ms: u64,
) -> Result<EpochDecision, StorageError> {
    let restore_count = restore_tables_present_tx(tx)?;
    if restore_count == 0 {
        if has_prior_restore_records_tx(tx)? {
            return Err(fail("not_initialized"));
        }
        return dispatch::advance_generation_tx(
            tx,
            ctx,
            expected_generation,
            new_generation,
            now_ms,
        );
    }
    require_core_restore_tables_tx(tx)?;
    let channel = TrustedChannel::new(ctx.profile_id().clone(), ctx.owner_id())?;
    let state = schema::load_state(tx, &channel)?;
    let Some(dispatch_gen) = read_dispatch_generation_if_present_tx(tx)? else {
        return dispatch::advance_generation_tx(
            tx,
            ctx,
            expected_generation,
            new_generation,
            now_ms,
        );
    };
    if dispatch_gen > state.generation_epoch {
        return Err(fail("state_corrupt"));
    }
    if expected_generation == 0
        || new_generation <= expected_generation
        || !is_js_safe_u64(new_generation)
        || !is_js_safe_u64(now_ms)
    {
        return Ok(EpochDecision::Refused("invalid_generation"));
    }
    if new_generation != state.generation_epoch {
        return Ok(EpochDecision::Refused("restore_epoch_mismatch"));
    }
    dispatch::advance_generation_tx(tx, ctx, expected_generation, new_generation, now_ms)
}

/// Runs `#106` `finalgate::admit_in_tx` bound to a caller-supplied `#108` generation and epoch.
///
/// Reuses `verify_admission_epoch_tx` (no cached epoch, no second check implementation) and fails
/// closed if restore migration is absent or if the generation/epoch does not match live DB state.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn admit_with_epoch_in_tx(
    tx: &mut StorageTx<'_>,
    policy_store: &PolicyStore,
    authorizer: &Arc<CedarAuthorizer>,
    admission_gate: &AdmissionGate,
    clock: &dyn PolicyClock,
    hmac_key: &DestinationTrustHmacKey,
    request: &FinalAdmissionRequest,
    freshness: TrustFreshness,
    initial_pin: Option<(&str, u64)>,
    expected_generation: ExpectedGeneration<'_>,
) -> Result<CommittedAdmission, StorageError> {
    let trust_ctx = TrustedContext::new(
        request.channel.owner.user_id.clone(),
        request.channel.profile_id.clone(),
        request.authority_revision,
    )
    .map_err(|_| fail("invalid_actor"))?;
    verify_admission_epoch_tx(tx, &trust_ctx, Some(expected_generation))?;
    finalgate::admit_in_tx(
        tx,
        policy_store,
        authorizer,
        admission_gate,
        clock,
        hmac_key,
        request,
        freshness,
        initial_pin,
        #[cfg(test)]
        None,
    )
}

fn verify_dispatch_event_epoch_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
    event_id: &str,
    expected_generation: Option<u64>,
    require_initialized: bool,
) -> Result<(), StorageError> {
    let Some(active_epoch) =
        verify_epoch_internal_tx(tx, ctx, None, expected_generation, require_initialized)?
    else {
        return Ok(());
    };
    let scope = [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Text(method.to_owned()),
        SqlValue::Text(operation_key.to_owned()),
        SqlValue::Text(event_id.to_owned()),
    ];
    let present = tx
        .query_row(
            "SELECT COUNT(*) FROM dispatch_events
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
               AND operation_key = ?4 AND event_id = ?5;",
            &scope,
        )?
        .get_i64(0)?;
    if present != 1 {
        return Err(fail("dispatch_event_missing"));
    }
    let event_gen_i64 = tx
        .query_row(
            "SELECT generation FROM dispatch_events
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3
               AND operation_key = ?4 AND event_id = ?5;",
            &scope,
        )?
        .get_i64(0)?;
    let event_gen = u64::try_from(event_gen_i64).map_err(|_| fail("state_corrupt"))?;
    if event_gen == 0 || !is_js_safe_u64(event_gen) {
        return Err(fail("state_corrupt"));
    }
    if event_gen > active_epoch {
        return Err(fail("state_corrupt"));
    }
    if event_gen < active_epoch {
        return Err(fail("fencing_conflict"));
    }
    Ok(())
}

fn map_epoch_err_to_tag(err: StorageError) -> Result<&'static str, StorageError> {
    match &err {
        StorageError::TransactionFailed(msg) => match msg.strip_prefix("restore:") {
            Some("fencing_conflict") => Ok("fencing_conflict"),
            Some("admission_closed") => Ok("admission_closed"),
            Some("protected_mode") => Ok("protected_mode"),
            _ => Err(err),
        },
        _ => Err(err),
    }
}

/// `DispatchGuard` adapter enforcing the live `#108` epoch before starting or retrying a `#107`
/// external effect, reusing the exact same epoch reader as `#106`.
///
/// Settlement (`confirm_usage`) and no-effect reconciliation (`cancel_reservation`) remain
/// delegated without epoch/admission blocking so already-started attempts can always be resolved
/// without losing held reserves or duplicating charges.
#[allow(dead_code)]
pub(crate) struct EpochCheckedDispatchGuard<G> {
    channel: TrustedChannel,
    inner: G,
    require_initialized: bool,
}

#[allow(dead_code)]
impl<G> EpochCheckedDispatchGuard<G> {
    pub(crate) fn new(channel: TrustedChannel, inner: G) -> Self {
        Self {
            channel,
            inner,
            require_initialized: true,
        }
    }

    pub(crate) fn new_for_dispatch(channel: TrustedChannel, inner: G) -> Self {
        Self {
            channel,
            inner,
            require_initialized: false,
        }
    }

    pub(crate) fn inner_mut(&mut self) -> &mut G {
        &mut self.inner
    }

    fn check_scope(&self, owner_id: &str, profile_id: &str) -> Result<(), StorageError> {
        if profile_id != self.channel.profile_id().as_str() {
            return Err(StorageError::ProfileMismatch);
        }
        if owner_id != self.channel.actor_user_id() {
            return Err(fail("forbidden_owner"));
        }
        Ok(())
    }
}

impl<G: DispatchGuard> DispatchGuard for EpochCheckedDispatchGuard<G> {
    fn verify_attempt(
        &mut self,
        tx: &mut StorageTx<'_>,
        facts: &AttemptFacts<'_>,
    ) -> Result<Verification, StorageError> {
        self.check_scope(facts.owner_id, facts.profile_id)?;
        let ctx = TrustedContext::new(
            facts.owner_id,
            self.channel.profile_id().clone(),
            facts.authority_revision,
        )
        .map_err(|_| fail("invalid_actor"))?;
        if let Err(err) = verify_dispatch_event_epoch_tx(
            tx,
            &ctx,
            facts.method,
            facts.operation_key,
            facts.event_id,
            Some(facts.generation),
            self.require_initialized,
        ) {
            return Ok(Verification::Denied(map_epoch_err_to_tag(err)?));
        }
        self.inner.verify_attempt(tx, facts)
    }

    fn mark_possible_send(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &MarkPossibleSend<'_>,
    ) -> Result<MarkPossibleSendOutcome, StorageError> {
        self.check_scope(request.owner_id, request.profile_id)?;
        let ctx = TrustedContext::new(request.owner_id, self.channel.profile_id().clone(), 1)
            .map_err(|_| fail("invalid_actor"))?;
        if let Err(err) = verify_dispatch_event_epoch_tx(
            tx,
            &ctx,
            request.method,
            request.operation_key,
            request.event_id,
            None,
            self.require_initialized,
        ) {
            return Ok(MarkPossibleSendOutcome::Denied(map_epoch_err_to_tag(err)?));
        }
        self.inner.mark_possible_send(tx, request)
    }

    fn check_coverage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &RetryCoverageRequest<'_>,
    ) -> Result<CoverageOutcome, StorageError> {
        self.check_scope(request.owner_id, request.profile_id)?;
        let ctx = TrustedContext::new(request.owner_id, self.channel.profile_id().clone(), 1)
            .map_err(|_| fail("invalid_actor"))?;
        if let Err(err) = verify_dispatch_event_epoch_tx(
            tx,
            &ctx,
            request.method,
            request.operation_key,
            request.event_id,
            None,
            self.require_initialized,
        ) {
            return Ok(CoverageOutcome::NotCovered(map_epoch_err_to_tag(err)?));
        }
        self.inner.check_coverage(tx, request)
    }

    fn confirm_usage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &UsageConfirmation<'_>,
    ) -> Result<(), StorageError> {
        self.check_scope(request.owner_id, request.profile_id)?;
        self.inner.confirm_usage(tx, request)
    }

    fn cancel_reservation(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &CancelReservation<'_>,
    ) -> Result<(), StorageError> {
        self.check_scope(request.owner_id, request.profile_id)?;
        self.inner.cancel_reservation(tx, request)
    }
}

#[cfg(test)]
#[path = "epoch_link_tests.rs"]
mod tests;
