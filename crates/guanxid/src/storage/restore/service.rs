//! Writer-queued atomic generation rollback integrating `#108` with `#102` command primitives.
//!
//! Every rollback executes inside one single-owner [`ProfileWriter`] SQLCipher transaction via
//! the reserved [`WorkClass::Control`] lane ([`RestoreControlDispatcher`]):
//! `atomic::begin_command` -> owner/profile/state/watermark/Cedar checks -> replay or
//! `switch_tx_with_build` -> `restore_journal` -> `plan_command_usage` ->
//! `write_command_receipt` -> `plan_outbox_event`/`write_outbox_event` -> `commit_command_usage`.
//!
//! The rollback handler never rolls back `atomic_budget`, open reserves, `atomic_authority`
//! revocations, prior `atomic_receipts`, prior `atomic_outbox`, `atomic_journal`, external
//! `emergency_block`, or `PolicyStore` (Cedar). Admission always stays closed after a fresh
//! rollback, replay, or uncertain `COMMIT`.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use guanxi_contract::is_clean_identifier;
use guanxi_contract::rpc::MAX_FRAME_BYTES;
use serde::{Deserialize, Serialize};

use crate::authorization::{PolicyClock, PolicyStore};
use crate::rpc::{default_ok_result_byte_budget, fits_result_budget_with};
use crate::storage::atomic::{
    begin_command, commit_command_usage, plan_command_usage, plan_outbox_event,
    verify_command_access, write_command_receipt, write_outbox_event, CommandRequest, CommandStart,
    TrustedContext, ATOMIC_SCHEMA_VERSION,
};
use crate::storage::{
    AdmissionGate, CancelReason, OperationKey, ProfileId, ProfileStorage, ProfileTxHandler,
    ProfileWriter, QueueError, QueueMetricsSnapshot, SourceId, StorageError, StorageTx,
    SubmitOutcome, UncertaintyReason, WorkClass, WorkSpec, WriterCommand, WriterConfig,
    WriterHandle,
};

use super::boot::{boot_begin_tx, confirm_boot_tx};
use super::lifecycle::{check_epoch_tx, state_tx, switch_tx_with_build};
use super::schema::{self, JournalRow};
use super::types::{
    fail, safe_generation_id, BootDecision, RestoreMode, RestoreState, SwitchRequest,
    TrustedChannel, TrustedRecoveryAuthority,
};

/// Mutating command method registered in `atomic_authority` and `atomic_receipts`.
pub const RESTORE_METHOD_SWITCH: &str = "profile.restore.switch";
/// Outbox topic emitted once per committed generation rollback/switch.
pub const RESTORE_OUTBOX_TOPIC: &str = "profile.generation.switched";
const RESTORE_PARAMS_SCHEMA_VERSION: u32 = 1;
const MAX_POLICY_ID_LEN: usize = 128;

/// Read-only Cedar policy gate checked inside each rollback/confirm transaction.
///
/// Never mutates or rolls back `PolicyStore` state or revocations.
#[derive(Clone)]
pub struct RestorePolicyGate {
    policy_store: Arc<PolicyStore>,
    scope: String,
    action_id: String,
    clock: Arc<dyn PolicyClock>,
}

impl RestorePolicyGate {
    pub fn new(
        policy_store: Arc<PolicyStore>,
        scope: impl Into<String>,
        action_id: impl Into<String>,
        clock: Arc<dyn PolicyClock>,
    ) -> Result<Self, StorageError> {
        let scope = scope.into();
        let action_id = action_id.into();
        if !is_clean_identifier(&scope, MAX_POLICY_ID_LEN)
            || !is_clean_identifier(&action_id, MAX_POLICY_ID_LEN)
        {
            return Err(fail("invalid_policy_gate"));
        }
        Ok(Self {
            policy_store,
            scope,
            action_id,
            clock,
        })
    }

    pub(super) fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn verify_policy(&self) -> Result<(), StorageError> {
        let now_ms = self.clock.now_ms();
        let snapshot = self
            .policy_store
            .active_snapshot_for_scope(&self.scope, now_ms)
            .map_err(|_| fail("policy_denied"))?;
        if snapshot.revocations.is_request_revoked(
            &snapshot.generation.bundle_version,
            Some(&self.scope),
            None,
            None,
            &self.action_id,
        ) {
            return Err(fail("policy_denied"));
        }
        Ok(())
    }
}

impl fmt::Debug for RestorePolicyGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestorePolicyGate")
            .field("scope", &self.scope)
            .field("action_id", &self.action_id)
            .finish()
    }
}

/// Sanitized error returned by the queued restore command service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreCommandError {
    PolicyDenied,
    ProfileMismatch,
    ForbiddenOwner,
    FencingConflict,
    IdempotencyConflict,
    CapacityLimitExceeded,
    InvalidParams(&'static str),
    Restore(String),
    Queue(QueueError),
    Cancelled(CancelReason),
    Storage(StorageError),
}

impl fmt::Display for RestoreCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDenied => f.write_str("policy denied"),
            Self::ProfileMismatch => f.write_str("profile mismatch"),
            Self::ForbiddenOwner => f.write_str("forbidden owner"),
            Self::FencingConflict => f.write_str("fencing conflict"),
            Self::IdempotencyConflict => f.write_str("idempotency conflict"),
            Self::CapacityLimitExceeded => f.write_str("capacity limit exceeded"),
            Self::InvalidParams(msg) => write!(f, "invalid params: {msg}"),
            Self::Restore(code) => write!(f, "restore error: {code}"),
            Self::Queue(err) => write!(f, "writer queue error: {err}"),
            Self::Cancelled(reason) => write!(f, "cancelled before start: {reason:?}"),
            Self::Storage(err) => write!(f, "profile storage error: {err}"),
        }
    }
}

impl std::error::Error for RestoreCommandError {}

/// Durable receipt stored in `atomic_receipts.result_json` and returned on commit or replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReceipt {
    pub profile_id: String,
    pub previous_generation_id: String,
    pub previous_epoch: u64,
    pub active_generation_id: String,
    pub verified_generation_id: String,
    pub generation_epoch: u64,
    pub mode: String,
    pub admission_open: bool,
    pub target_digest_sha256: String,
    pub target_envelope_sha256: String,
    pub journal_seq: u64,
    pub outbox_event_id: String,
    pub epoch_still_current: bool,
}

/// Monotonic stage durations captured across queue admission, SQL execution, `COMMIT`, and reply.
///
/// Interval endpoints:
/// - `admission_wait`: `[command_received, reserve_done_pre_submit]`
/// - `queue_wait`: `[reserve_done_pre_submit, writer_tx_start]`
/// - `total_wait_to_tx`: `[command_received, writer_tx_start]`
/// - `handler_exec`: `[writer_tx_start, handler_ok_pre_commit]`
/// - `tx_and_commit`: `[writer_tx_start, post_commit_on_committed]`
/// - `reply_delivery`: `[post_commit_on_committed, caller_observed_outcome]`
/// - `full`: `[command_received, caller_observed_outcome]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackTimings {
    pub admission_wait: Duration,
    pub queue_wait: Duration,
    pub total_wait_to_tx: Duration,
    pub handler_exec: Duration,
    pub tx_and_commit: Duration,
    pub reply_delivery: Duration,
    pub full: Duration,
}

/// Honest terminal result of dispatching a rollback through [`ProfileWriter`].
///
/// Only [`Self::Committed`] confirms SQLCipher `COMMIT`, and admission remains closed until a
/// subsequent verified boot confirmation.
#[derive(Clone, PartialEq, Eq)]
pub enum RollbackOutcome {
    Committed {
        operation_key: OperationKey,
        receipt: Box<RollbackReceipt>,
        replayed: bool,
        timings: Option<RollbackTimings>,
    },
    Refused {
        operation_key: OperationKey,
        error: RestoreCommandError,
    },
    Uncertain {
        operation_key: OperationKey,
        reason: UncertaintyReason,
    },
}

impl fmt::Debug for RollbackOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Committed {
                receipt,
                replayed,
                timings,
                ..
            } => f
                .debug_struct("Committed")
                .field("operation_key", &"<redacted>")
                .field("receipt", receipt)
                .field("replayed", replayed)
                .field("timings", timings)
                .finish(),
            Self::Refused { error, .. } => f
                .debug_struct("Refused")
                .field("operation_key", &"<redacted>")
                .field("error", error)
                .finish(),
            Self::Uncertain { reason, .. } => f
                .debug_struct("Uncertain")
                .field("operation_key", &"<redacted>")
                .field("reason", reason)
                .finish(),
        }
    }
}

#[derive(Serialize)]
struct CanonicalRollbackPayload<'a> {
    expected_epoch: u64,
    expected_generation_id: &'a str,
    target_generation_id: &'a str,
}

fn checked_channel_bytes(channel: &TrustedChannel) -> Option<usize> {
    channel
        .profile_id()
        .as_str()
        .len()
        .checked_add(channel.actor_user_id().len())
}

fn checked_rollback_payload_bytes(
    canonical_payload_cap: usize,
    operation_key: &OperationKey,
    ctx: &TrustedContext,
    request: &SwitchRequest,
    authority: &TrustedRecoveryAuthority,
) -> Option<usize> {
    canonical_payload_cap
        .checked_add(operation_key.as_str().len())?
        .checked_add(ctx.owner_id().len())?
        .checked_add(ctx.profile_id().as_str().len())?
        .checked_add(request.expected_generation_id.capacity())?
        .checked_add(request.target_generation_id.capacity())?
        .checked_add(authority.retained_bytes()?)
}

/// Validated generation rollback command executed on the reserved `Control` lane.
pub struct RollbackCommand {
    channel: TrustedChannel,
    ctx: TrustedContext,
    operation_key: OperationKey,
    params_schema_version: u32,
    request: SwitchRequest,
    authority: TrustedRecoveryAuthority,
    canonical_payload: Vec<u8>,
    result_budget: Option<usize>,
    payload_bytes: usize,
}

impl RollbackCommand {
    pub fn new(
        channel: TrustedChannel,
        ctx: TrustedContext,
        operation_key: OperationKey,
        request: SwitchRequest,
        authority: TrustedRecoveryAuthority,
    ) -> Result<Self, RestoreCommandError> {
        if channel.profile_id() != ctx.profile_id() {
            return Err(RestoreCommandError::ProfileMismatch);
        }
        if channel.actor_user_id() != ctx.owner_id() {
            return Err(RestoreCommandError::ForbiddenOwner);
        }
        if !safe_generation_id(&request.expected_generation_id)
            || !safe_generation_id(&request.target_generation_id)
        {
            return Err(RestoreCommandError::InvalidParams("invalid generation id"));
        }
        if request.expected_epoch == 0 || i64::try_from(request.expected_epoch).is_err() {
            return Err(RestoreCommandError::InvalidParams("invalid expected_epoch"));
        }
        let canonical_payload = serde_json::to_vec(&CanonicalRollbackPayload {
            expected_epoch: request.expected_epoch,
            expected_generation_id: &request.expected_generation_id,
            target_generation_id: &request.target_generation_id,
        })
        .map_err(|_| {
            RestoreCommandError::InvalidParams("canonical payload serialization failed")
        })?;
        if canonical_payload.len() > MAX_FRAME_BYTES {
            return Err(RestoreCommandError::InvalidParams(
                "canonical payload exceeds MAX_FRAME_BYTES",
            ));
        }
        let payload_bytes = checked_rollback_payload_bytes(
            canonical_payload.capacity(),
            &operation_key,
            &ctx,
            &request,
            &authority,
        )
        .ok_or(RestoreCommandError::InvalidParams(
            "command payload size overflow",
        ))?;
        Ok(Self {
            channel,
            ctx,
            operation_key,
            params_schema_version: RESTORE_PARAMS_SCHEMA_VERSION,
            request,
            authority,
            canonical_payload,
            result_budget: default_ok_result_byte_budget(),
            payload_bytes,
        })
    }

    pub fn with_result_budget(mut self, result_budget: Option<usize>) -> Self {
        self.result_budget = result_budget;
        self
    }

    pub fn with_params_schema_version(
        mut self,
        params_schema_version: u32,
    ) -> Result<Self, RestoreCommandError> {
        if params_schema_version == 0 {
            return Err(RestoreCommandError::InvalidParams(
                "params_schema_version must be >= 1",
            ));
        }
        self.params_schema_version = params_schema_version;
        Ok(self)
    }

    pub fn operation_key(&self) -> &OperationKey {
        &self.operation_key
    }

    pub fn profile_id(&self) -> &ProfileId {
        self.channel.profile_id()
    }
}

impl fmt::Debug for RollbackCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollbackCommand")
            .field("profile_id", self.channel.profile_id())
            .field("operation_key", &"<redacted>")
            .field("params_schema_version", &self.params_schema_version)
            .field("request", &self.request)
            .field("canonical_payload_len", &self.canonical_payload.len())
            .finish()
    }
}

#[derive(Clone, Copy)]
struct TxTiming {
    tx_start: Instant,
    handler_end: Instant,
    committed_at: Instant,
}

type TimingSlot = Arc<Mutex<Option<TxTiming>>>;

struct PendingTiming {
    slot: TimingSlot,
    tx_start: Instant,
    handler_end: Instant,
}

struct PendingCommit {
    operation_key: OperationKey,
    timing: Option<PendingTiming>,
}

enum RestoreCommand {
    Rollback {
        cmd: Box<RollbackCommand>,
        timing_slot: TimingSlot,
    },
    State {
        channel: TrustedChannel,
    },
    CheckEpoch {
        channel: TrustedChannel,
        expected_generation_id: String,
        expected_epoch: u64,
    },
    BootBegin {
        channel: TrustedChannel,
        operation_key: OperationKey,
        authority: TrustedRecoveryAuthority,
    },
    ConfirmBoot {
        channel: TrustedChannel,
        operation_key: OperationKey,
        generation_id: String,
        attempt_epoch: u64,
        attempt_sequence: u64,
        authority: TrustedRecoveryAuthority,
    },
}

impl RestoreCommand {
    fn checked_payload_bytes(&self) -> Option<usize> {
        match self {
            Self::Rollback { cmd, .. } => Some(cmd.payload_bytes),
            Self::State { channel } => checked_channel_bytes(channel),
            Self::CheckEpoch {
                channel,
                expected_generation_id,
                ..
            } => checked_channel_bytes(channel)?.checked_add(expected_generation_id.capacity()),
            Self::BootBegin {
                channel,
                operation_key,
                authority,
            } => checked_channel_bytes(channel)?
                .checked_add(operation_key.as_str().len())?
                .checked_add(authority.retained_bytes()?),
            Self::ConfirmBoot {
                channel,
                operation_key,
                generation_id,
                authority,
                ..
            } => checked_channel_bytes(channel)?
                .checked_add(operation_key.as_str().len())?
                .checked_add(generation_id.capacity())?
                .checked_add(authority.retained_bytes()?),
        }
    }
}

impl WriterCommand for RestoreCommand {
    fn payload_bytes(&self) -> usize {
        self.checked_payload_bytes().unwrap_or(usize::MAX)
    }
}

enum RestoreOutput {
    Rollback {
        receipt: Box<RollbackReceipt>,
        replayed: bool,
    },
    State(Box<RestoreState>),
    EpochOk,
    BootDecision(Box<BootDecision>),
    Confirmed(Box<RestoreState>),
}

/// Ensures `restore_journal` exists on an already-initialized profile DB (supports N-1 upgrade).
pub fn migrate_journal_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
) -> Result<(), StorageError> {
    let _ = schema::load_state(tx, channel)?;
    schema::ensure_journal_table(tx)
}

fn ensure_rollback_schema_tx(
    tx: &mut StorageTx<'_>,
    profile_id: &ProfileId,
) -> Result<(), StorageError> {
    let meta_row = tx
        .query_row(
            "SELECT profile_id FROM main._guanxi_storage_meta WHERE singleton_id = 1;",
            &[],
        )
        .map_err(|_| fail("storage_meta_missing"))?;
    if meta_row.get_text(0)? != profile_id.as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    if !schema::table_exists(tx, "restore_meta")? || !schema::table_exists(tx, "restore_boot")? {
        return Err(fail("not_initialized"));
    }
    let restore_profile = tx.query_row(
        "SELECT profile_id FROM restore_meta WHERE singleton_id = 1;",
        &[],
    )?;
    if restore_profile.get_text(0)? != profile_id.as_str() {
        return Err(fail("state_profile_mismatch"));
    }
    if !schema::table_exists(tx, "_guanxi_atomic_meta")? {
        return Err(StorageError::IncompatibleSchema {
            found: 0,
            expected: ATOMIC_SCHEMA_VERSION,
        });
    }
    schema::ensure_journal_table(tx)
}

struct RestoreHandler {
    profile_id: ProfileId,
    root: PathBuf,
    policy_gate: RestorePolicyGate,
    pending_commit: Option<PendingCommit>,
    uncertain_commit: bool,
}

impl ProfileTxHandler for RestoreHandler {
    type Command = RestoreCommand;
    type Output = RestoreOutput;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: RestoreCommand,
    ) -> Result<RestoreOutput, StorageError> {
        let tx_start = Instant::now();
        // A prior mutating command returned Ok without on_committed (e.g. FailedDuringCommit).
        if self.pending_commit.take().is_some() {
            self.uncertain_commit = true;
        }
        match cmd {
            RestoreCommand::Rollback { cmd, timing_slot } => {
                let op_key = cmd.operation_key.clone();
                let output = self.exec_rollback(tx, *cmd)?;
                let handler_end = Instant::now();
                self.pending_commit = Some(PendingCommit {
                    operation_key: op_key,
                    timing: Some(PendingTiming {
                        slot: timing_slot,
                        tx_start,
                        handler_end,
                    }),
                });
                Ok(output)
            }
            RestoreCommand::State { channel } => {
                let state = state_tx(tx, &channel)?;
                Ok(RestoreOutput::State(Box::new(state)))
            }
            RestoreCommand::CheckEpoch {
                channel,
                expected_generation_id,
                expected_epoch,
            } => {
                if self.uncertain_commit {
                    return Err(fail("uncertain_commit"));
                }
                check_epoch_tx(tx, &channel, &expected_generation_id, expected_epoch)?;
                Ok(RestoreOutput::EpochOk)
            }
            RestoreCommand::BootBegin {
                channel,
                operation_key,
                authority,
            } => {
                if self.uncertain_commit {
                    return Err(fail("uncertain_commit"));
                }
                let decision = boot_begin_tx(tx, &channel, &self.root, &authority)?;
                let sync_ctx =
                    TrustedContext::new(channel.actor_user_id(), channel.profile_id().clone(), 1)
                        .map_err(|_| fail("invalid_actor"))?;
                super::epoch_link::sync_dispatch_generation_if_present_tx(
                    tx,
                    &sync_ctx,
                    self.policy_gate.now_ms(),
                )?;
                self.pending_commit = Some(PendingCommit {
                    operation_key,
                    timing: None,
                });
                Ok(RestoreOutput::BootDecision(Box::new(decision)))
            }
            RestoreCommand::ConfirmBoot {
                channel,
                operation_key,
                generation_id,
                attempt_epoch,
                attempt_sequence,
                authority,
            } => {
                if self.uncertain_commit {
                    return Err(fail("uncertain_commit"));
                }
                self.policy_gate.verify_policy()?;
                let state = confirm_boot_tx(
                    tx,
                    &channel,
                    &self.root,
                    &generation_id,
                    attempt_epoch,
                    attempt_sequence,
                    &authority,
                )?;
                self.pending_commit = Some(PendingCommit {
                    operation_key,
                    timing: None,
                });
                Ok(RestoreOutput::Confirmed(Box::new(state)))
            }
        }
    }

    fn on_committed(&mut self, key: &OperationKey, _work_class: WorkClass) {
        let committed_at = Instant::now();
        if let Some(pending) = self.pending_commit.take() {
            if &pending.operation_key == key {
                if let Some(timing) = pending.timing {
                    let mut guard = timing.slot.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(TxTiming {
                        tx_start: timing.tx_start,
                        handler_end: timing.handler_end,
                        committed_at,
                    });
                }
            } else {
                self.pending_commit = Some(pending);
            }
        }
    }
}

impl RestoreHandler {
    fn exec_rollback(
        &self,
        tx: &mut StorageTx<'_>,
        cmd: RollbackCommand,
    ) -> Result<RestoreOutput, StorageError> {
        if cmd.channel.profile_id() != &self.profile_id || cmd.ctx.profile_id() != &self.profile_id
        {
            return Err(StorageError::ProfileMismatch);
        }
        if cmd.channel.actor_user_id() != cmd.ctx.owner_id() {
            return Err(fail("forbidden_owner"));
        }

        // Verify current Cedar policy and profile/owner binding before any receipt lookup so
        // revoked or unauthorized callers cannot probe key existence or payload conflicts.
        self.policy_gate.verify_policy()?;
        let state = schema::load_state(tx, &cmd.channel)?;

        let request = CommandRequest {
            ctx: &cmd.ctx,
            method: RESTORE_METHOD_SWITCH,
            operation_key: &cmd.operation_key,
            params_schema_version: cmd.params_schema_version,
            canonical_payload: &cmd.canonical_payload,
        };
        let start = begin_command(tx, &request)?;
        if cmd.authority.index_metadata_version() < state.index_metadata_version {
            return Err(fail("metadata_rollback"));
        }

        match start {
            CommandStart::Replay(stored) => {
                let mut receipt: RollbackReceipt = serde_json::from_str(&stored.result_json)
                    .map_err(|_| StorageError::IntegrityCheckFailed {
                        detail: "invalid stored restore receipt".to_owned(),
                    })?;
                if receipt.profile_id != state.profile_id
                    || receipt.admission_open
                    || receipt.generation_epoch == 0
                    || receipt.journal_seq == 0
                    || receipt.outbox_event_id.is_empty()
                {
                    return Err(StorageError::IntegrityCheckFailed {
                        detail: "invalid stored restore receipt invariants".to_owned(),
                    });
                }
                receipt.epoch_still_current = state.mode != RestoreMode::Protected
                    && state.generation_epoch == receipt.generation_epoch
                    && state.active_generation_id == receipt.active_generation_id;
                if !fits_result_budget_with(cmd.result_budget, |w| {
                    serde_json::to_writer(w, &receipt)
                }) {
                    return Err(fail("capacity_limit"));
                }
                // Re-verify access immediately before returning a replayed receipt.
                verify_command_access(tx, &cmd.ctx, RESTORE_METHOD_SWITCH)?;
                self.policy_gate.verify_policy()?;
                let authority_version = cmd.authority.index_metadata_version();
                if authority_version > state.index_metadata_version {
                    schema::update_index_version(tx, &state.profile_id, authority_version)?;
                }
                Ok(RestoreOutput::Rollback {
                    receipt: Box::new(receipt),
                    replayed: true,
                })
            }
            CommandStart::Fresh(meta) => {
                if !schema::journal_table_exists(tx)? {
                    return Err(fail("journal_not_initialized"));
                }
                let previous_generation_id = state.active_generation_id;
                let previous_epoch = state.generation_epoch;

                let (switched, target_digest_sha256, target_envelope_sha256) =
                    switch_tx_with_build(
                        tx,
                        &cmd.channel,
                        &self.root,
                        &cmd.request,
                        &cmd.authority,
                    )?;
                super::epoch_link::sync_dispatch_generation_if_present_tx(
                    tx,
                    &cmd.ctx,
                    self.policy_gate.now_ms(),
                )?;
                let journal_seq = schema::next_journal_seq(tx)?;
                let outbox_payload = serde_json::json!({
                    "profile_id": switched.profile_id,
                    "previous_generation_id": previous_generation_id,
                    "previous_epoch": previous_epoch,
                    "active_generation_id": switched.active_generation_id,
                    "generation_epoch": switched.generation_epoch,
                    "mode": switched.mode.as_str(),
                    "admission_open": switched.admission_open,
                    "target_digest_sha256": target_digest_sha256,
                    "journal_seq": journal_seq,
                    "index_metadata_version": switched.index_metadata_version,
                    "authority_revision": cmd.ctx.authority_revision(),
                })
                .to_string();
                let event_plan = plan_outbox_event(&meta, RESTORE_OUTBOX_TOPIC, &outbox_payload)?;

                let receipt = RollbackReceipt {
                    profile_id: switched.profile_id.clone(),
                    previous_generation_id: previous_generation_id.clone(),
                    previous_epoch,
                    active_generation_id: switched.active_generation_id.clone(),
                    verified_generation_id: switched.verified_generation_id.clone(),
                    generation_epoch: switched.generation_epoch,
                    mode: switched.mode.as_str().to_owned(),
                    admission_open: switched.admission_open,
                    target_digest_sha256: target_digest_sha256.clone(),
                    target_envelope_sha256: target_envelope_sha256.clone(),
                    journal_seq,
                    outbox_event_id: event_plan.event_id.clone(),
                    epoch_still_current: true,
                };
                if !fits_result_budget_with(cmd.result_budget, |w| {
                    serde_json::to_writer(w, &receipt)
                }) {
                    return Err(fail("capacity_limit"));
                }
                let result_json =
                    serde_json::to_string(&receipt).map_err(|_| fail("receipt_serialize"))?;
                let cost_bytes = cmd
                    .canonical_payload
                    .len()
                    .checked_add(result_json.len())
                    .and_then(|v| v.checked_add(event_plan.payload_json.len()))
                    .and_then(|v| v.checked_add(target_digest_sha256.len()))
                    .and_then(|v| v.checked_add(target_envelope_sha256.len()))
                    .and_then(|v| v.checked_add(cmd.operation_key.as_str().len()))
                    .ok_or_else(|| fail("capacity_limit"))?;
                let usage = plan_command_usage(&meta, cost_bytes)?;

                schema::insert_journal_row(
                    tx,
                    &JournalRow {
                        journal_seq,
                        profile_id: &switched.profile_id,
                        owner_user_id: &switched.owner_user_id,
                        operation_key: cmd.operation_key.as_str(),
                        previous_generation_id: &previous_generation_id,
                        previous_epoch,
                        target_generation_id: &switched.active_generation_id,
                        new_epoch: switched.generation_epoch,
                        target_digest_sha256: &target_digest_sha256,
                        target_envelope_sha256: &target_envelope_sha256,
                        index_metadata_version: switched.index_metadata_version,
                        authority_revision: cmd.ctx.authority_revision(),
                        outbox_event_id: &event_plan.event_id,
                    },
                )?;
                write_command_receipt(tx, &request, &result_json, Some(&event_plan.event_id))?;
                write_outbox_event(tx, &cmd.ctx, &event_plan)?;
                commit_command_usage(tx, &meta, &usage, Some(&event_plan))?;
                // Re-verify access immediately before returning/committing to guard against
                // concurrent in-memory PolicyStore revocation during transaction execution.
                verify_command_access(tx, &cmd.ctx, RESTORE_METHOD_SWITCH)?;
                self.policy_gate.verify_policy()?;

                Ok(RestoreOutput::Rollback {
                    receipt: Box::new(receipt),
                    replayed: false,
                })
            }
        }
    }
}

/// Reserved `WorkClass::Control` dispatcher routing generation rollbacks strictly through
/// [`ProfileWriter`] with zero bypass paths.
#[derive(Clone)]
pub struct RestoreControlDispatcher {
    handle: WriterHandle<RestoreCommand, RestoreOutput>,
    profile_id: ProfileId,
}

impl RestoreControlDispatcher {
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Dispatches a rollback through the reserved `Control` lane without parking if full.
    pub fn dispatch_rollback(&self, spec: WorkSpec, command: RollbackCommand) -> RollbackOutcome {
        self.dispatch_rollback_inner(spec, command, None)
    }

    /// Dispatches a rollback through the reserved `Control` lane with a bounded monotonic timeout.
    pub fn dispatch_rollback_with_timeout(
        &self,
        spec: WorkSpec,
        command: RollbackCommand,
        timeout: Duration,
    ) -> RollbackOutcome {
        self.dispatch_rollback_inner(spec, command, Some(timeout))
    }

    fn dispatch_rollback_inner(
        &self,
        spec: WorkSpec,
        command: RollbackCommand,
        timeout: Option<Duration>,
    ) -> RollbackOutcome {
        let operation_key = command.operation_key.clone();
        if spec.profile_id != self.profile_id
            || command.channel.profile_id() != &self.profile_id
            || command.ctx.profile_id() != &self.profile_id
        {
            return RollbackOutcome::Refused {
                operation_key,
                error: RestoreCommandError::ProfileMismatch,
            };
        }
        if command.channel.actor_user_id() != command.ctx.owner_id() {
            return RollbackOutcome::Refused {
                operation_key,
                error: RestoreCommandError::ForbiddenOwner,
            };
        }
        if spec.operation_key != operation_key {
            return RollbackOutcome::Refused {
                operation_key,
                error: RestoreCommandError::InvalidParams("work spec operation_key mismatch"),
            };
        }
        if spec.work_class != WorkClass::Control {
            return RollbackOutcome::Refused {
                operation_key,
                error: RestoreCommandError::Queue(QueueError::InvalidWorkSpec(
                    "profile rollback requires reserved WorkClass::Control lane",
                )),
            };
        }
        if !spec.source_id.is_trusted_core() {
            return RollbackOutcome::Refused {
                operation_key,
                error: RestoreCommandError::Queue(QueueError::UnauthorizedControl),
            };
        }

        let t0_received = Instant::now();
        let deadline = timeout.and_then(|dur| t0_received.checked_add(dur));
        let payload_bytes = command.payload_bytes;
        let permit = match timeout {
            Some(dur) => self.handle.reserve_wait(spec, payload_bytes, dur),
            None => self.handle.try_reserve(spec, payload_bytes),
        };
        let permit = match permit {
            Ok(permit) => permit,
            Err(err) => {
                return RollbackOutcome::Refused {
                    operation_key,
                    error: RestoreCommandError::Queue(err),
                };
            }
        };

        let timing_slot: TimingSlot = Arc::new(Mutex::new(None));
        let t1_pre_submit = Instant::now();
        let handle = match self.handle.submit_reserved(
            permit,
            RestoreCommand::Rollback {
                cmd: Box::new(command),
                timing_slot: Arc::clone(&timing_slot),
            },
        ) {
            Ok(handle) => handle,
            Err(err) => {
                return RollbackOutcome::Refused {
                    operation_key,
                    error: RestoreCommandError::Queue(err),
                };
            }
        };
        let outcome = match timeout {
            Some(dur) => {
                let remaining = match deadline {
                    Some(dl) => dl.saturating_duration_since(Instant::now()),
                    None => dur,
                };
                handle.wait_timeout(remaining)
            }
            None => handle.wait(),
        };
        if matches!(outcome, SubmitOutcome::UncertainOutcome { .. }) {
            self.handle.admission_gate().close_admissions();
        }
        let t5_observed = Instant::now();
        let tx_timing = timing_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        let timings = tx_timing.map(|tt| RollbackTimings {
            admission_wait: t1_pre_submit.saturating_duration_since(t0_received),
            queue_wait: tt.tx_start.saturating_duration_since(t1_pre_submit),
            total_wait_to_tx: tt.tx_start.saturating_duration_since(t0_received),
            handler_exec: tt.handler_end.saturating_duration_since(tt.tx_start),
            tx_and_commit: tt.committed_at.saturating_duration_since(tt.tx_start),
            reply_delivery: t5_observed.saturating_duration_since(tt.committed_at),
            full: t5_observed.saturating_duration_since(t0_received),
        });
        finish_rollback_outcome(operation_key, outcome, timings)
    }
}

/// Expected active generation and epoch checked by [`RestoreProfile::check_epoch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckRequest {
    pub expected_generation_id: String,
    pub expected_epoch: u64,
}

/// Verified boot attempt coordinates accepted by [`RestoreProfile::confirm_boot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmBootRequest {
    pub generation_id: String,
    pub attempt_epoch: u64,
    pub attempt_sequence: u64,
}

/// Single-owner profile restore service running on one real [`ProfileWriter`] thread.
pub struct RestoreProfile {
    writer: Mutex<Option<ProfileWriter<RestoreCommand, RestoreOutput>>>,
    handle: WriterHandle<RestoreCommand, RestoreOutput>,
    profile_id: ProfileId,
}

impl RestoreProfile {
    /// Verifies initialized `restore_` and `#102` atomic schemas, ensures `restore_journal`,
    /// and spawns the single-owner [`ProfileWriter`].
    pub fn start(
        mut storage: ProfileStorage,
        gate: AdmissionGate,
        writer_config: WriterConfig,
        root: PathBuf,
        policy_gate: RestorePolicyGate,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        storage.with_transaction(|tx| ensure_rollback_schema_tx(tx, &profile_id))?;
        let handler = RestoreHandler {
            profile_id: profile_id.clone(),
            root,
            policy_gate,
            pending_commit: None,
            uncertain_commit: false,
        };
        let writer = ProfileWriter::spawn(storage, handler, gate, writer_config).map_err(
            |err| match err {
                QueueError::InvalidConfig(msg) => StorageError::InvalidConfig(msg),
                other => StorageError::Io(format!("profile writer start failed: {other}")),
            },
        )?;
        let handle = writer.handle();
        Ok(Self {
            writer: Mutex::new(Some(writer)),
            handle,
            profile_id,
        })
    }

    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    pub fn control_dispatcher(&self) -> RestoreControlDispatcher {
        RestoreControlDispatcher {
            handle: self.handle.clone(),
            profile_id: self.profile_id.clone(),
        }
    }

    pub fn admission_gate(&self) -> AdmissionGate {
        self.handle.admission_gate()
    }

    pub fn metrics(&self) -> QueueMetricsSnapshot {
        self.handle.metrics()
    }

    /// Queries persisted restore state through the same single-owner [`ProfileWriter`].
    pub fn query_state(
        &self,
        channel: TrustedChannel,
        source_id: SourceId,
        operation_key: OperationKey,
        work_class: WorkClass,
        wait_timeout: Option<Duration>,
    ) -> Result<RestoreState, RestoreCommandError> {
        if channel.profile_id() != &self.profile_id {
            return Err(RestoreCommandError::ProfileMismatch);
        }
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class,
            operation_key,
            ordering_key: None,
            coalesce: crate::storage::CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let outcome = self.run_simple(spec, RestoreCommand::State { channel }, wait_timeout)?;
        match outcome {
            RestoreOutput::State(state) => Ok(*state),
            _ => Err(RestoreCommandError::Storage(
                StorageError::TransactionFailed("unexpected restore output".to_owned()),
            )),
        }
    }

    /// Runs `check_epoch_tx` through the same single-owner [`ProfileWriter`].
    pub fn check_epoch(
        &self,
        channel: TrustedChannel,
        source_id: SourceId,
        operation_key: OperationKey,
        expected: EpochCheckRequest,
        work_class: WorkClass,
        wait_timeout: Option<Duration>,
    ) -> Result<(), RestoreCommandError> {
        if channel.profile_id() != &self.profile_id {
            return Err(RestoreCommandError::ProfileMismatch);
        }
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class,
            operation_key,
            ordering_key: None,
            coalesce: crate::storage::CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let outcome = self.run_simple(
            spec,
            RestoreCommand::CheckEpoch {
                channel,
                expected_generation_id: expected.expected_generation_id,
                expected_epoch: expected.expected_epoch,
            },
            wait_timeout,
        )?;
        match outcome {
            RestoreOutput::EpochOk => Ok(()),
            _ => Err(RestoreCommandError::Storage(
                StorageError::TransactionFailed("unexpected restore output".to_owned()),
            )),
        }
    }

    /// Runs `boot_begin_tx` through the reserved `Control` lane on [`ProfileWriter`].
    pub fn boot_begin(
        &self,
        channel: TrustedChannel,
        source_id: SourceId,
        operation_key: OperationKey,
        authority: TrustedRecoveryAuthority,
    ) -> Result<BootDecision, RestoreCommandError> {
        if channel.profile_id() != &self.profile_id {
            return Err(RestoreCommandError::ProfileMismatch);
        }
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class: WorkClass::Control,
            operation_key: operation_key.clone(),
            ordering_key: None,
            coalesce: crate::storage::CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let outcome = self.run_simple(
            spec,
            RestoreCommand::BootBegin {
                channel,
                operation_key,
                authority,
            },
            None,
        )?;
        match outcome {
            RestoreOutput::BootDecision(decision) => Ok(*decision),
            _ => Err(RestoreCommandError::Storage(
                StorageError::TransactionFailed("unexpected restore output".to_owned()),
            )),
        }
    }

    /// Runs `confirm_boot_tx` (plus policy gate check) through the reserved `Control` lane.
    pub fn confirm_boot(
        &self,
        channel: TrustedChannel,
        source_id: SourceId,
        operation_key: OperationKey,
        attempt: ConfirmBootRequest,
        authority: TrustedRecoveryAuthority,
    ) -> Result<RestoreState, RestoreCommandError> {
        if channel.profile_id() != &self.profile_id {
            return Err(RestoreCommandError::ProfileMismatch);
        }
        let spec = WorkSpec {
            profile_id: self.profile_id.clone(),
            source_id,
            work_class: WorkClass::Control,
            operation_key: operation_key.clone(),
            ordering_key: None,
            coalesce: crate::storage::CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let outcome = self.run_simple(
            spec,
            RestoreCommand::ConfirmBoot {
                channel,
                operation_key,
                generation_id: attempt.generation_id,
                attempt_epoch: attempt.attempt_epoch,
                attempt_sequence: attempt.attempt_sequence,
                authority,
            },
            None,
        )?;
        match outcome {
            RestoreOutput::Confirmed(state) => Ok(*state),
            _ => Err(RestoreCommandError::Storage(
                StorageError::TransactionFailed("unexpected restore output".to_owned()),
            )),
        }
    }

    fn run_simple(
        &self,
        spec: WorkSpec,
        command: RestoreCommand,
        wait_timeout: Option<Duration>,
    ) -> Result<RestoreOutput, RestoreCommandError> {
        let payload_bytes = command.payload_bytes();
        let permit = match wait_timeout {
            Some(dur) => self.handle.reserve_wait(spec, payload_bytes, dur),
            None => self.handle.try_reserve(spec, payload_bytes),
        }
        .map_err(RestoreCommandError::Queue)?;
        let handle = self
            .handle
            .submit_reserved(permit, command)
            .map_err(RestoreCommandError::Queue)?;
        let outcome = match wait_timeout {
            Some(dur) => handle.wait_timeout(dur),
            None => handle.wait(),
        };
        if matches!(outcome, SubmitOutcome::UncertainOutcome { .. }) {
            self.handle.admission_gate().close_admissions();
        }
        match outcome {
            SubmitOutcome::Committed { value, .. } => Ok(value),
            SubmitOutcome::RejectedPreAdmission(err) => Err(RestoreCommandError::Queue(err)),
            SubmitOutcome::CancelledBeforeStart { reason, .. } => {
                Err(RestoreCommandError::Cancelled(reason))
            }
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => {
                Err(decode_rollback_error(&error))
            }
            SubmitOutcome::UncertainOutcome { reason, .. } => Err(RestoreCommandError::Storage(
                StorageError::TransactionFailed(format!("restore:uncertain:{reason:?}")),
            )),
        }
    }

    pub fn shutdown_drain(self) -> Result<(), StorageError> {
        let writer = {
            let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        match writer {
            Some(writer) => writer.shutdown_drain(),
            None => Err(StorageError::Closed),
        }
    }

    pub fn shutdown_now(self) -> Result<(), StorageError> {
        let writer = {
            let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        match writer {
            Some(writer) => writer.shutdown_now(),
            None => Err(StorageError::Closed),
        }
    }
}

fn finish_rollback_outcome(
    operation_key: OperationKey,
    outcome: SubmitOutcome<RestoreOutput>,
    timings: Option<RollbackTimings>,
) -> RollbackOutcome {
    match outcome {
        SubmitOutcome::RejectedPreAdmission(error) => RollbackOutcome::Refused {
            operation_key,
            error: RestoreCommandError::Queue(error),
        },
        SubmitOutcome::CancelledBeforeStart {
            operation_key,
            reason,
        } => RollbackOutcome::Refused {
            operation_key,
            error: RestoreCommandError::Cancelled(reason),
        },
        SubmitOutcome::Committed {
            operation_key,
            value: RestoreOutput::Rollback { receipt, replayed },
        } => RollbackOutcome::Committed {
            operation_key,
            receipt,
            replayed,
            timings,
        },
        SubmitOutcome::Committed { operation_key, .. } => RollbackOutcome::Refused {
            operation_key,
            error: RestoreCommandError::Storage(StorageError::TransactionFailed(
                "unexpected restore output".to_owned(),
            )),
        },
        SubmitOutcome::RolledBackBeforeCommit {
            operation_key,
            error,
        } => RollbackOutcome::Refused {
            operation_key,
            error: decode_rollback_error(&error),
        },
        SubmitOutcome::UncertainOutcome {
            operation_key,
            reason,
        } => RollbackOutcome::Uncertain {
            operation_key,
            reason,
        },
    }
}

fn decode_rollback_error(error: &StorageError) -> RestoreCommandError {
    match error {
        StorageError::ProfileMismatch => RestoreCommandError::ProfileMismatch,
        StorageError::TransactionFailed(msg) => {
            if let Some(tag) = msg.strip_prefix("atomic-refusal:") {
                return match tag {
                    "policy_denied" => RestoreCommandError::PolicyDenied,
                    "profile_mismatch" => RestoreCommandError::ProfileMismatch,
                    "invalid_params" => {
                        RestoreCommandError::InvalidParams("atomic command rejected")
                    }
                    "fencing_conflict" => RestoreCommandError::FencingConflict,
                    "idempotency_conflict" => RestoreCommandError::IdempotencyConflict,
                    "capacity_limit" => RestoreCommandError::CapacityLimitExceeded,
                    other => RestoreCommandError::Restore(format!("atomic:{other}")),
                };
            }
            if let Some(code) = msg.strip_prefix("restore:") {
                return match code {
                    "policy_denied" => RestoreCommandError::PolicyDenied,
                    "forbidden_owner" => RestoreCommandError::ForbiddenOwner,
                    "fencing_conflict" => RestoreCommandError::FencingConflict,
                    "capacity_limit" => RestoreCommandError::CapacityLimitExceeded,
                    other => RestoreCommandError::Restore(other.to_owned()),
                };
            }
            RestoreCommandError::Storage(error.clone())
        }
        other => RestoreCommandError::Storage(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncertain_commit_outcome_never_maps_to_committed() {
        let reasons = [
            UncertaintyReason::TimeoutAfterDispatch,
            UncertaintyReason::WaitTimedOutControlStillQueued,
            UncertaintyReason::FailedDuringCommit,
            UncertaintyReason::WriterExitedDuringExecution,
            UncertaintyReason::WriterPanickedDuringExecution,
        ];
        for reason in reasons {
            let op_key = OperationKey::new("opk-uncertain-restore-0001").expect("valid key");
            let mapped = finish_rollback_outcome(
                op_key.clone(),
                SubmitOutcome::UncertainOutcome {
                    operation_key: op_key.clone(),
                    reason,
                },
                None,
            );
            assert_eq!(
                mapped,
                RollbackOutcome::Uncertain {
                    operation_key: op_key,
                    reason,
                }
            );
        }
    }

    #[test]
    fn rollback_error_decoder_maps_atomic_and_restore_refusals() {
        assert_eq!(
            decode_rollback_error(&StorageError::TransactionFailed(
                "atomic-refusal:policy_denied".to_owned()
            )),
            RestoreCommandError::PolicyDenied
        );
        assert_eq!(
            decode_rollback_error(&StorageError::TransactionFailed(
                "atomic-refusal:idempotency_conflict".to_owned()
            )),
            RestoreCommandError::IdempotencyConflict
        );
        assert_eq!(
            decode_rollback_error(&StorageError::TransactionFailed(
                "atomic-refusal:capacity_limit".to_owned()
            )),
            RestoreCommandError::CapacityLimitExceeded
        );
        assert_eq!(
            decode_rollback_error(&StorageError::TransactionFailed(
                "restore:forbidden_owner".to_owned()
            )),
            RestoreCommandError::ForbiddenOwner
        );
        assert_eq!(
            decode_rollback_error(&StorageError::TransactionFailed(
                "restore:fencing_conflict".to_owned()
            )),
            RestoreCommandError::FencingConflict
        );
        assert_eq!(
            decode_rollback_error(&StorageError::TransactionFailed(
                "restore:policy_denied".to_owned()
            )),
            RestoreCommandError::PolicyDenied
        );
    }

    #[test]
    fn command_payload_bytes_include_authority_and_reject_overflow() {
        use super::super::types::TrustedBuildPin;

        let profile_id = ProfileId::new("prof-size-check").expect("profile id");
        let channel = TrustedChannel::new(profile_id.clone(), "owner-1").expect("channel");
        let ctx = TrustedContext::new("owner-1", profile_id.clone(), 1).expect("ctx");
        let op_key = OperationKey::new("opk-size-check-0000000001").expect("op key");
        let pin = TrustedBuildPin::new(
            profile_id.as_str(),
            "gen-a",
            format!("{:064x}", 1),
            format!("{:064x}", 2),
            1,
        )
        .expect("pin");
        let mut revoked = Vec::with_capacity(8);
        let mut digest = String::with_capacity(128);
        digest.push_str(&format!("{:064x}", 3));
        revoked.push(digest);
        let authority =
            TrustedRecoveryAuthority::new(14, vec![pin], revoked, vec![], vec![], vec![])
                .expect("authority");
        let auth_bytes = authority.retained_bytes().expect("authority bytes");

        let mut expected_gen = String::with_capacity(32);
        expected_gen.push_str("gen-a");
        let mut target_gen = String::with_capacity(48);
        target_gen.push_str("gen-b");
        let request = SwitchRequest {
            expected_generation_id: expected_gen,
            expected_epoch: 2,
            target_generation_id: target_gen,
        };
        let rollback_cmd = RollbackCommand::new(
            channel.clone(),
            ctx.clone(),
            op_key.clone(),
            request.clone(),
            authority.clone(),
        )
        .expect("rollback cmd");
        let expected_rollback = rollback_cmd.canonical_payload.capacity()
            + op_key.as_str().len()
            + ctx.owner_id().len()
            + ctx.profile_id().as_str().len()
            + rollback_cmd.request.expected_generation_id.capacity()
            + rollback_cmd.request.target_generation_id.capacity()
            + rollback_cmd.authority.retained_bytes().unwrap();
        assert_eq!(rollback_cmd.payload_bytes, expected_rollback);
        assert_eq!(
            checked_rollback_payload_bytes(usize::MAX, &op_key, &ctx, &request, &authority),
            None
        );

        let boot_authority = authority.clone();
        let boot_bytes = boot_authority.retained_bytes().unwrap();
        let boot_begin_cmd = RestoreCommand::BootBegin {
            channel: channel.clone(),
            operation_key: op_key.clone(),
            authority: boot_authority,
        };
        let base_boot_bytes = channel.profile_id().as_str().len()
            + channel.actor_user_id().len()
            + op_key.as_str().len();
        assert_eq!(
            boot_begin_cmd.checked_payload_bytes(),
            Some(base_boot_bytes + boot_bytes)
        );
        assert_eq!(boot_begin_cmd.payload_bytes(), base_boot_bytes + boot_bytes);

        let mut confirm_gen = String::with_capacity(64);
        confirm_gen.push_str("gen-a");
        let confirm_gen_cap = confirm_gen.capacity();
        let confirm_cmd = RestoreCommand::ConfirmBoot {
            channel,
            operation_key: op_key,
            generation_id: confirm_gen,
            attempt_epoch: 2,
            attempt_sequence: 1,
            authority,
        };
        assert_eq!(
            confirm_cmd.checked_payload_bytes(),
            Some(base_boot_bytes + confirm_gen_cap + auth_bytes)
        );
        assert_eq!(
            confirm_cmd.payload_bytes(),
            base_boot_bytes + confirm_gen_cap + auth_bytes
        );
    }
}
