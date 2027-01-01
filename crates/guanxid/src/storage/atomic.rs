//! First atomic vertical slice (`#102` / `ADR-0007`…`ADR-0009`).
//!
//! One `task.append_journal` command on a pre-existing task runs through the real
//! [`ProfileWriter`] and one [`StorageTx`] SQLCipher transaction. In that single transaction the
//! handler checks the file-bound profile, current authority revision/revocation, task epoch and
//! mandatory expected object version, limits, response byte budget, and then writes task state,
//! a cleaned metadata-only journal row, idempotency receipt (the canonical request payload is
//! stored once), optional outbox event built from typed core task fields, and the synthetic budget
//! reserve. Any error before `COMMIT` rolls the whole group back; only a confirmed `COMMIT` is
//! reported as committed.
//!
//! Profile size accounting is a **logical volume limit** with a completion reserve, not an exact
//! measurement of SQLite page allocation: it charges the canonical request payload, cleaned
//! response bytes, optional outbox payload bytes, and journal row metadata. The receipt row with
//! its minimal protected fields also serves as the shared audit summary and stores no journal
//! body; the task journal remains separate.
//!
//! Reusable intra-crate command primitives ([`CommandRequest`], [`begin_command`],
//! [`write_command_receipt`], [`plan_outbox_event`], [`write_outbox_event`],
//! [`plan_command_usage`], [`plan_revocation_usage`], [`commit_command_usage`]) are exposed to
//! neighboring `storage/*.rs` modules. They take an open [`StorageTx`] and never open/commit
//! transactions, create a second queue, use dynamic SQL, or accept closures from callers. They are
//! not bound to `TaskId`.
//!
//! `expected_task_version` is an internal precondition of this test slice, not part of the
//! accepted `#97` schema and not a public RPC contract.
//!
//! This module is internal to `guanxid`. It does not implement an RPC method table, a delivery
//! dispatcher (`#107`), Governor, or daemon wiring (`#109`).

use std::fmt;
#[cfg(test)]
use std::sync::Arc;
use std::sync::Mutex;

use guanxi_contract::mesh_ops::FencingEpoch;
use guanxi_contract::ports::PortError;
#[cfg(test)]
use guanxi_contract::rpc::OperationKey as ContractOperationKey;
use guanxi_contract::rpc::{
    canonicalize_replay_request_payload, is_clean_rpc_method_name, validate_method_params_shape,
    validate_operation_get_receipt_params_shape, AppendJournalAck, DeliveryState,
    GetOperationReceiptRequest, IdempotentRpcRequest, OperationReceipt, OperationReceiptState,
    RpcErrorCode, RpcId, RpcMethod, RpcRequestId, TaskIdParams, TaskRecord, MAX_FRAME_BYTES,
    OPERATION_GET_RECEIPT_METHOD,
};
use guanxi_contract::task_handoff::{
    CompactionSummary, HandoffEnvelope, TaskId, TaskJournalEntry, TaskSpec, TaskState,
};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, parse_json_unique, MAX_SAFE_JS_INT};
use serde::Serialize;

use crate::rpc::{fits_result_budget_with, ok_result_byte_budget};
use crate::storage::grants::GRANT_METHOD_REVOKE;
#[cfg(unix)]
use crate::storage::restore::{verify_admission_epoch_tx, ExpectedGeneration};
use crate::storage::trust::TRUST_METHOD_REVOKE;
#[cfg(unix)]
use crate::storage::trust::TRUST_METHOD_USE;
use crate::storage::{
    AdmissionGate, CancelReason, OperationKey, ProfileId, ProfileStorage, ProfileTxHandler,
    ProfileWriter, QueueError, SourceId, SubmitOutcome, UncertaintyReason, WorkClass, WorkSpec,
    WriterCommand, WriterConfig, WriterHandle,
};
use crate::storage::{SqlRow, SqlValue, StorageError, StorageTx};

/// Version of the atomic module schema stored in `_guanxi_atomic_meta`.
pub const ATOMIC_SCHEMA_VERSION: u32 = 1;
/// Mutating RPC method creating a new task row without outbox delivery.
pub const ATOMIC_METHOD_CREATE: &str = "task.create";
/// The only mutating RPC method covered by the initial `#102` slice.
pub const ATOMIC_METHOD_APPEND_JOURNAL: &str = "task.append_journal";
/// Read-only RPC method reconstructing task handoff metadata without writes.
pub const ATOMIC_METHOD_GET_HANDOFF: &str = "task.get_handoff";
/// Maximum entries returned by one `cleanup_confirmed_outbox` call.
pub(crate) const MAX_CLEANUP_BATCH: u32 = 1_000;

const REFUSAL_PREFIX: &str = "atomic-refusal:";
const INTERNAL_RECEIPT_KEY: &str = "atomic-internal-receipt-0001";
const INTERNAL_HANDOFF_KEY: &str = "atomic-internal-hndf-0001";
#[cfg(unix)]
const INTERNAL_LOCAL_CTL_KEY: &str = "atomic-internal-lctl-0001";
#[cfg(test)]
const INTERNAL_ACK_KEY: &str = "atomic-internal-outbox-ack-01";
const INTERNAL_CLEANUP_KEY: &str = "atomic-internal-outbox-cln1";
#[cfg(test)]
const INTERNAL_SNAPSHOT_KEY: &str = "atomic-internal-snapshot-01";
const OUTBOX_TOPIC: &str = "task.journal.appended";
const ATOMIC_TABLE_COUNT: i64 = 7;
const ATOMIC_TABLE_COUNT_SQL: &str = "SELECT COUNT(*) FROM sqlite_schema
 WHERE type = 'table' AND name IN (
   '_guanxi_atomic_meta', 'atomic_authority', 'atomic_tasks', 'atomic_journal',
   'atomic_receipts', 'atomic_outbox', 'atomic_budget'
 );";

const SCHEMA_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS _guanxi_atomic_meta (
        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
        schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
        logical_max_bytes INTEGER NOT NULL CHECK (logical_max_bytes > 0),
        completion_reserve_logical_bytes INTEGER NOT NULL CHECK (completion_reserve_logical_bytes >= 0),
        max_journal_entries_per_task INTEGER NOT NULL CHECK (max_journal_entries_per_task >= 1),
        append_reserve_units INTEGER NOT NULL CHECK (append_reserve_units >= 0),
        used_bytes INTEGER NOT NULL CHECK (used_bytes >= 0),
        next_event_seq INTEGER NOT NULL CHECK (next_event_seq >= 1)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS atomic_authority (
        owner_id TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        method TEXT NOT NULL,
        revision INTEGER NOT NULL CHECK (revision >= 1),
        revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
        PRIMARY KEY (owner_id, profile_id, method)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS atomic_tasks (
        task_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch >= 1),
        state TEXT NOT NULL CHECK (state IN ('pending', 'running')),
        object_version INTEGER NOT NULL CHECK (object_version >= 1),
        last_step_index INTEGER,
        journal_count INTEGER NOT NULL CHECK (journal_count >= 0),
        journal_bytes INTEGER NOT NULL CHECK (journal_bytes >= 0),
        deliver_events INTEGER NOT NULL CHECK (deliver_events IN (0, 1))
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS atomic_journal (
        task_id TEXT NOT NULL REFERENCES atomic_tasks(task_id),
        chain_seq INTEGER NOT NULL CHECK (chain_seq >= 1),
        entry_id TEXT NOT NULL,
        step_index INTEGER NOT NULL,
        PRIMARY KEY (task_id, chain_seq),
        UNIQUE (task_id, entry_id),
        UNIQUE (task_id, step_index)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS atomic_receipts (
        owner_id TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        method TEXT NOT NULL,
        operation_key TEXT NOT NULL,
        params_schema_version INTEGER NOT NULL CHECK (params_schema_version >= 1),
        canonical_payload BLOB NOT NULL,
        canonical_payload_len INTEGER NOT NULL CHECK (canonical_payload_len >= 0),
        result_json TEXT NOT NULL,
        receipt_state TEXT NOT NULL CHECK (receipt_state = 'committed'),
        delivery_state TEXT CHECK (delivery_state IS NULL OR delivery_state IN ('not_sent', 'acked')),
        outbox_event_id TEXT,
        PRIMARY KEY (owner_id, profile_id, method, operation_key)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS atomic_outbox (
        event_seq INTEGER PRIMARY KEY CHECK (event_seq >= 1),
        event_id TEXT NOT NULL UNIQUE,
        owner_id TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        topic TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        payload_bytes INTEGER NOT NULL CHECK (payload_bytes >= 0),
        delivery_state TEXT NOT NULL CHECK (delivery_state IN ('not_sent', 'acked')),
        UNIQUE (delivery_state, event_seq)
    ) STRICT;",
    "CREATE TABLE IF NOT EXISTS atomic_budget (
        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
        remaining_units INTEGER NOT NULL CHECK (remaining_units >= 0)
    ) STRICT;",
];

/// Profile-local **logical** size, retention, and synthetic budget limits chosen at migration
/// time. `max_logical_bytes` and `completion_reserve_logical_bytes` govern logical command volume
/// with margin for completion, not exact SQLite page allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicLimits {
    pub max_logical_bytes: u64,
    pub completion_reserve_logical_bytes: u64,
    pub max_journal_entries_per_task: u64,
    pub append_reserve_units: i64,
    pub initial_budget_units: i64,
}

impl Default for AtomicLimits {
    fn default() -> Self {
        Self {
            max_logical_bytes: 64 * 1024 * 1024,
            completion_reserve_logical_bytes: 1024 * 1024,
            max_journal_entries_per_task: 10_000,
            append_reserve_units: 1,
            initial_budget_units: 1_000_000,
        }
    }
}

impl AtomicLimits {
    /// Validates logical limits before creating or reading the atomic schema.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.max_logical_bytes == 0 || i64::try_from(self.max_logical_bytes).is_err() {
            return Err(StorageError::InvalidConfig(
                "max_logical_bytes must be in 1..=i64::MAX",
            ));
        }
        if self.completion_reserve_logical_bytes > self.max_logical_bytes {
            return Err(StorageError::InvalidConfig(
                "completion_reserve_logical_bytes must not exceed max_logical_bytes",
            ));
        }
        if self.max_journal_entries_per_task == 0
            || self.max_journal_entries_per_task > MAX_SAFE_JS_INT
        {
            return Err(StorageError::InvalidConfig(
                "max_journal_entries_per_task must be in 1..=MAX_SAFE_JS_INT",
            ));
        }
        if self.append_reserve_units < 0 {
            return Err(StorageError::InvalidConfig(
                "append_reserve_units must be >= 0",
            ));
        }
        if self.initial_budget_units < 0 {
            return Err(StorageError::InvalidConfig(
                "initial_budget_units must be >= 0",
            ));
        }
        Ok(())
    }
}

/// Trusted caller identity supplied by the core transport/authorization layer, never by DTOs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedContext {
    owner_id: String,
    profile_id: ProfileId,
    authority_revision: u64,
}

impl TrustedContext {
    /// Constructs a validated trusted context bound to one owner, profile, and authority revision.
    pub fn new(
        owner_id: impl Into<String>,
        profile_id: ProfileId,
        authority_revision: u64,
    ) -> Result<Self, AtomicError> {
        let owner_id = owner_id.into();
        if !is_clean_identifier(&owner_id, 256) {
            return Err(AtomicError::InvalidParams("invalid trusted owner id"));
        }
        if authority_revision == 0 {
            return Err(AtomicError::InvalidParams(
                "authority_revision must be >= 1",
            ));
        }
        Ok(Self {
            owner_id,
            profile_id,
            authority_revision,
        })
    }

    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    pub fn authority_revision(&self) -> u64 {
        self.authority_revision
    }
}

/// Sanitized refusal / queue / storage error without request payloads or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtomicError {
    PolicyDenied,
    ProfileMismatch,
    InvalidParams(&'static str),
    NotFound,
    ReceiptNotFound,
    FencingConflict,
    IdempotencyConflict,
    CapacityLimitExceeded(&'static str),
    Queue(QueueError),
    Cancelled(CancelReason),
    Storage(StorageError),
}

impl AtomicError {
    /// Converts the error into a wire-safe [`PortError`] without leaking payloads or keys.
    pub fn port_error(&self) -> PortError {
        match self {
            Self::PolicyDenied => PortError::new(RpcErrorCode::POLICY_DENIED, "policy denied"),
            Self::ProfileMismatch => {
                PortError::new(RpcErrorCode::POLICY_DENIED, "profile mismatch")
            }
            Self::InvalidParams(msg) => PortError::new(RpcErrorCode::INVALID_PARAMS, *msg),
            Self::NotFound => PortError::new(RpcErrorCode::NOT_FOUND, "not found"),
            Self::ReceiptNotFound => PortError::with_data(
                RpcErrorCode::NOT_FOUND,
                "operation receipt not found",
                serde_json::json!({ "receipt_state": "absent" }),
            ),
            Self::FencingConflict => PortError::new(
                RpcErrorCode::FENCING_CONFLICT,
                "fencing epoch or object version conflict",
            ),
            Self::IdempotencyConflict => {
                PortError::new(RpcErrorCode::IDEMPOTENCY_CONFLICT, "idempotency conflict")
            }
            Self::CapacityLimitExceeded(msg) => {
                PortError::new(RpcErrorCode::CAPACITY_LIMIT_EXCEEDED, *msg)
            }
            Self::Queue(err) => match err {
                QueueError::InvalidConfig(_)
                | QueueError::InvalidIdentifier
                | QueueError::InvalidWorkSpec(_) => {
                    PortError::new(RpcErrorCode::INVALID_PARAMS, "invalid writer work spec")
                }
                QueueError::ProfileMismatch => {
                    PortError::new(RpcErrorCode::POLICY_DENIED, "profile mismatch")
                }
                QueueError::AdmissionClosed | QueueError::WriterStopped => {
                    PortError::new(RpcErrorCode::INTERNAL_ERROR, "writer unavailable")
                }
                _ => PortError::new(
                    RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                    "writer queue capacity limit",
                ),
            },
            Self::Cancelled(_) => {
                PortError::new(RpcErrorCode::INTERNAL_ERROR, "operation cancelled")
            }
            Self::Storage(err) => match err {
                StorageError::Database { message, .. } if *message == "disk full" => {
                    PortError::new(
                        RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
                        "profile storage space exhausted",
                    )
                }
                _ => PortError::new(RpcErrorCode::INTERNAL_ERROR, "profile storage error"),
            },
        }
    }
}

impl fmt::Display for AtomicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDenied => f.write_str("policy denied"),
            Self::ProfileMismatch => f.write_str("profile mismatch"),
            Self::InvalidParams(msg) => write!(f, "invalid params: {msg}"),
            Self::NotFound => f.write_str("not found"),
            Self::ReceiptNotFound => f.write_str("receipt not found"),
            Self::FencingConflict => f.write_str("fencing epoch or object version conflict"),
            Self::IdempotencyConflict => f.write_str("idempotency conflict"),
            Self::CapacityLimitExceeded(msg) => write!(f, "capacity limit exceeded: {msg}"),
            Self::Queue(err) => write!(f, "writer queue error: {err}"),
            Self::Cancelled(reason) => write!(f, "cancelled before start: {reason:?}"),
            Self::Storage(err) => write!(f, "profile storage error: {err}"),
        }
    }
}

impl std::error::Error for AtomicError {}

impl From<StorageError> for AtomicError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value)
    }
}

/// Honest result of an atomic submission: only [`Self::Committed`] confirms SQLCipher `COMMIT`.
#[derive(Clone, PartialEq)]
pub enum AtomicOutcome<T> {
    Committed {
        operation_key: OperationKey,
        value: T,
        replayed: bool,
    },
    Refused {
        operation_key: OperationKey,
        error: AtomicError,
    },
    Uncertain {
        operation_key: OperationKey,
        reason: UncertaintyReason,
    },
}

impl<T: fmt::Debug> fmt::Debug for AtomicOutcome<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Committed {
                value, replayed, ..
            } => f
                .debug_struct("Committed")
                .field("operation_key", &"<redacted>")
                .field("value", value)
                .field("replayed", replayed)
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

/// Deterministic post-statement crash/fault points used only by unit tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    AfterReserve,
    AfterTaskState,
    AfterJournal,
    AfterReceipt,
    AfterOutbox,
    AfterMeta,
    AfterCommit,
}

#[cfg(test)]
pub type AtomicFaultHook = Arc<dyn Fn(FaultPoint) + Send + Sync>;

/// Opt-in internal fault injection point used strictly by `--local-test-profile` (`#109` stage 2).
///
/// Always `None` outside `AtomicProfile::start_for_local_test`; never exposed via public API,
/// CLI flags, or RPC.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalTestFault {
    None,
    ExitAfterReserve,
    ExitAfterTaskState,
    ExitAfterJournal,
    ExitAfterReceipt,
    ExitAfterMeta,
    DiskFullBeforeCommit,
}

/// Opaque validated `task.create` request prepared from one raw NDJSON frame.
pub struct PreparedCreateTask {
    ctx: TrustedContext,
    operation_key: OperationKey,
    params_schema_version: u32,
    canonical_payload: Vec<u8>,
    spec: TaskSpec,
    created_at_ms: u64,
    result_budget: Option<usize>,
    payload_bytes: usize,
}

impl PreparedCreateTask {
    pub fn operation_key(&self) -> &OperationKey {
        &self.operation_key
    }

    #[cfg(unix)]
    pub(crate) fn trusted_context(&self) -> &TrustedContext {
        &self.ctx
    }

    pub(crate) fn declared_payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

impl fmt::Debug for PreparedCreateTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedCreateTask")
            .field("operation_key", &"<redacted>")
            .field("params_schema_version", &self.params_schema_version)
            .field("spec", &"<redacted>")
            .field("canonical_payload_len", &self.canonical_payload.len())
            .finish()
    }
}

/// Opaque validated `task.get_handoff` request prepared from one raw NDJSON frame.
pub struct PreparedGetHandoff {
    ctx: TrustedContext,
    task_id: TaskId,
    result_budget: Option<usize>,
    payload_bytes: usize,
}

impl PreparedGetHandoff {
    pub(crate) fn declared_payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

impl fmt::Debug for PreparedGetHandoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedGetHandoff")
            .field("task_id", &"<redacted>")
            .field("payload_bytes", &self.payload_bytes)
            .finish()
    }
}

/// Opaque validated `task.append_journal` request prepared from one raw NDJSON frame.
///
/// Only validated typed fields needed for execution are retained; the full
/// [`TaskJournalEntry`] (including summary/artifacts/verdict) is not stored in the queue and is
/// never re-serialized in the transaction. The canonical payload is stored once in the receipt.
pub struct PreparedAppendJournal {
    ctx: TrustedContext,
    operation_key: OperationKey,
    params_schema_version: u32,
    canonical_payload: Vec<u8>,
    task_id: TaskId,
    entry_id: String,
    step_index: u64,
    fencing_epoch: FencingEpoch,
    expected_task_version: u64,
    result_budget: Option<usize>,
    payload_bytes: usize,
}

impl PreparedAppendJournal {
    pub fn operation_key(&self) -> &OperationKey {
        &self.operation_key
    }

    pub fn task_id(&self) -> &TaskId {
        &self.task_id
    }

    #[cfg(unix)]
    pub(crate) fn trusted_context(&self) -> &TrustedContext {
        &self.ctx
    }

    pub(crate) fn declared_payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

impl fmt::Debug for PreparedAppendJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedAppendJournal")
            .field("operation_key", &"<redacted>")
            .field("params_schema_version", &self.params_schema_version)
            .field("entry", &"<redacted>")
            .field("canonical_payload_len", &self.canonical_payload.len())
            .finish()
    }
}

/// Opaque validated `operation.get_receipt` lookup prepared from one raw NDJSON frame.
#[derive(Debug, Clone)]
pub struct PreparedGetReceipt {
    ctx: TrustedContext,
    request: GetOperationReceiptRequest,
    result_budget: Option<usize>,
    payload_bytes: usize,
}

impl PreparedGetReceipt {
    fn declared_payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

/// Seed for a pre-existing task row (task creation is outside this slice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSeed {
    pub task_id: TaskId,
    pub fencing_epoch: u64,
    pub deliver_events: bool,
    pub object_version: u64,
}

impl TaskSeed {
    pub fn new(task_id: TaskId, fencing_epoch: u64, deliver_events: bool) -> Self {
        Self {
            task_id,
            fencing_epoch,
            deliver_events,
            object_version: 1,
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSnapshot {
    pub task_id: String,
    pub fencing_epoch: u64,
    pub state: String,
    pub object_version: u64,
    pub last_step_index: Option<u64>,
    pub journal_count: u64,
    pub journal_bytes: u64,
    pub deliver_events: bool,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSnapshot {
    pub task_id: String,
    pub chain_seq: u64,
    pub entry_id: String,
    pub step_index: u64,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptSnapshot {
    pub owner_id: String,
    pub profile_id: String,
    pub method: String,
    pub operation_key: ContractOperationKey,
    pub params_schema_version: u32,
    pub canonical_payload_len: u64,
    pub result_json: String,
    pub receipt_state: String,
    pub delivery_state: Option<DeliveryState>,
    pub outbox_event_id: Option<String>,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxSnapshot {
    pub event_seq: u64,
    pub event_id: String,
    pub topic: String,
    pub payload_json: String,
    pub payload_bytes: u64,
    pub delivery_state: DeliveryState,
}

/// Persisted atomic-tables snapshot for unit tests (no journal bodies or canonical keys).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicSnapshot {
    pub schema_version: u32,
    pub used_bytes: u64,
    pub next_event_seq: u64,
    pub remaining_units: i64,
    pub tasks: Vec<TaskSnapshot>,
    pub journal: Vec<JournalSnapshot>,
    pub receipts: Vec<ReceiptSnapshot>,
    pub outbox: Vec<OutboxSnapshot>,
}

/// Parses and canonicalizes one raw `task.create` NDJSON frame with `#97` metadata.
pub fn prepare_create_task_frame(
    raw_frame: &[u8],
    ctx: TrustedContext,
    created_at_ms: u64,
) -> Result<PreparedCreateTask, AtomicError> {
    validate_context(&ctx)?;
    if !is_js_safe_u64(created_at_ms) {
        return Err(AtomicError::InvalidParams(
            "created_at_ms must be <= MAX_SAFE_JS_INT",
        ));
    }
    if raw_frame.len() > MAX_FRAME_BYTES {
        return Err(AtomicError::InvalidParams("frame exceeds MAX_FRAME_BYTES"));
    }
    let text = std::str::from_utf8(raw_frame)
        .map_err(|_| AtomicError::InvalidParams("invalid UTF-8 frame"))?;
    let request: IdempotentRpcRequest = serde_json::from_str(text)
        .map_err(|_| AtomicError::InvalidParams("invalid idempotent JSON-RPC request"))?;
    request.validate().map_err(replay_error)?;
    if request.method != ATOMIC_METHOD_CREATE {
        return Err(AtomicError::InvalidParams("unsupported method"));
    }
    let response_id = request.response_id();
    let result_budget = ok_result_byte_budget(response_id.as_ref());
    let contract_key = request
        .operation_key
        .clone()
        .ok_or(AtomicError::InvalidParams("missing operation_key"))?;
    let operation_key = OperationKey::new(contract_key.as_str())
        .map_err(|_| AtomicError::InvalidParams("invalid operation_key"))?;
    reject_key_matching_request_id(&request.id, &operation_key)?;
    let params_schema_version = request
        .params_schema_version
        .ok_or(AtomicError::InvalidParams("missing params_schema_version"))?;
    if params_schema_version == 0 {
        return Err(AtomicError::InvalidParams("invalid params_schema_version"));
    }
    let params = request
        .params
        .as_ref()
        .filter(|value| value.is_object())
        .ok_or(AtomicError::InvalidParams("params must be an object"))?;
    validate_method_params_shape(RpcMethod::TaskCreate, Some(params))
        .map_err(|_| AtomicError::InvalidParams("invalid TaskSpec shape"))?;
    let canonical =
        canonicalize_replay_request_payload(&request.method, params_schema_version, params)
            .map_err(replay_error)?;
    let spec: TaskSpec = serde_json::from_value(params.clone())
        .map_err(|_| AtomicError::InvalidParams("invalid TaskSpec"))?;
    validate_task_spec(&spec)?;
    let mut payload_bytes = canonical
        .len()
        .checked_add(spec.task_id.as_str().len())
        .and_then(|value| {
            value.checked_add(
                spec.parent_task_id
                    .as_ref()
                    .map_or(0, |parent| parent.as_str().len()),
            )
        })
        .and_then(|value| value.checked_add(spec.goal.len()))
        .and_then(|value| value.checked_add(operation_key.as_str().len()))
        .and_then(|value| value.checked_add(ctx.owner_id.len()))
        .and_then(|value| value.checked_add(ctx.profile_id.as_str().len()))
        .ok_or(AtomicError::InvalidParams("command payload size overflow"))?;
    // Empty strings still occupy String slots in the two retained Vecs.
    let overflow = || AtomicError::InvalidParams("command payload size overflow");
    for entries in [&spec.acceptance_criteria, &spec.constraints] {
        let slots = entries
            .capacity()
            .checked_mul(size_of::<String>())
            .ok_or_else(overflow)?;
        payload_bytes = payload_bytes.checked_add(slots).ok_or_else(overflow)?;
        for item in entries {
            payload_bytes = payload_bytes
                .checked_add(item.capacity())
                .ok_or_else(overflow)?;
        }
    }
    Ok(PreparedCreateTask {
        ctx,
        operation_key,
        params_schema_version,
        canonical_payload: canonical.into_bytes(),
        spec,
        created_at_ms,
        result_budget,
        payload_bytes,
    })
}

/// Parses one raw `task.get_handoff` NDJSON frame using the contract DTOs.
pub fn prepare_get_handoff_frame(
    raw_frame: &[u8],
    ctx: TrustedContext,
) -> Result<PreparedGetHandoff, AtomicError> {
    validate_context(&ctx)?;
    if raw_frame.len() > MAX_FRAME_BYTES {
        return Err(AtomicError::InvalidParams("frame exceeds MAX_FRAME_BYTES"));
    }
    let text = std::str::from_utf8(raw_frame)
        .map_err(|_| AtomicError::InvalidParams("invalid UTF-8 frame"))?;
    let value =
        parse_json_unique(text).map_err(|_| AtomicError::InvalidParams("invalid JSON frame"))?;
    let serde_json::Value::Object(mut map) = value else {
        return Err(AtomicError::InvalidParams("request must be a JSON object"));
    };
    if map.remove("jsonrpc").as_ref().and_then(|v| v.as_str()) != Some("2.0") {
        return Err(AtomicError::InvalidParams("invalid jsonrpc version"));
    }
    let resp_id = match map.remove("id") {
        None => return Err(AtomicError::InvalidParams("notification is not supported")),
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Number(n)) => Some(RpcId::Number(
            n.as_u64()
                .ok_or(AtomicError::InvalidParams("invalid request id"))?,
        )),
        Some(serde_json::Value::String(s)) => Some(RpcId::String(s)),
        Some(_) => return Err(AtomicError::InvalidParams("invalid request id")),
    };
    if map.remove("method").as_ref().and_then(|v| v.as_str()) != Some(ATOMIC_METHOD_GET_HANDOFF) {
        return Err(AtomicError::InvalidParams("unsupported method"));
    }
    let params = map
        .remove("params")
        .ok_or(AtomicError::InvalidParams("missing handoff params"))?;
    validate_method_params_shape(RpcMethod::TaskGetHandoff, Some(&params))
        .map_err(|_| AtomicError::InvalidParams("invalid handoff params shape"))?;
    let task_params: TaskIdParams = serde_json::from_value(params)
        .map_err(|_| AtomicError::InvalidParams("invalid TaskIdParams"))?;
    if !is_clean_identifier(task_params.task_id.as_str(), 256) {
        return Err(AtomicError::InvalidParams("invalid task_id"));
    }
    let result_budget = ok_result_byte_budget(resp_id.as_ref());
    let payload_bytes = ctx
        .owner_id
        .len()
        .checked_add(ctx.profile_id.as_str().len())
        .and_then(|value| value.checked_add(task_params.task_id.as_str().len()))
        .ok_or(AtomicError::InvalidParams("command payload size overflow"))?;
    Ok(PreparedGetHandoff {
        ctx,
        task_id: task_params.task_id,
        result_budget,
        payload_bytes,
    })
}

/// Parses and canonicalizes one raw `task.append_journal` NDJSON frame with `#97` metadata.
///
/// Metadata (`operation_key`, `params_schema_version`, canonical payload) and the typed
/// [`TaskJournalEntry`] are derived from the same frame bytes. The `expected_task_version`
/// precondition field is mandatory; a frames without it (or with `null`) is rejected so the
/// transaction cannot fall back to a stale read. The response byte budget is derived from the
/// real RPC `id` of this same frame. `expected_task_version` is an internal precondition of this
/// test slice, not part of the accepted `#97` schema and not a public RPC contract.
pub fn prepare_append_journal_frame(
    raw_frame: &[u8],
    ctx: TrustedContext,
) -> Result<PreparedAppendJournal, AtomicError> {
    validate_context(&ctx)?;
    if raw_frame.len() > MAX_FRAME_BYTES {
        return Err(AtomicError::InvalidParams("frame exceeds MAX_FRAME_BYTES"));
    }
    let text = std::str::from_utf8(raw_frame)
        .map_err(|_| AtomicError::InvalidParams("invalid UTF-8 frame"))?;
    let request: IdempotentRpcRequest = serde_json::from_str(text)
        .map_err(|_| AtomicError::InvalidParams("invalid idempotent JSON-RPC request"))?;
    request.validate().map_err(replay_error)?;
    if request.method != ATOMIC_METHOD_APPEND_JOURNAL {
        return Err(AtomicError::InvalidParams("unsupported method"));
    }
    let response_id = request.response_id();
    let result_budget = ok_result_byte_budget(response_id.as_ref());
    let contract_key = request
        .operation_key
        .clone()
        .ok_or(AtomicError::InvalidParams("missing operation_key"))?;
    let operation_key = OperationKey::new(contract_key.as_str())
        .map_err(|_| AtomicError::InvalidParams("invalid operation_key"))?;
    reject_key_matching_request_id(&request.id, &operation_key)?;
    let params_schema_version = request
        .params_schema_version
        .ok_or(AtomicError::InvalidParams("missing params_schema_version"))?;
    if params_schema_version == 0 {
        return Err(AtomicError::InvalidParams("invalid params_schema_version"));
    }
    let params = request
        .params
        .as_ref()
        .filter(|value| value.is_object())
        .ok_or(AtomicError::InvalidParams("params must be an object"))?;
    validate_method_params_shape(RpcMethod::TaskAppendJournal, Some(params))
        .map_err(|_| AtomicError::InvalidParams("invalid TaskJournalEntry shape"))?;
    let canonical =
        canonicalize_replay_request_payload(&request.method, params_schema_version, params)
            .map_err(replay_error)?;
    let expected_task_version = match params.get("expected_task_version") {
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .filter(|value| *value >= 1 && is_js_safe_u64(*value))
            .ok_or(AtomicError::InvalidParams("invalid expected_task_version"))?,
        None | Some(serde_json::Value::Null) => {
            return Err(AtomicError::InvalidParams("missing expected_task_version"));
        }
        Some(_) => {
            return Err(AtomicError::InvalidParams("invalid expected_task_version"));
        }
    };
    let entry: TaskJournalEntry = serde_json::from_value(params.clone())
        .map_err(|_| AtomicError::InvalidParams("invalid TaskJournalEntry"))?;
    validate_entry(&entry)?;
    let task_id = entry.task_id.clone();
    let entry_id = entry.entry_id.clone();
    let step_index = entry.step_index;
    let fencing_epoch = entry.fencing_epoch;
    drop(entry);
    let payload_bytes = canonical
        .len()
        .checked_add(task_id.as_str().len())
        .and_then(|value| value.checked_add(entry_id.len()))
        .and_then(|value| value.checked_add(operation_key.as_str().len()))
        .and_then(|value| value.checked_add(ctx.owner_id.len()))
        .and_then(|value| value.checked_add(ctx.profile_id.as_str().len()))
        .ok_or(AtomicError::InvalidParams("command payload size overflow"))?;
    Ok(PreparedAppendJournal {
        ctx,
        operation_key,
        params_schema_version,
        canonical_payload: canonical.into_bytes(),
        task_id,
        entry_id,
        step_index,
        fencing_epoch,
        expected_task_version,
        result_budget,
        payload_bytes,
    })
}

/// Parses one raw `operation.get_receipt` NDJSON frame using the contract DTOs.
pub fn prepare_get_receipt_frame(
    raw_frame: &[u8],
    ctx: TrustedContext,
) -> Result<PreparedGetReceipt, AtomicError> {
    validate_context(&ctx)?;
    if raw_frame.len() > MAX_FRAME_BYTES {
        return Err(AtomicError::InvalidParams("frame exceeds MAX_FRAME_BYTES"));
    }
    let text = std::str::from_utf8(raw_frame)
        .map_err(|_| AtomicError::InvalidParams("invalid UTF-8 frame"))?;
    let request: IdempotentRpcRequest = serde_json::from_str(text)
        .map_err(|_| AtomicError::InvalidParams("invalid idempotent JSON-RPC request"))?;
    request.validate().map_err(replay_error)?;
    if request.method != OPERATION_GET_RECEIPT_METHOD {
        return Err(AtomicError::InvalidParams("unsupported method"));
    }
    let response_id = request.response_id();
    let result_budget = ok_result_byte_budget(response_id.as_ref());
    let params = request
        .params
        .as_ref()
        .ok_or(AtomicError::InvalidParams("missing receipt params"))?;
    validate_operation_get_receipt_params_shape(Some(params))
        .map_err(|_| AtomicError::InvalidParams("invalid receipt params"))?;
    let get_request: GetOperationReceiptRequest = serde_json::from_value(params.clone())
        .map_err(|_| AtomicError::InvalidParams("invalid receipt request"))?;
    get_request
        .validate()
        .map_err(|_| AtomicError::InvalidParams("invalid receipt request"))?;
    let payload_bytes = ctx
        .owner_id
        .len()
        .checked_add(ctx.profile_id.as_str().len())
        .and_then(|value| value.checked_add(get_request.method.len()))
        .and_then(|value| value.checked_add(get_request.operation_key.as_str().len()))
        .ok_or(AtomicError::InvalidParams("command payload size overflow"))?;
    Ok(PreparedGetReceipt {
        ctx,
        request: get_request,
        result_budget,
        payload_bytes,
    })
}

/// Creates the atomic schema in its own transaction before any queue work starts.
pub fn migrate(storage: &mut ProfileStorage, limits: AtomicLimits) -> Result<(), StorageError> {
    limits.validate()?;
    let profile_id = storage.profile_id().clone();
    storage.with_transaction(|tx| {
        require_file_profile(tx, &profile_id)?;
        let existing_tables = count_rows(tx, ATOMIC_TABLE_COUNT_SQL, &[])?;
        if existing_tables == 0 {
            for &ddl in SCHEMA_DDL {
                tx.execute(ddl, &[])?;
            }
            tx.execute(
                "INSERT INTO _guanxi_atomic_meta (
                    singleton_id, schema_version, logical_max_bytes,
                    completion_reserve_logical_bytes, max_journal_entries_per_task,
                    append_reserve_units, used_bytes, next_event_seq
                ) VALUES (1, ?1, ?2, ?3, ?4, ?5, 0, 1);",
                &[
                    SqlValue::Integer(i64::from(ATOMIC_SCHEMA_VERSION)),
                    SqlValue::Integer(u64_i64(limits.max_logical_bytes)?),
                    SqlValue::Integer(u64_i64(limits.completion_reserve_logical_bytes)?),
                    SqlValue::Integer(u64_i64(limits.max_journal_entries_per_task)?),
                    SqlValue::Integer(limits.append_reserve_units),
                ],
            )?;
            tx.execute(
                "INSERT INTO atomic_budget (singleton_id, remaining_units) VALUES (1, ?1);",
                &[SqlValue::Integer(limits.initial_budget_units)],
            )?;
            return Ok(());
        }
        require_schema(tx)?;
        Ok(())
    })
}

/// Inserts a pre-existing empty task row for trusted core code inside an already open
/// transaction.
///
/// Must only be called by trusted core code with `owner_id` derived from an authenticated
/// [`TrustedContext`], never from RPC DTOs. Does not open or commit transactions or queues.
pub fn seed_task_state_tx(
    tx: &mut StorageTx<'_>,
    owner_id: &str,
    profile_id: &ProfileId,
    seed: &TaskSeed,
) -> Result<(), StorageError> {
    if !is_clean_identifier(owner_id, 256) {
        return Err(StorageError::InvalidConfig("invalid task owner_id"));
    }
    let epoch = u64_i64(seed.fencing_epoch)?;
    let object_version = u64_i64(seed.object_version)?;
    if seed.fencing_epoch == 0 || !is_js_safe_u64(seed.fencing_epoch) {
        return Err(StorageError::InvalidConfig(
            "task fencing_epoch must be in 1..=MAX_SAFE_JS_INT",
        ));
    }
    if seed.object_version == 0 || !is_js_safe_u64(seed.object_version) {
        return Err(StorageError::InvalidConfig(
            "task object_version must be in 1..=MAX_SAFE_JS_INT",
        ));
    }
    if !is_clean_identifier(seed.task_id.as_str(), 256) {
        return Err(StorageError::InvalidConfig("invalid task_id"));
    }
    require_file_profile(tx, profile_id)?;
    require_schema(tx)?;
    tx.execute(
        "INSERT INTO atomic_tasks (
            task_id, owner_id, fencing_epoch, state, object_version, last_step_index,
            journal_count, journal_bytes, deliver_events
        ) VALUES (?1, ?2, ?3, 'pending', ?4, NULL, 0, 0, ?5);",
        &[
            SqlValue::Text(seed.task_id.as_str().to_owned()),
            SqlValue::Text(owner_id.to_owned()),
            SqlValue::Integer(epoch),
            SqlValue::Integer(object_version),
            SqlValue::Integer(i64::from(seed.deliver_events)),
        ],
    )?;
    Ok(())
}

/// Inserts a test-seeded task row through the shared trusted transaction helper (test-only).
#[cfg(test)]
pub(crate) fn seed_task_state(
    storage: &mut ProfileStorage,
    owner_id: &str,
    seed: &TaskSeed,
) -> Result<(), StorageError> {
    let profile_id = storage.profile_id().clone();
    storage.with_transaction(|tx| seed_task_state_tx(tx, owner_id, &profile_id, seed))
}

/// Upserts an authority row for trusted core code inside an already open transaction.
///
/// Must only be called by trusted core code; `owner_id`, `profile_id`, `method`, and revision must
/// come from authenticated core state, never from RPC DTOs. Verifies file profile binding,
/// refuses revision rollback, and refuses re-opening a revoked row at the same revision. Does not
/// open or commit transactions or queues.
pub fn set_authority_tx(
    tx: &mut StorageTx<'_>,
    owner_id: &str,
    profile_id: &ProfileId,
    method: &str,
    revision: u64,
    revoked: bool,
) -> Result<(), StorageError> {
    if !is_clean_identifier(owner_id, 256) || !is_clean_rpc_method_name(method) || revision == 0 {
        return Err(StorageError::InvalidConfig("invalid authority row"));
    }
    let revision = u64_i64(revision)?;
    require_file_profile(tx, profile_id)?;
    require_schema(tx)?;
    let updated = tx.execute(
        "INSERT INTO atomic_authority (owner_id, profile_id, method, revision, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (owner_id, profile_id, method) DO UPDATE SET
            revision = excluded.revision,
            revoked = excluded.revoked
         WHERE excluded.revision > atomic_authority.revision
            OR (excluded.revision = atomic_authority.revision
                AND NOT (atomic_authority.revoked = 1 AND excluded.revoked = 0));",
        &[
            SqlValue::Text(owner_id.to_owned()),
            SqlValue::Text(profile_id.as_str().to_owned()),
            SqlValue::Text(method.to_owned()),
            SqlValue::Integer(revision),
            SqlValue::Integer(i64::from(revoked)),
        ],
    )?;
    if updated != 1 {
        return Err(StorageError::InvalidConfig(
            "authority revision cannot decrease or reopen a revoked row at the same revision",
        ));
    }
    Ok(())
}

/// Thin test wrapper around [`set_authority_tx`] preserving the prior seeding API.
#[cfg(test)]
pub(crate) fn set_authority(
    storage: &mut ProfileStorage,
    owner_id: &str,
    profile_id: &ProfileId,
    method: &str,
    revision: u64,
    revoked: bool,
) -> Result<(), StorageError> {
    if profile_id != storage.profile_id() {
        return Err(StorageError::ProfileMismatch);
    }
    storage.with_transaction(|tx| {
        set_authority_tx(tx, owner_id, profile_id, method, revision, revoked)
    })
}

/// Sets the synthetic profile budget remaining units used to test in-transaction reserves
/// (test-only).
#[cfg(test)]
pub(crate) fn set_budget_remaining(
    storage: &mut ProfileStorage,
    remaining_units: i64,
) -> Result<(), StorageError> {
    if remaining_units < 0 {
        return Err(StorageError::InvalidConfig("remaining_units must be >= 0"));
    }
    let profile_id = storage.profile_id().clone();
    storage.with_transaction(|tx| {
        require_file_profile(tx, &profile_id)?;
        require_schema(tx)?;
        tx.execute(
            "INSERT INTO atomic_budget (singleton_id, remaining_units) VALUES (1, ?1)
             ON CONFLICT (singleton_id) DO UPDATE SET remaining_units = excluded.remaining_units;",
            &[SqlValue::Integer(remaining_units)],
        )?;
        Ok(())
    })
}

/// Reads the persisted atomic snapshot directly from an owned `ProfileStorage` (test-only).
#[cfg(test)]
pub(crate) fn snapshot_profile(
    storage: &mut ProfileStorage,
) -> Result<AtomicSnapshot, StorageError> {
    let profile_id = storage.profile_id().clone();
    storage.with_transaction(|tx| {
        require_file_profile(tx, &profile_id)?;
        require_schema(tx)?;
        read_snapshot(tx)
    })
}

/// Trusted validated metadata for one reusable idempotent command envelope.
pub(crate) struct CommandRequest<'a> {
    pub ctx: &'a TrustedContext,
    pub method: &'a str,
    pub operation_key: &'a OperationKey,
    pub params_schema_version: u32,
    pub canonical_payload: &'a [u8],
}

/// Stored result returned on idempotent replay without creating any new action.
pub(crate) struct StoredCommand {
    pub result_json: String,
}

/// Result of the shared command precondition/authority/canonical check.
pub(crate) enum CommandStart {
    Replay(StoredCommand),
    Fresh(CommandMeta),
}

/// Snapshot of profile-local metadata read inside the current transaction.
pub(crate) struct CommandMeta {
    logical_max_bytes: i64,
    completion_reserve_logical_bytes: i64,
    max_journal_entries_per_task: i64,
    append_reserve_units: i64,
    used_bytes: i64,
    next_event_seq: i64,
}

/// Planned outbox row with a short stable profile-local event id derived from `event_seq`.
pub(crate) struct OutboxEventPlan<'a> {
    pub event_seq: i64,
    pub event_id: String,
    pub topic: &'a str,
    pub payload_json: &'a str,
    pub payload_bytes: i64,
}

/// Planned logical volume charge for one command.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct CommandUsage {
    new_used_bytes: i64,
}

/// Verifies the file-bound profile, schema, and current DB authority revision/revocation.
///
/// Available to neighboring `storage/*.rs` modules for use inside their own open transaction.
pub(crate) fn verify_command_access(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
) -> Result<CommandMeta, StorageError> {
    if file_profile(tx)? != ctx.profile_id().as_str() {
        return Err(refuse(AtomicError::ProfileMismatch));
    }
    require_schema(tx)?;
    let meta = read_meta(tx)?;
    require_authority(tx, ctx, method)?;
    Ok(meta)
}

/// Checks profile, authority, and canonical replay metadata before a new command starts.
///
/// Known keys with a different schema version/canonical payload return an idempotency conflict
/// rather than an unsupported-version refusal. Unseen keys accept only `params_schema_version ==
/// 1`. For a fresh command returns the transaction metadata snapshot; for a replay returns the
/// stored cleaned result without mutating anything.
pub(crate) fn begin_command(
    tx: &mut StorageTx<'_>,
    request: &CommandRequest<'_>,
) -> Result<CommandStart, StorageError> {
    check_command_start(tx, request, true)
}

fn check_command_start(
    tx: &mut StorageTx<'_>,
    request: &CommandRequest<'_>,
    check_schema_version_on_fresh: bool,
) -> Result<CommandStart, StorageError> {
    if !is_clean_rpc_method_name(request.method) {
        return Err(refuse(AtomicError::InvalidParams("invalid command method")));
    }
    let meta = verify_command_access(tx, request.ctx, request.method)?;
    if let Some(row) = load_receipt(
        tx,
        request.ctx,
        request.method,
        request.operation_key.as_str(),
    )? {
        if row.params_schema_version != i64::from(request.params_schema_version)
            || row.canonical_payload.as_slice() != request.canonical_payload
        {
            return Err(refuse(AtomicError::IdempotencyConflict));
        }
        return Ok(CommandStart::Replay(StoredCommand {
            result_json: row.result_json,
        }));
    }
    if check_schema_version_on_fresh && request.params_schema_version != 1 {
        return Err(refuse(AtomicError::InvalidParams(
            "unsupported params_schema_version",
        )));
    }
    Ok(CommandStart::Fresh(meta))
}

/// Writes the shared committed receipt row inside the caller's transaction.
///
/// The row with its minimal protected fields also serves as the shared audit summary; it stores
/// the cleaned response and canonical idempotency payload only (no journal body copy).
pub(crate) fn write_command_receipt(
    tx: &mut StorageTx<'_>,
    request: &CommandRequest<'_>,
    cleaned_result_json: &str,
    outbox_event_id: Option<&str>,
) -> Result<(), StorageError> {
    if request.params_schema_version != 1 {
        return Err(refuse(AtomicError::InvalidParams(
            "unsupported params_schema_version",
        )));
    }
    let canonical_len = u64_i64(u64::try_from(request.canonical_payload.len()).map_err(|_| {
        StorageError::TransactionFailed("canonical payload size overflow".to_owned())
    })?)?;
    let delivery_state = outbox_event_id.map(|_| "not_sent");
    let inserted = tx
        .execute(
            "INSERT INTO atomic_receipts (
                owner_id, profile_id, method, operation_key, params_schema_version,
                canonical_payload, canonical_payload_len, result_json, receipt_state,
                delivery_state, outbox_event_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'committed', ?9, ?10);",
            &[
                SqlValue::Text(request.ctx.owner_id().to_owned()),
                SqlValue::Text(request.ctx.profile_id().as_str().to_owned()),
                SqlValue::Text(request.method.to_owned()),
                SqlValue::Text(request.operation_key.as_str().to_owned()),
                SqlValue::Integer(i64::from(request.params_schema_version)),
                SqlValue::Blob(request.canonical_payload.to_vec()),
                SqlValue::Integer(canonical_len),
                SqlValue::Text(cleaned_result_json.to_owned()),
                delivery_state.map_or(SqlValue::Null, |value| SqlValue::Text(value.to_owned())),
                outbox_event_id.map_or(SqlValue::Null, |value| SqlValue::Text(value.to_owned())),
            ],
        )
        .map_err(|err| map_constraint(err, "duplicate receipt"))?;
    if inserted != 1 {
        return Err(StorageError::TransactionFailed(
            "receipt insert failed".to_owned(),
        ));
    }
    Ok(())
}

/// Plans one clean core outbox event with a short stable id `evt:{event_seq}`.
pub(crate) fn plan_outbox_event<'a>(
    meta: &CommandMeta,
    topic: &'a str,
    payload_json: &'a str,
) -> Result<OutboxEventPlan<'a>, StorageError> {
    if !is_clean_identifier(topic, 256) {
        return Err(refuse(AtomicError::InvalidParams("invalid outbox topic")));
    }
    if meta.next_event_seq < 1 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid next_event_seq".to_owned(),
        });
    }
    let event_seq = meta.next_event_seq;
    let event_id = format!("evt:{event_seq}");
    if !is_clean_identifier(&event_id, 256) {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "event id exceeds identifier limit".to_owned(),
        });
    }
    let payload_bytes = u64_i64(u64::try_from(payload_json.len()).map_err(|_| {
        StorageError::TransactionFailed("outbox payload size overflow".to_owned())
    })?)?;
    Ok(OutboxEventPlan {
        event_seq,
        event_id,
        topic,
        payload_json,
        payload_bytes,
    })
}

/// Inserts one planned outbox event owned by the trusted context inside the current transaction.
pub(crate) fn write_outbox_event(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    event: &OutboxEventPlan<'_>,
) -> Result<(), StorageError> {
    let inserted = tx
        .execute(
            "INSERT INTO atomic_outbox (
                event_seq, event_id, owner_id, profile_id, topic,
                payload_json, payload_bytes, delivery_state
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'not_sent');",
            &[
                SqlValue::Integer(event.event_seq),
                SqlValue::Text(event.event_id.clone()),
                SqlValue::Text(ctx.owner_id().to_owned()),
                SqlValue::Text(ctx.profile_id().as_str().to_owned()),
                SqlValue::Text(event.topic.to_owned()),
                SqlValue::Text(event.payload_json.to_owned()),
                SqlValue::Integer(event.payload_bytes),
            ],
        )
        .map_err(|err| map_constraint(err, "duplicate outbox event"))?;
    if inserted != 1 {
        return Err(StorageError::TransactionFailed(
            "outbox insert failed".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum UsageLimitKind {
    NormalWithCompletionReserve,
    RevocationCompletionReserve,
}

fn plan_usage_with_limit(
    meta: &CommandMeta,
    cost_bytes: usize,
    limit_kind: UsageLimitKind,
) -> Result<CommandUsage, StorageError> {
    if meta.logical_max_bytes <= 0
        || meta.completion_reserve_logical_bytes < 0
        || meta.completion_reserve_logical_bytes > meta.logical_max_bytes
        || meta.used_bytes < 0
        || meta.next_event_seq < 1
    {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid atomic limits or metadata".to_owned(),
        });
    }
    let (allowed, exhausted_msg) = match limit_kind {
        UsageLimitKind::NormalWithCompletionReserve => (
            meta.logical_max_bytes
                .checked_sub(meta.completion_reserve_logical_bytes)
                .ok_or_else(|| StorageError::IntegrityCheckFailed {
                    detail: "invalid atomic limits".to_owned(),
                })?,
            "logical profile volume or completion reserve exhausted",
        ),
        UsageLimitKind::RevocationCompletionReserve => {
            (meta.logical_max_bytes, "logical profile volume exhausted")
        }
    };
    let cost = u64_i64(
        u64::try_from(cost_bytes)
            .map_err(|_| StorageError::TransactionFailed("operation size overflow".to_owned()))?,
    )?;
    let next_used =
        meta.used_bytes
            .checked_add(cost)
            .ok_or_else(|| StorageError::IntegrityCheckFailed {
                detail: "used_bytes overflow".to_owned(),
            })?;
    if next_used > allowed {
        return Err(refuse(AtomicError::CapacityLimitExceeded(exhausted_msg)));
    }
    Ok(CommandUsage {
        new_used_bytes: next_used,
    })
}

/// Checks the logical profile volume limit (with completion reserve) before staging a command.
pub(crate) fn plan_command_usage(
    meta: &CommandMeta,
    cost_bytes: usize,
) -> Result<CommandUsage, StorageError> {
    plan_usage_with_limit(
        meta,
        cost_bytes,
        UsageLimitKind::NormalWithCompletionReserve,
    )
}

/// Checks the logical profile volume limit for a TCB-pinned revocation command, allowing use of
/// the completion reserve up to `logical_max_bytes` while never exceeding it.
///
/// Rejects any method outside [`GRANT_METHOD_REVOKE`] and [`TRUST_METHOD_REVOKE`] with
/// `PolicyDenied` so non-revocation commands cannot consume the completion reserve even from
/// inside the crate.
pub(crate) fn plan_revocation_usage(
    meta: &CommandMeta,
    request: &CommandRequest<'_>,
    cost_bytes: usize,
) -> Result<CommandUsage, StorageError> {
    if !matches!(request.method, GRANT_METHOD_REVOKE | TRUST_METHOD_REVOKE) {
        return Err(refuse(AtomicError::PolicyDenied));
    }
    plan_usage_with_limit(
        meta,
        cost_bytes,
        UsageLimitKind::RevocationCompletionReserve,
    )
}

/// Updates metadata (`used_bytes`, optional monotonic `next_event_seq`) in the current
/// transaction with optimistic guards against concurrent change.
pub(crate) fn commit_command_usage(
    tx: &mut StorageTx<'_>,
    meta: &CommandMeta,
    usage: &CommandUsage,
    event: Option<&OutboxEventPlan<'_>>,
) -> Result<(), StorageError> {
    let next_event_seq = match event {
        Some(plan) => {
            if plan.event_seq != meta.next_event_seq {
                return Err(StorageError::TransactionFailed(
                    "atomic metadata concurrent update".to_owned(),
                ));
            }
            plan.event_seq.checked_add(1).ok_or_else(|| {
                StorageError::TransactionFailed("event sequence overflow".to_owned())
            })?
        }
        None => meta.next_event_seq,
    };
    let updated = tx.execute(
        "UPDATE _guanxi_atomic_meta SET used_bytes = ?1, next_event_seq = ?2
         WHERE singleton_id = 1 AND used_bytes = ?3 AND next_event_seq = ?4;",
        &[
            SqlValue::Integer(usage.new_used_bytes),
            SqlValue::Integer(next_event_seq),
            SqlValue::Integer(meta.used_bytes),
            SqlValue::Integer(meta.next_event_seq),
        ],
    )?;
    if updated != 1 {
        return Err(StorageError::TransactionFailed(
            "atomic metadata concurrent update".to_owned(),
        ));
    }
    Ok(())
}

/// Atomic profile service running all operations on one real [`ProfileWriter`] thread.
pub struct AtomicProfile {
    writer: Mutex<Option<ProfileWriter<AtomicCommand, AtomicOutput>>>,
    handle: WriterHandle<AtomicCommand, AtomicOutput>,
    profile_id: ProfileId,
}

impl AtomicProfile {
    /// Verifies the migrated schema and spawns the single-owner writer queue.
    pub fn start(
        mut storage: ProfileStorage,
        gate: AdmissionGate,
        writer_config: WriterConfig,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        ensure_migrated(&mut storage, &profile_id)?;
        let handler = AtomicHandler {
            profile_id: profile_id.clone(),
            #[cfg(test)]
            fault_hook: None,
            #[cfg(unix)]
            local_test_fault: LocalTestFault::None,
            #[cfg(unix)]
            local_test_fault_method: None,
        };
        Self::spawn(storage, gate, writer_config, profile_id, handler)
    }

    /// Starts an already-migrated atomic profile for `--local-test-profile` with an optional
    /// opt-in test-only fault point. Never auto-migrates or wipes an existing DB.
    #[cfg(unix)]
    pub(crate) fn start_for_local_test(
        mut storage: ProfileStorage,
        gate: AdmissionGate,
        writer_config: WriterConfig,
        local_test_fault: LocalTestFault,
        local_test_fault_method: Option<&'static str>,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        verify_migrated_for_local_test(&mut storage)?;
        let handler = AtomicHandler {
            profile_id: profile_id.clone(),
            #[cfg(test)]
            fault_hook: None,
            local_test_fault,
            local_test_fault_method,
        };
        Self::spawn(storage, gate, writer_config, profile_id, handler)
    }

    /// Starts with an optional test fault hook (test-only).
    #[cfg(test)]
    pub(crate) fn start_with_fault_hook(
        mut storage: ProfileStorage,
        gate: AdmissionGate,
        writer_config: WriterConfig,
        fault_hook: Option<AtomicFaultHook>,
    ) -> Result<Self, StorageError> {
        let profile_id = storage.profile_id().clone();
        ensure_migrated(&mut storage, &profile_id)?;
        let handler = AtomicHandler {
            profile_id: profile_id.clone(),
            fault_hook,
            #[cfg(unix)]
            local_test_fault: LocalTestFault::None,
            #[cfg(unix)]
            local_test_fault_method: None,
        };
        Self::spawn(storage, gate, writer_config, profile_id, handler)
    }

    fn spawn(
        storage: ProfileStorage,
        gate: AdmissionGate,
        writer_config: WriterConfig,
        profile_id: ProfileId,
        handler: AtomicHandler,
    ) -> Result<Self, StorageError> {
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

    fn submit_work<T>(
        &self,
        operation_key: OperationKey,
        spec: WorkSpec,
        command: AtomicCommand,
        extract: fn(AtomicOutput) -> Result<(T, bool), StorageError>,
    ) -> AtomicOutcome<T> {
        let payload_bytes = command.payload_bytes();
        let permit = match self.handle.try_reserve(spec, payload_bytes) {
            Ok(permit) => permit,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        let handle = match self.handle.submit_reserved(permit, command) {
            Ok(handle) => handle,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        finish_outcome(operation_key, handle.wait(), extract)
    }

    /// Submits `task.create` using the caller's exact [`WorkSpec`] (`NewCommand` only).
    ///
    /// Creates the task with `fencing_epoch = 1`, `object_version = 1`, `state = 'pending'`,
    /// `deliver_events = 0`, zero outbox rows, and zero budget reserve debit.
    pub fn submit_create_task(
        &self,
        spec: WorkSpec,
        mut prepared: PreparedCreateTask,
        result_budget: Option<usize>,
    ) -> AtomicOutcome<TaskRecord> {
        let operation_key = prepared.operation_key().clone();
        if spec.profile_id != self.profile_id || prepared.ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        if spec.operation_key != operation_key {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::InvalidParams("work spec operation_key mismatch"),
            };
        }
        if spec.work_class != WorkClass::NewCommand {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::Queue(QueueError::InvalidWorkSpec(
                    "task.create requires NewCommand work class",
                )),
            };
        }
        prepared.result_budget = effective_result_budget(prepared.result_budget, result_budget);
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::CreateTask {
                prepared: Box::new(prepared),
            },
            |output| match output {
                AtomicOutput::Create { record, replayed } => Ok((record, replayed)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Reads task handoff metadata after re-checking current DB authority inside the transaction.
    ///
    /// Performs zero database writes and returns only metadata-derived entries (no journal body).
    pub fn get_handoff(
        &self,
        mut prepared: PreparedGetHandoff,
        result_budget: Option<usize>,
    ) -> AtomicOutcome<HandoffEnvelope> {
        let operation_key = internal_operation_key(INTERNAL_HANDOFF_KEY);
        if prepared.ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        prepared.result_budget = effective_result_budget(prepared.result_budget, result_budget);
        let spec = match internal_work_spec(
            &self.profile_id,
            operation_key.clone(),
            INTERNAL_HANDOFF_KEY,
            WorkClass::NewCommand,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::GetHandoff {
                prepared: Box::new(prepared),
            },
            |output| match output {
                AtomicOutput::Handoff(handoff) => Ok((handoff, false)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Test-only TOCTOU helper revoking authority on the writer queue ahead of a command.
    #[cfg(unix)]
    pub(crate) fn revoke_authority_for_local_test(
        &self,
        ctx: TrustedContext,
        method: &'static str,
    ) -> AtomicOutcome<()> {
        let operation_key = internal_operation_key(INTERNAL_LOCAL_CTL_KEY);
        if ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        let spec = match internal_work_spec(
            &self.profile_id,
            operation_key.clone(),
            INTERNAL_LOCAL_CTL_KEY,
            WorkClass::Control,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::RevokeAuthorityForLocalTest { ctx, method },
            |output| match output {
                AtomicOutput::LocalTestControlAck => Ok(((), false)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Test-only TOCTOU helper bumping `object_version` on the writer queue ahead of an append.
    #[cfg(unix)]
    pub(crate) fn bump_task_version_for_local_test(
        &self,
        ctx: TrustedContext,
        task_id: TaskId,
    ) -> AtomicOutcome<()> {
        let operation_key = internal_operation_key(INTERNAL_LOCAL_CTL_KEY);
        if ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        let spec = match internal_work_spec(
            &self.profile_id,
            operation_key.clone(),
            INTERNAL_LOCAL_CTL_KEY,
            WorkClass::Control,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::BumpTaskVersionForLocalTest { ctx, task_id },
            |output| match output {
                AtomicOutput::LocalTestControlAck => Ok(((), false)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Submits `task.append_journal` using the caller's exact [`WorkSpec`] (never rewritten).
    ///
    /// The caller class must be [`WorkClass::NewCommand`]; `Control`/`Settlement` substitution is
    /// rejected. The effective response budget is the minimum of the budget derived from the
    /// frame's real RPC `id` and the caller's upper bound; `None` refuses.
    pub fn submit_append_journal(
        &self,
        spec: WorkSpec,
        mut prepared: PreparedAppendJournal,
        result_budget: Option<usize>,
    ) -> AtomicOutcome<AppendJournalAck> {
        let operation_key = prepared.operation_key().clone();
        if spec.profile_id != self.profile_id || prepared.ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        if spec.operation_key != operation_key {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::InvalidParams("work spec operation_key mismatch"),
            };
        }
        if spec.work_class != WorkClass::NewCommand {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::Queue(QueueError::InvalidWorkSpec(
                    "task.append_journal requires NewCommand work class",
                )),
            };
        }
        prepared.result_budget = effective_result_budget(prepared.result_budget, result_budget);
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::AppendJournal {
                prepared: Box::new(prepared),
            },
            |output| match output {
                AtomicOutput::Append { ack, replayed } => Ok((ack, replayed)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Reads/replays a receipt after re-checking current DB authority inside the transaction.
    ///
    /// The effective response budget uses the prepared frame's real RPC `id` and the caller's
    /// upper bound (never higher than the frame-id budget); `None` refuses.
    pub fn get_operation_receipt(
        &self,
        mut prepared: PreparedGetReceipt,
        result_budget: Option<usize>,
    ) -> AtomicOutcome<OperationReceipt> {
        let operation_key = OperationKey::new(prepared.request.operation_key.as_str())
            .unwrap_or_else(|_| internal_operation_key(INTERNAL_RECEIPT_KEY));
        if prepared.ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        prepared.result_budget = effective_result_budget(prepared.result_budget, result_budget);
        let spec = match internal_work_spec(
            &self.profile_id,
            operation_key.clone(),
            INTERNAL_RECEIPT_KEY,
            WorkClass::NewCommand,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::GetReceipt {
                prepared: Box::new(prepared),
            },
            |output| match output {
                AtomicOutput::Receipt(receipt) => Ok((receipt, true)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Test-only imitation of a confirmed outbox acknowledgement for cleanup tests.
    ///
    /// Runs as trusted-core `WorkClass::Settlement` with the same profile, authority, owner,
    /// topic, and revision checks. This is not delivery proof and has no public API.
    #[cfg(test)]
    fn acknowledge_outbox(&self, ctx: TrustedContext, event_id: String) -> AtomicOutcome<()> {
        let operation_key = internal_operation_key(INTERNAL_ACK_KEY);
        if !is_clean_identifier(&event_id, 256) {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::InvalidParams("invalid event_id"),
            };
        }
        if ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        let spec = match internal_work_spec(
            &self.profile_id,
            operation_key.clone(),
            INTERNAL_ACK_KEY,
            WorkClass::Settlement,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::AckOutbox { ctx, event_id },
            |output| match output {
                AtomicOutput::AckOutbox => Ok(((), false)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Deletes only the caller's acknowledged outbox events, preserving unacked events and
    /// receipts of every owner. Runs in the background queue class, never the Control reserve.
    pub fn cleanup_confirmed_outbox(
        &self,
        ctx: TrustedContext,
        limit: u32,
    ) -> AtomicOutcome<usize> {
        let operation_key = internal_operation_key(INTERNAL_CLEANUP_KEY);
        if limit == 0 || limit > MAX_CLEANUP_BATCH {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::InvalidParams("invalid cleanup limit"),
            };
        }
        if ctx.profile_id() != &self.profile_id {
            return AtomicOutcome::Refused {
                operation_key,
                error: AtomicError::ProfileMismatch,
            };
        }
        let spec = match internal_work_spec(
            &self.profile_id,
            operation_key.clone(),
            INTERNAL_CLEANUP_KEY,
            WorkClass::Background,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return AtomicOutcome::Refused {
                    operation_key,
                    error: AtomicError::Queue(err),
                };
            }
        };
        self.submit_work(
            operation_key,
            spec,
            AtomicCommand::CleanupOutbox { ctx, limit },
            |output| match output {
                AtomicOutput::CleanupOutbox { deleted } => Ok((deleted, false)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        )
    }

    /// Reads a synchronized snapshot through the same single-owner writer queue (test-only).
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> Result<AtomicSnapshot, StorageError> {
        let spec = internal_work_spec(
            &self.profile_id,
            internal_operation_key(INTERNAL_SNAPSHOT_KEY),
            INTERNAL_SNAPSHOT_KEY,
            WorkClass::Background,
        )
        .map_err(queue_to_storage)?;
        let outcome = self.submit_work(
            internal_operation_key(INTERNAL_SNAPSHOT_KEY),
            spec,
            AtomicCommand::Snapshot,
            |output| match output {
                AtomicOutput::Snapshot(snapshot) => Ok((*snapshot, false)),
                _ => Err(StorageError::TransactionFailed(
                    "unexpected atomic output".to_owned(),
                )),
            },
        );
        match outcome {
            AtomicOutcome::Committed { value, .. } => Ok(value),
            AtomicOutcome::Refused { error, .. } => Err(match error {
                AtomicError::Storage(err) => err,
                AtomicError::Queue(err) => queue_to_storage(err),
                other => StorageError::TransactionFailed(other.to_string()),
            }),
            AtomicOutcome::Uncertain { .. } => Err(StorageError::TransactionFailed(
                "snapshot outcome uncertain".to_owned(),
            )),
        }
    }
}

/// Verifies that the atomic schema already exists and matches this profile without migrating.
#[cfg(unix)]
pub(crate) fn verify_migrated_for_local_test(
    storage: &mut ProfileStorage,
) -> Result<(), StorageError> {
    let profile_id = storage.profile_id().clone();
    storage.with_transaction(|tx| {
        require_file_profile(tx, &profile_id)?;
        require_schema(tx)?;
        Ok(())
    })
}

fn ensure_migrated(
    storage: &mut ProfileStorage,
    profile_id: &ProfileId,
) -> Result<(), StorageError> {
    let schema_check = storage.with_transaction(|tx| {
        require_file_profile(tx, profile_id)?;
        require_schema(tx)?;
        Ok(())
    });
    match schema_check {
        Ok(()) => Ok(()),
        Err(StorageError::IncompatibleSchema { found: 0, .. }) => {
            migrate(storage, AtomicLimits::default())
        }
        Err(err) => Err(err),
    }
}

enum AtomicCommand {
    CreateTask {
        prepared: Box<PreparedCreateTask>,
    },
    AppendJournal {
        prepared: Box<PreparedAppendJournal>,
    },
    GetHandoff {
        prepared: Box<PreparedGetHandoff>,
    },
    GetReceipt {
        prepared: Box<PreparedGetReceipt>,
    },
    #[cfg(unix)]
    RevokeAuthorityForLocalTest {
        ctx: TrustedContext,
        method: &'static str,
    },
    #[cfg(unix)]
    BumpTaskVersionForLocalTest {
        ctx: TrustedContext,
        task_id: TaskId,
    },
    #[cfg(test)]
    AckOutbox {
        ctx: TrustedContext,
        event_id: String,
    },
    CleanupOutbox {
        ctx: TrustedContext,
        limit: u32,
    },
    #[cfg(test)]
    Snapshot,
}

impl WriterCommand for AtomicCommand {
    fn payload_bytes(&self) -> usize {
        match self {
            Self::CreateTask { prepared } => prepared.declared_payload_bytes(),
            Self::AppendJournal { prepared } => prepared.declared_payload_bytes(),
            Self::GetHandoff { prepared } => prepared.declared_payload_bytes(),
            Self::GetReceipt { prepared } => prepared.declared_payload_bytes(),
            #[cfg(unix)]
            Self::RevokeAuthorityForLocalTest { ctx, method } => ctx
                .owner_id()
                .len()
                .checked_add(ctx.profile_id().as_str().len())
                .and_then(|value| value.checked_add(method.len()))
                .unwrap_or(usize::MAX),
            #[cfg(unix)]
            Self::BumpTaskVersionForLocalTest { ctx, task_id } => ctx
                .owner_id()
                .len()
                .checked_add(ctx.profile_id().as_str().len())
                .and_then(|value| value.checked_add(task_id.as_str().len()))
                .unwrap_or(usize::MAX),
            #[cfg(test)]
            Self::AckOutbox { ctx, event_id } => ctx
                .owner_id()
                .len()
                .checked_add(ctx.profile_id().as_str().len())
                .and_then(|value| value.checked_add(event_id.len()))
                .unwrap_or(usize::MAX),
            Self::CleanupOutbox { ctx, .. } => ctx
                .owner_id()
                .len()
                .saturating_add(ctx.profile_id().as_str().len()),
            #[cfg(test)]
            Self::Snapshot => 0,
        }
    }
}

enum AtomicOutput {
    Create {
        record: TaskRecord,
        replayed: bool,
    },
    Append {
        ack: AppendJournalAck,
        replayed: bool,
    },
    Handoff(HandoffEnvelope),
    Receipt(OperationReceipt),
    #[cfg(unix)]
    LocalTestControlAck,
    #[cfg(test)]
    AckOutbox,
    CleanupOutbox {
        deleted: usize,
    },
    #[cfg(test)]
    Snapshot(Box<AtomicSnapshot>),
}

struct AtomicHandler {
    profile_id: ProfileId,
    #[cfg(test)]
    fault_hook: Option<AtomicFaultHook>,
    #[cfg(unix)]
    local_test_fault: LocalTestFault,
    #[cfg(unix)]
    local_test_fault_method: Option<&'static str>,
}

impl AtomicHandler {
    #[cfg(test)]
    fn hit_fault(&self, point: FaultPoint) {
        if let Some(hook) = &self.fault_hook {
            hook(point);
        }
    }

    #[cfg(unix)]
    fn should_inject_local_fault(&self, method: &str, fault: LocalTestFault) -> bool {
        self.local_test_fault == fault
            && self
                .local_test_fault_method
                .is_none_or(|target| target == method)
    }

    #[cfg(unix)]
    fn local_fault_exit(&self, method: &str, fault: LocalTestFault) {
        if self.should_inject_local_fault(method, fault) {
            std::process::exit(86);
        }
    }

    fn verify_profile(
        &self,
        tx: &StorageTx<'_>,
        ctx_profile: Option<&ProfileId>,
    ) -> Result<(), StorageError> {
        if ctx_profile.is_some_and(|profile| profile != &self.profile_id) {
            return Err(refuse(AtomicError::ProfileMismatch));
        }
        let stored = file_profile(tx)?;
        if stored != self.profile_id.as_str() {
            return Err(refuse(AtomicError::ProfileMismatch));
        }
        Ok(())
    }
}

impl ProfileTxHandler for AtomicHandler {
    type Command = AtomicCommand;
    type Output = AtomicOutput;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: AtomicCommand,
    ) -> Result<AtomicOutput, StorageError> {
        match cmd {
            AtomicCommand::CreateTask { prepared } => {
                let ctx_profile = prepared.ctx.profile_id().clone();
                self.verify_profile(tx, Some(&ctx_profile))?;
                self.exec_create_task(
                    tx,
                    *prepared,
                    #[cfg(unix)]
                    None,
                    #[cfg(unix)]
                    false,
                )
            }
            AtomicCommand::AppendJournal { prepared } => {
                let ctx_profile = prepared.ctx.profile_id().clone();
                self.verify_profile(tx, Some(&ctx_profile))?;
                self.exec_append(
                    tx,
                    *prepared,
                    #[cfg(unix)]
                    None,
                    #[cfg(unix)]
                    false,
                )
            }
            AtomicCommand::GetHandoff { prepared } => {
                let ctx_profile = prepared.ctx.profile_id().clone();
                self.verify_profile(tx, Some(&ctx_profile))?;
                self.exec_get_handoff(tx, *prepared)
            }
            AtomicCommand::GetReceipt { prepared } => {
                let ctx_profile = prepared.ctx.profile_id().clone();
                self.verify_profile(tx, Some(&ctx_profile))?;
                self.exec_get_receipt(tx, *prepared)
            }
            #[cfg(unix)]
            AtomicCommand::RevokeAuthorityForLocalTest { ctx, method } => {
                self.verify_profile(tx, Some(ctx.profile_id()))?;
                set_authority_tx(
                    tx,
                    ctx.owner_id(),
                    ctx.profile_id(),
                    method,
                    ctx.authority_revision(),
                    true,
                )?;
                Ok(AtomicOutput::LocalTestControlAck)
            }
            #[cfg(unix)]
            AtomicCommand::BumpTaskVersionForLocalTest { ctx, task_id } => {
                self.verify_profile(tx, Some(ctx.profile_id()))?;
                require_schema(tx)?;
                let updated = tx.execute(
                    "UPDATE atomic_tasks SET object_version = object_version + 1
                     WHERE owner_id = ?1 AND task_id = ?2;",
                    &[
                        SqlValue::Text(ctx.owner_id().to_owned()),
                        SqlValue::Text(task_id.as_str().to_owned()),
                    ],
                )?;
                if updated != 1 {
                    return Err(refuse(AtomicError::NotFound));
                }
                Ok(AtomicOutput::LocalTestControlAck)
            }
            #[cfg(test)]
            AtomicCommand::AckOutbox { ctx, event_id } => {
                self.verify_profile(tx, Some(ctx.profile_id()))?;
                let _meta = verify_command_access(tx, &ctx, ATOMIC_METHOD_APPEND_JOURNAL)?;
                exec_ack_outbox(tx, &ctx, &event_id)?;
                Ok(AtomicOutput::AckOutbox)
            }
            AtomicCommand::CleanupOutbox { ctx, limit } => {
                self.verify_profile(tx, Some(ctx.profile_id()))?;
                let meta = verify_command_access(tx, &ctx, ATOMIC_METHOD_APPEND_JOURNAL)?;
                let deleted = exec_cleanup_outbox(tx, &ctx, limit, &meta)?;
                Ok(AtomicOutput::CleanupOutbox { deleted })
            }
            #[cfg(test)]
            AtomicCommand::Snapshot => {
                self.verify_profile(tx, None)?;
                require_schema(tx)?;
                Ok(AtomicOutput::Snapshot(Box::new(read_snapshot(tx)?)))
            }
        }
    }

    fn on_committed(&mut self, _key: &OperationKey, _work_class: WorkClass) {
        #[cfg(test)]
        self.hit_fault(FaultPoint::AfterCommit);
    }
}

impl AtomicHandler {
    fn exec_create_task(
        &self,
        tx: &mut StorageTx<'_>,
        prepared: PreparedCreateTask,
        #[cfg(unix)] protected_generation: Option<ExpectedGeneration<'_>>,
        #[cfg(unix)] check_trust_method_key: bool,
    ) -> Result<AtomicOutput, StorageError> {
        let PreparedCreateTask {
            ctx,
            operation_key,
            params_schema_version,
            canonical_payload,
            spec,
            created_at_ms,
            result_budget,
            payload_bytes: _,
        } = prepared;
        let request = CommandRequest {
            ctx: &ctx,
            method: ATOMIC_METHOD_CREATE,
            operation_key: &operation_key,
            params_schema_version,
            canonical_payload: &canonical_payload,
        };
        #[cfg(unix)]
        let check_schema_version_on_fresh = protected_generation.is_none();
        #[cfg(not(unix))]
        let check_schema_version_on_fresh = true;
        let meta = match check_command_start(tx, &request, check_schema_version_on_fresh)? {
            CommandStart::Replay(stored) => {
                let record: TaskRecord =
                    serde_json::from_str(&stored.result_json).map_err(|_| {
                        StorageError::IntegrityCheckFailed {
                            detail: "invalid stored receipt result".to_owned(),
                        }
                    })?;
                ensure_result_budget(result_budget, &record)?;
                return Ok(AtomicOutput::Create {
                    record,
                    replayed: true,
                });
            }
            CommandStart::Fresh(meta) => meta,
        };
        #[cfg(unix)]
        if let Some(expected_generation) = protected_generation {
            verify_protected_generation_tx(tx, &ctx, expected_generation)?;
            if check_trust_method_key {
                ensure_distinct_protected_task_operation_key(
                    tx,
                    &ctx,
                    ATOMIC_METHOD_CREATE,
                    operation_key.as_str(),
                )?;
            } else {
                ensure_distinct_task_operation_key(
                    tx,
                    &ctx,
                    ATOMIC_METHOD_CREATE,
                    operation_key.as_str(),
                )?;
            }
            if params_schema_version != 1 {
                return Err(refuse(AtomicError::InvalidParams(
                    "unsupported params_schema_version",
                )));
            }
        } else {
            ensure_distinct_task_operation_key(
                tx,
                &ctx,
                ATOMIC_METHOD_CREATE,
                operation_key.as_str(),
            )?;
        }
        #[cfg(not(unix))]
        ensure_distinct_task_operation_key(tx, &ctx, ATOMIC_METHOD_CREATE, operation_key.as_str())?;
        let task_id = spec.task_id.clone();
        let record = TaskRecord {
            spec,
            state: TaskState::Pending,
            fencing_epoch: FencingEpoch::new(1),
            created_at_ms,
        };
        ensure_result_budget(result_budget, &record)?;
        let result_json = serde_json::to_string(&record).map_err(|_| {
            StorageError::TransactionFailed("task record serialization failed".to_owned())
        })?;
        let cost = canonical_payload
            .len()
            .checked_add(result_json.len())
            .and_then(|value| value.checked_add(task_id.as_str().len()))
            .ok_or_else(|| {
                refuse(AtomicError::InvalidParams(
                    "operation storage size overflow",
                ))
            })?;
        let usage = plan_command_usage(&meta, cost)?;

        // Always create with fencing_epoch = 1, object_version = 1, and deliver_events = 0
        // (zero outbox rows and zero budget reserve debit).
        let seed = TaskSeed::new(task_id, 1, false);
        seed_task_state_tx(tx, ctx.owner_id(), ctx.profile_id(), &seed)
            .map_err(|err| map_constraint(err, "task already exists"))?;
        #[cfg(unix)]
        self.local_fault_exit(ATOMIC_METHOD_CREATE, LocalTestFault::ExitAfterTaskState);

        write_command_receipt(tx, &request, &result_json, None)?;
        #[cfg(unix)]
        self.local_fault_exit(ATOMIC_METHOD_CREATE, LocalTestFault::ExitAfterReceipt);

        commit_command_usage(tx, &meta, &usage, None)?;
        #[cfg(unix)]
        self.local_fault_exit(ATOMIC_METHOD_CREATE, LocalTestFault::ExitAfterMeta);

        require_file_profile(tx, ctx.profile_id())?;
        require_authority(tx, &ctx, ATOMIC_METHOD_CREATE)?;
        #[cfg(unix)]
        if self
            .should_inject_local_fault(ATOMIC_METHOD_CREATE, LocalTestFault::DiskFullBeforeCommit)
        {
            return Err(StorageError::Database {
                code: 13,
                extended_code: 13,
                message: "disk full",
            });
        }
        Ok(AtomicOutput::Create {
            record,
            replayed: false,
        })
    }

    fn exec_get_handoff(
        &self,
        tx: &mut StorageTx<'_>,
        prepared: PreparedGetHandoff,
    ) -> Result<AtomicOutput, StorageError> {
        let PreparedGetHandoff {
            ctx,
            task_id,
            result_budget,
            payload_bytes: _,
        } = prepared;
        let _meta = verify_command_access(tx, &ctx, ATOMIC_METHOD_GET_HANDOFF)?;
        let task_scope = [
            SqlValue::Text(ctx.owner_id().to_owned()),
            SqlValue::Text(task_id.as_str().to_owned()),
        ];
        let exists = count_rows(
            tx,
            "SELECT COUNT(*) FROM atomic_tasks WHERE owner_id = ?1 AND task_id = ?2;",
            &task_scope,
        )?;
        if exists == 0 {
            return Err(refuse(AtomicError::NotFound));
        }
        let task_row = tx.query_row(
            "SELECT fencing_epoch, journal_count, journal_bytes
             FROM atomic_tasks WHERE owner_id = ?1 AND task_id = ?2;",
            &task_scope,
        )?;
        let task_epoch = u64_from_i64(task_row.get_i64(0)?)?;
        if task_epoch == 0 {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid task fencing_epoch".to_owned(),
            });
        }
        let journal_count = task_row.get_i64(1)?;
        if journal_count < 0 {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid task journal_count".to_owned(),
            });
        }
        let journal_bytes = u64_from_i64(task_row.get_i64(2)?)?;
        let task_id_param = [SqlValue::Text(task_id.as_str().to_owned())];
        let actual_count = count_rows(
            tx,
            "SELECT COUNT(*) FROM atomic_journal WHERE task_id = ?1;",
            &task_id_param,
        )?;
        if actual_count != journal_count {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "task journal count mismatch".to_owned(),
            });
        }
        let mut confirmed_progress =
            Vec::with_capacity(usize::try_from(journal_count).unwrap_or(0));
        for offset in 0..journal_count {
            let row = tx.query_row(
                "SELECT chain_seq, entry_id, step_index
                 FROM atomic_journal
                 WHERE task_id = ?1
                 ORDER BY chain_seq ASC LIMIT 1 OFFSET ?2;",
                &[
                    SqlValue::Text(task_id.as_str().to_owned()),
                    SqlValue::Integer(offset),
                ],
            )?;
            let chain_seq = u64_from_i64(row.get_i64(0)?)?;
            let entry_id = row.get_text(1)?;
            let step_index = u64_from_i64(row.get_i64(2)?)?;
            confirmed_progress.push(format!(
                "seq={chain_seq}:step={step_index}:entry={entry_id}"
            ));
        }
        let to_cycle = u32::try_from(journal_count).unwrap_or(u32::MAX);
        let handoff = HandoffEnvelope {
            task_id,
            from_cycle: 0,
            to_cycle,
            confirmed_progress,
            open_requirements: Vec::new(),
            artifact_refs: Vec::new(),
            compaction: CompactionSummary {
                original_tokens: journal_bytes,
                compacted_tokens: journal_bytes,
                preserved_requirements_count: to_cycle,
                dropped_noise_notes: Vec::new(),
            },
            fencing_epoch: FencingEpoch::new(task_epoch),
        };
        handoff
            .validate()
            .map_err(|_| StorageError::IntegrityCheckFailed {
                detail: "invalid handoff envelope".to_owned(),
            })?;
        ensure_result_budget(result_budget, &handoff)?;
        Ok(AtomicOutput::Handoff(handoff))
    }

    fn exec_append(
        &self,
        tx: &mut StorageTx<'_>,
        prepared: PreparedAppendJournal,
        #[cfg(unix)] protected_generation: Option<ExpectedGeneration<'_>>,
        #[cfg(unix)] check_trust_method_key: bool,
    ) -> Result<AtomicOutput, StorageError> {
        let PreparedAppendJournal {
            ctx,
            operation_key,
            params_schema_version,
            canonical_payload,
            task_id,
            entry_id,
            step_index,
            fencing_epoch,
            expected_task_version,
            result_budget,
            payload_bytes: _,
        } = prepared;
        let request = CommandRequest {
            ctx: &ctx,
            method: ATOMIC_METHOD_APPEND_JOURNAL,
            operation_key: &operation_key,
            params_schema_version,
            canonical_payload: &canonical_payload,
        };
        #[cfg(unix)]
        let check_schema_version_on_fresh = protected_generation.is_none();
        #[cfg(not(unix))]
        let check_schema_version_on_fresh = true;
        let meta = match check_command_start(tx, &request, check_schema_version_on_fresh)? {
            CommandStart::Replay(stored) => {
                let ack: AppendJournalAck =
                    serde_json::from_str(&stored.result_json).map_err(|_| {
                        StorageError::IntegrityCheckFailed {
                            detail: "invalid stored receipt result".to_owned(),
                        }
                    })?;
                ensure_result_budget(result_budget, &ack)?;
                return Ok(AtomicOutput::Append {
                    ack,
                    replayed: true,
                });
            }
            CommandStart::Fresh(meta) => meta,
        };
        #[cfg(unix)]
        if let Some(expected_generation) = protected_generation {
            verify_protected_generation_tx(tx, &ctx, expected_generation)?;
            if check_trust_method_key {
                ensure_distinct_protected_task_operation_key(
                    tx,
                    &ctx,
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key.as_str(),
                )?;
            } else {
                ensure_distinct_task_operation_key(
                    tx,
                    &ctx,
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    operation_key.as_str(),
                )?;
            }
            if params_schema_version != 1 {
                return Err(refuse(AtomicError::InvalidParams(
                    "unsupported params_schema_version",
                )));
            }
        } else {
            ensure_distinct_task_operation_key(
                tx,
                &ctx,
                ATOMIC_METHOD_APPEND_JOURNAL,
                operation_key.as_str(),
            )?;
        }
        #[cfg(not(unix))]
        ensure_distinct_task_operation_key(
            tx,
            &ctx,
            ATOMIC_METHOD_APPEND_JOURNAL,
            operation_key.as_str(),
        )?;

        let task_scope = [
            SqlValue::Text(ctx.owner_id().to_owned()),
            SqlValue::Text(task_id.as_str().to_owned()),
        ];
        let task_count = count_rows(
            tx,
            "SELECT COUNT(*) FROM atomic_tasks WHERE owner_id = ?1 AND task_id = ?2;",
            &task_scope,
        )?;
        if task_count == 0 {
            return Err(refuse(AtomicError::NotFound));
        }
        let task_row = tx.query_row(
            "SELECT fencing_epoch, state, object_version, last_step_index,
                    journal_count, journal_bytes, deliver_events
             FROM atomic_tasks WHERE owner_id = ?1 AND task_id = ?2;",
            &task_scope,
        )?;
        let task_epoch = task_row.get_i64(0)?;
        let state = task_row.get_text(1)?;
        if state != "pending" && state != "running" {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid task state".to_owned(),
            });
        }
        let object_version = task_row.get_i64(2)?;
        let last_step_index = match task_row.get(3) {
            Some(SqlValue::Null) | None => None,
            Some(SqlValue::Integer(value)) => Some(*value),
            _ => {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "invalid task last_step_index".to_owned(),
                });
            }
        };
        let journal_count = task_row.get_i64(4)?;
        let journal_bytes = task_row.get_i64(5)?;
        let deliver_events = task_row.get_i64(6)?;

        let entry_epoch = u64_i64(fencing_epoch.get())?;
        if task_epoch != entry_epoch {
            return Err(refuse(AtomicError::FencingConflict));
        }
        let expected_version = u64_i64(expected_task_version)?;
        if expected_version != object_version {
            return Err(refuse(AtomicError::FencingConflict));
        }
        if let Some(previous) = last_step_index {
            let previous = u64_from_i64(previous)?;
            if step_index <= previous {
                return Err(refuse(AtomicError::InvalidParams(
                    "step_index must advance",
                )));
            }
        }
        let max_entries = u64_from_i64(meta.max_journal_entries_per_task)?;
        let journal_count_u64 = u64_from_i64(journal_count)?;
        if journal_count_u64 >= max_entries {
            return Err(refuse(AtomicError::CapacityLimitExceeded(
                "task journal capacity limit exceeded",
            )));
        }
        let chain_seq = journal_count.checked_add(1).ok_or_else(|| {
            StorageError::TransactionFailed("journal sequence overflow".to_owned())
        })?;
        let step_i64 = u64_i64(step_index)?;
        let entry_meta_bytes = task_id
            .as_str()
            .len()
            .checked_add(entry_id.len())
            .and_then(|value| i64::try_from(value).ok())
            .ok_or_else(|| StorageError::TransactionFailed("journal bytes overflow".to_owned()))?;
        let next_journal_bytes = journal_bytes
            .checked_add(entry_meta_bytes)
            .ok_or_else(|| StorageError::TransactionFailed("journal bytes overflow".to_owned()))?;

        let ack = AppendJournalAck {
            task_id: task_id.clone(),
            step_index,
            fencing_epoch,
        };
        ensure_result_budget(result_budget, &ack)?;
        let result_json = serde_json::to_string(&ack)
            .map_err(|_| StorageError::TransactionFailed("ack serialization failed".to_owned()))?;

        let outbox_payload = if deliver_events == 1 {
            Some(
                serde_json::json!({
                    "task_id": task_id.as_str(),
                    "entry_id": entry_id.as_str(),
                    "chain_seq": chain_seq,
                    "step_index": step_index,
                    "fencing_epoch": fencing_epoch.get(),
                })
                .to_string(),
            )
        } else {
            None
        };
        let event_plan = outbox_payload
            .as_deref()
            .map(|payload| plan_outbox_event(&meta, OUTBOX_TOPIC, payload))
            .transpose()?;

        let outbox_payload_len = event_plan
            .as_ref()
            .map_or(0, |event| event.payload_json.len());
        let cost = canonical_payload
            .len()
            .checked_add(result_json.len())
            .and_then(|value| value.checked_add(outbox_payload_len))
            .and_then(|value| value.checked_add(task_id.as_str().len()))
            .and_then(|value| value.checked_add(entry_id.len()))
            .ok_or_else(|| {
                refuse(AtomicError::InvalidParams(
                    "operation storage size overflow",
                ))
            })?;
        let usage = plan_command_usage(&meta, cost)?;

        let reserve_units = meta.append_reserve_units;
        if reserve_units < 0 {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid reserve units".to_owned(),
            });
        }
        let reserved = tx.execute(
            "UPDATE atomic_budget SET remaining_units = remaining_units - ?1
             WHERE singleton_id = 1 AND remaining_units >= ?1;",
            &[SqlValue::Integer(reserve_units)],
        )?;
        if reserved != 1 {
            return Err(refuse(AtomicError::CapacityLimitExceeded(
                "insufficient budget reserve",
            )));
        }
        #[cfg(test)]
        self.hit_fault(FaultPoint::AfterReserve);
        #[cfg(unix)]
        self.local_fault_exit(
            ATOMIC_METHOD_APPEND_JOURNAL,
            LocalTestFault::ExitAfterReserve,
        );

        let updated_task = tx.execute(
            "UPDATE atomic_tasks
             SET state = ?1,
                 object_version = object_version + 1,
                 last_step_index = ?2,
                 journal_count = journal_count + 1,
                 journal_bytes = ?3
             WHERE owner_id = ?4
               AND task_id = ?5
               AND fencing_epoch = ?6
               AND object_version = ?7
               AND journal_count = ?8
               AND last_step_index IS ?9;",
            &[
                SqlValue::Text("running".to_owned()),
                SqlValue::Integer(step_i64),
                SqlValue::Integer(next_journal_bytes),
                SqlValue::Text(ctx.owner_id().to_owned()),
                SqlValue::Text(task_id.as_str().to_owned()),
                SqlValue::Integer(entry_epoch),
                SqlValue::Integer(expected_version),
                SqlValue::Integer(journal_count),
                last_step_index
                    .map(SqlValue::Integer)
                    .unwrap_or(SqlValue::Null),
            ],
        )?;
        if updated_task != 1 {
            return Err(refuse(AtomicError::FencingConflict));
        }
        #[cfg(test)]
        self.hit_fault(FaultPoint::AfterTaskState);
        #[cfg(unix)]
        self.local_fault_exit(
            ATOMIC_METHOD_APPEND_JOURNAL,
            LocalTestFault::ExitAfterTaskState,
        );

        let inserted_journal = tx
            .execute(
                "INSERT INTO atomic_journal (task_id, chain_seq, entry_id, step_index)
                 VALUES (?1, ?2, ?3, ?4);",
                &[
                    SqlValue::Text(task_id.as_str().to_owned()),
                    SqlValue::Integer(chain_seq),
                    SqlValue::Text(entry_id.clone()),
                    SqlValue::Integer(step_i64),
                ],
            )
            .map_err(|err| map_constraint(err, "duplicate journal entry or step index"))?;
        if inserted_journal != 1 {
            return Err(StorageError::TransactionFailed(
                "journal insert failed".to_owned(),
            ));
        }
        #[cfg(test)]
        self.hit_fault(FaultPoint::AfterJournal);
        #[cfg(unix)]
        self.local_fault_exit(
            ATOMIC_METHOD_APPEND_JOURNAL,
            LocalTestFault::ExitAfterJournal,
        );

        write_command_receipt(
            tx,
            &request,
            &result_json,
            event_plan.as_ref().map(|event| event.event_id.as_str()),
        )?;
        #[cfg(test)]
        self.hit_fault(FaultPoint::AfterReceipt);
        #[cfg(unix)]
        self.local_fault_exit(
            ATOMIC_METHOD_APPEND_JOURNAL,
            LocalTestFault::ExitAfterReceipt,
        );

        if let Some(event) = &event_plan {
            write_outbox_event(tx, &ctx, event)?;
            #[cfg(test)]
            self.hit_fault(FaultPoint::AfterOutbox);
        }

        commit_command_usage(tx, &meta, &usage, event_plan.as_ref())?;
        #[cfg(test)]
        self.hit_fault(FaultPoint::AfterMeta);
        #[cfg(unix)]
        self.local_fault_exit(ATOMIC_METHOD_APPEND_JOURNAL, LocalTestFault::ExitAfterMeta);

        require_file_profile(tx, ctx.profile_id())?;
        require_authority(tx, &ctx, ATOMIC_METHOD_APPEND_JOURNAL)?;
        #[cfg(unix)]
        if self.should_inject_local_fault(
            ATOMIC_METHOD_APPEND_JOURNAL,
            LocalTestFault::DiskFullBeforeCommit,
        ) {
            return Err(StorageError::Database {
                code: 13,
                extended_code: 13,
                message: "disk full",
            });
        }
        Ok(AtomicOutput::Append {
            ack,
            replayed: false,
        })
    }

    fn exec_get_receipt(
        &self,
        tx: &mut StorageTx<'_>,
        prepared: PreparedGetReceipt,
    ) -> Result<AtomicOutput, StorageError> {
        let PreparedGetReceipt {
            ctx,
            request,
            result_budget,
            payload_bytes: _,
        } = prepared;
        request
            .validate()
            .map_err(|_| refuse(AtomicError::InvalidParams("invalid receipt request")))?;
        if request.method != ATOMIC_METHOD_APPEND_JOURNAL && request.method != ATOMIC_METHOD_CREATE
        {
            return Err(refuse(AtomicError::InvalidParams("unsupported method")));
        }
        let _meta = verify_command_access(tx, &ctx, &request.method)?;
        let Some(row) = load_receipt(tx, &ctx, &request.method, request.operation_key.as_str())?
        else {
            return Err(refuse(AtomicError::ReceiptNotFound));
        };
        let result: serde_json::Value = serde_json::from_str(&row.result_json).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid stored receipt result".to_owned(),
            }
        })?;
        let delivery_state = crate::storage::dispatch::project_receipt_delivery_state_tx(
            tx,
            &ctx,
            &request.method,
            request.operation_key.as_str(),
            row.outbox_event_id.as_deref(),
            row.delivery_state,
        )?;
        let receipt = OperationReceipt {
            receipt_state: OperationReceiptState::Committed,
            delivery_state,
            replayed: true,
            result: Some(result),
            approval_id: None,
            approval_status: None,
            lease_still_current: None,
        };
        receipt
            .validate()
            .map_err(|_| StorageError::IntegrityCheckFailed {
                detail: "invalid receipt invariants".to_owned(),
            })?;
        ensure_result_budget(result_budget, &receipt)?;
        Ok(AtomicOutput::Receipt(receipt))
    }
}

fn effective_result_budget(
    frame_budget: Option<usize>,
    caller_budget: Option<usize>,
) -> Option<usize> {
    match (frame_budget, caller_budget) {
        (Some(frame), Some(caller)) => Some(frame.min(caller)),
        _ => None,
    }
}

struct StoredReceiptRow {
    params_schema_version: i64,
    canonical_payload: Vec<u8>,
    result_json: String,
    delivery_state: Option<DeliveryState>,
    outbox_event_id: Option<String>,
}

fn load_receipt(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<Option<StoredReceiptRow>, StorageError> {
    let scope = receipt_scope(ctx, method, operation_key);
    let existing = count_rows(
        tx,
        "SELECT COUNT(*) FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if existing == 0 {
        return Ok(None);
    }
    let row = tx.query_row(
        "SELECT params_schema_version, canonical_payload, result_json, receipt_state,
                delivery_state, outbox_event_id
         FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4;",
        &scope,
    )?;
    if row.get_text(3)? != "committed" {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid stored receipt state".to_owned(),
        });
    }
    let params_schema_version = row.get_i64(0)?;
    let canonical_payload = match row.get(1) {
        Some(SqlValue::Blob(bytes)) => bytes.clone(),
        _ => {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid stored canonical payload".to_owned(),
            });
        }
    };
    let result_json = row.get_text(2)?.to_owned();
    let delivery_state = row_delivery_state(&row, 4)?;
    let outbox_event_id = match row.get(5) {
        None | Some(SqlValue::Null) => None,
        Some(SqlValue::Text(value)) => Some(value.clone()),
        _ => {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid outbox_event_id".to_owned(),
            });
        }
    };
    if delivery_state.is_some() != outbox_event_id.is_some() {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "receipt delivery linkage mismatch".to_owned(),
        });
    }
    Ok(Some(StoredReceiptRow {
        params_schema_version,
        canonical_payload,
        result_json,
        delivery_state,
        outbox_event_id,
    }))
}

#[cfg(test)]
fn exec_ack_outbox(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    event_id: &str,
) -> Result<(), StorageError> {
    let scope = [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Text(event_id.to_owned()),
    ];
    let count = count_rows(
        tx,
        "SELECT COUNT(*) FROM atomic_outbox
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3
           AND topic = 'task.journal.appended';",
        &scope,
    )?;
    if count == 0 {
        let receipt_count = count_rows(
            tx,
            "SELECT COUNT(*) FROM atomic_receipts
             WHERE owner_id = ?1 AND profile_id = ?2 AND outbox_event_id = ?3
               AND method = 'task.append_journal'
               AND delivery_state = 'acked';",
            &scope,
        )?;
        if receipt_count == 1 {
            return Ok(());
        }
        return Err(refuse(AtomicError::NotFound));
    }
    let row = tx.query_row(
        "SELECT delivery_state FROM atomic_outbox
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3
           AND topic = 'task.journal.appended';",
        &scope,
    )?;
    let state = row.get_text(0)?;
    if state == "acked" {
        return Ok(());
    }
    if state != "not_sent" {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "invalid outbox delivery state".to_owned(),
        });
    }
    let updated = tx.execute(
        "UPDATE atomic_outbox SET delivery_state = 'acked'
         WHERE owner_id = ?1 AND profile_id = ?2 AND event_id = ?3
           AND topic = 'task.journal.appended'
           AND delivery_state = 'not_sent';",
        &scope,
    )?;
    if updated != 1 {
        return Err(StorageError::TransactionFailed(
            "outbox acknowledgement raced".to_owned(),
        ));
    }
    let updated_receipt = tx.execute(
        "UPDATE atomic_receipts SET delivery_state = 'acked'
         WHERE owner_id = ?1 AND profile_id = ?2 AND outbox_event_id = ?3
           AND method = 'task.append_journal'
           AND delivery_state = 'not_sent';",
        &scope,
    )?;
    if updated_receipt != 1 {
        return Err(StorageError::TransactionFailed(
            "outbox receipt linkage missing".to_owned(),
        ));
    }
    Ok(())
}

/// Deletes only acknowledged `task.journal.appended` outbox rows owned by `ctx` and preserves
/// `atomic_receipts` (including `canonical_payload`).
///
/// Other domain queues sharing `atomic_outbox` (for example `domain_trust.binding_changed` and
/// `domain_trust.dispatch_requested`) enforce their own authorization, settlement, and retention
/// invariants. Because this path verifies only `task.append_journal` authority, cleanup stays
/// restricted to `task.journal.appended` until cross-domain deletion safety is proven.
fn exec_cleanup_outbox(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    limit: u32,
    meta: &CommandMeta,
) -> Result<usize, StorageError> {
    let scope = [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Integer(i64::from(limit)),
    ];
    let summary = tx.query_row(
        "SELECT COALESCE(SUM(payload_bytes), 0), COUNT(*)
         FROM atomic_outbox
         WHERE owner_id = ?1 AND profile_id = ?2
           AND topic = 'task.journal.appended'
           AND event_seq IN (
              SELECT event_seq FROM atomic_outbox
              WHERE owner_id = ?1 AND profile_id = ?2
                AND topic = 'task.journal.appended'
                AND delivery_state = 'acked'
              ORDER BY event_seq ASC
              LIMIT ?3
           );",
        &scope,
    )?;
    let freed_bytes = summary.get_i64(0)?;
    let count_i64 = summary.get_i64(1)?;
    if count_i64 == 0 {
        return Ok(0);
    }
    let count = usize::try_from(count_i64)
        .map_err(|_| StorageError::TransactionFailed("cleanup count overflow".to_owned()))?;
    let deleted = tx.execute(
        "DELETE FROM atomic_outbox
         WHERE owner_id = ?1 AND profile_id = ?2
           AND topic = 'task.journal.appended'
           AND event_seq IN (
              SELECT event_seq FROM atomic_outbox
              WHERE owner_id = ?1 AND profile_id = ?2
                AND topic = 'task.journal.appended'
                AND delivery_state = 'acked'
              ORDER BY event_seq ASC
              LIMIT ?3
           );",
        &scope,
    )?;
    if deleted != count {
        return Err(StorageError::TransactionFailed(
            "cleanup deleted count mismatch".to_owned(),
        ));
    }
    let next_used = meta.used_bytes.checked_sub(freed_bytes).ok_or_else(|| {
        StorageError::IntegrityCheckFailed {
            detail: "used_bytes underflow".to_owned(),
        }
    })?;
    if next_used < 0 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "used_bytes underflow".to_owned(),
        });
    }
    let updated = tx.execute(
        "UPDATE _guanxi_atomic_meta SET used_bytes = ?1
         WHERE singleton_id = 1 AND used_bytes = ?2;",
        &[
            SqlValue::Integer(next_used),
            SqlValue::Integer(meta.used_bytes),
        ],
    )?;
    if updated != 1 {
        return Err(StorageError::TransactionFailed(
            "atomic metadata concurrent update".to_owned(),
        ));
    }
    Ok(count)
}

#[cfg(test)]
fn read_snapshot(tx: &StorageTx<'_>) -> Result<AtomicSnapshot, StorageError> {
    let meta = read_meta(tx)?;
    let budget_row = tx.query_row(
        "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
        &[],
    )?;
    let remaining_units = budget_row.get_i64(0)?;

    let mut tasks = Vec::new();
    let task_count = count_rows(tx, "SELECT COUNT(*) FROM atomic_tasks;", &[])?;
    for offset in 0..task_count {
        let row = tx.query_row(
            "SELECT task_id, fencing_epoch, state, object_version, last_step_index,
                    journal_count, journal_bytes, deliver_events
             FROM atomic_tasks ORDER BY task_id ASC LIMIT 1 OFFSET ?1;",
            &[SqlValue::Integer(offset)],
        )?;
        let last_step_index = match row.get(4) {
            Some(SqlValue::Null) | None => None,
            Some(SqlValue::Integer(value)) => Some(u64_from_i64(*value)?),
            _ => {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "invalid task last_step_index".to_owned(),
                });
            }
        };
        tasks.push(TaskSnapshot {
            task_id: row.get_text(0)?.to_owned(),
            fencing_epoch: u64_from_i64(row.get_i64(1)?)?,
            state: row.get_text(2)?.to_owned(),
            object_version: u64_from_i64(row.get_i64(3)?)?,
            last_step_index,
            journal_count: u64_from_i64(row.get_i64(5)?)?,
            journal_bytes: u64_from_i64(row.get_i64(6)?)?,
            deliver_events: row.get_i64(7)? != 0,
        });
    }

    let mut journal = Vec::new();
    let journal_count = count_rows(tx, "SELECT COUNT(*) FROM atomic_journal;", &[])?;
    for offset in 0..journal_count {
        let row = tx.query_row(
            "SELECT task_id, chain_seq, entry_id, step_index
             FROM atomic_journal
             ORDER BY task_id ASC, chain_seq ASC LIMIT 1 OFFSET ?1;",
            &[SqlValue::Integer(offset)],
        )?;
        journal.push(JournalSnapshot {
            task_id: row.get_text(0)?.to_owned(),
            chain_seq: u64_from_i64(row.get_i64(1)?)?,
            entry_id: row.get_text(2)?.to_owned(),
            step_index: u64_from_i64(row.get_i64(3)?)?,
        });
    }

    let mut receipts = Vec::new();
    let receipt_count = count_rows(tx, "SELECT COUNT(*) FROM atomic_receipts;", &[])?;
    for offset in 0..receipt_count {
        let row = tx.query_row(
            "SELECT owner_id, profile_id, method, operation_key, params_schema_version,
                    canonical_payload_len, result_json, receipt_state, delivery_state,
                    outbox_event_id
             FROM atomic_receipts
             ORDER BY owner_id ASC, profile_id ASC, method ASC, operation_key ASC
             LIMIT 1 OFFSET ?1;",
            &[SqlValue::Integer(offset)],
        )?;
        let operation_key = ContractOperationKey::parse(row.get_text(3)?).map_err(|_| {
            StorageError::IntegrityCheckFailed {
                detail: "invalid stored operation_key".to_owned(),
            }
        })?;
        let outbox_event_id = match row.get(9) {
            Some(SqlValue::Null) | None => None,
            Some(SqlValue::Text(value)) => Some(value.clone()),
            _ => {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "invalid outbox_event_id".to_owned(),
                });
            }
        };
        receipts.push(ReceiptSnapshot {
            owner_id: row.get_text(0)?.to_owned(),
            profile_id: row.get_text(1)?.to_owned(),
            method: row.get_text(2)?.to_owned(),
            operation_key,
            params_schema_version: u32::try_from(row.get_i64(4)?).map_err(|_| {
                StorageError::IntegrityCheckFailed {
                    detail: "invalid params_schema_version".to_owned(),
                }
            })?,
            canonical_payload_len: u64_from_i64(row.get_i64(5)?)?,
            result_json: row.get_text(6)?.to_owned(),
            receipt_state: row.get_text(7)?.to_owned(),
            delivery_state: row_delivery_state(&row, 8)?,
            outbox_event_id,
        });
    }

    let mut outbox = Vec::new();
    let outbox_count = count_rows(tx, "SELECT COUNT(*) FROM atomic_outbox;", &[])?;
    for offset in 0..outbox_count {
        let row = tx.query_row(
            "SELECT event_seq, event_id, topic, payload_json, payload_bytes, delivery_state
             FROM atomic_outbox ORDER BY event_seq ASC LIMIT 1 OFFSET ?1;",
            &[SqlValue::Integer(offset)],
        )?;
        let delivery_state = match row.get_text(5)? {
            "not_sent" => DeliveryState::NotSent,
            "acked" => DeliveryState::Acked,
            _ => {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "invalid outbox delivery_state".to_owned(),
                });
            }
        };
        outbox.push(OutboxSnapshot {
            event_seq: u64_from_i64(row.get_i64(0)?)?,
            event_id: row.get_text(1)?.to_owned(),
            topic: row.get_text(2)?.to_owned(),
            payload_json: row.get_text(3)?.to_owned(),
            payload_bytes: u64_from_i64(row.get_i64(4)?)?,
            delivery_state,
        });
    }

    Ok(AtomicSnapshot {
        schema_version: ATOMIC_SCHEMA_VERSION,
        used_bytes: u64_from_i64(meta.used_bytes)?,
        next_event_seq: u64_from_i64(meta.next_event_seq)?,
        remaining_units,
        tasks,
        journal,
        receipts,
        outbox,
    })
}

fn read_meta(tx: &StorageTx<'_>) -> Result<CommandMeta, StorageError> {
    let row = tx.query_row(
        "SELECT schema_version, logical_max_bytes, completion_reserve_logical_bytes,
                max_journal_entries_per_task, append_reserve_units, used_bytes,
                next_event_seq
         FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
        &[],
    )?;
    let found = u32::try_from(row.get_i64(0)?).map_err(|_| StorageError::IncompatibleSchema {
        found: 0,
        expected: ATOMIC_SCHEMA_VERSION,
    })?;
    if found != ATOMIC_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchema {
            found,
            expected: ATOMIC_SCHEMA_VERSION,
        });
    }
    Ok(CommandMeta {
        logical_max_bytes: row.get_i64(1)?,
        completion_reserve_logical_bytes: row.get_i64(2)?,
        max_journal_entries_per_task: row.get_i64(3)?,
        append_reserve_units: row.get_i64(4)?,
        used_bytes: row.get_i64(5)?,
        next_event_seq: row.get_i64(6)?,
    })
}

fn require_schema(tx: &StorageTx<'_>) -> Result<u32, StorageError> {
    let table_count = count_rows(tx, ATOMIC_TABLE_COUNT_SQL, &[])?;
    if table_count == 0 {
        return Err(StorageError::IncompatibleSchema {
            found: 0,
            expected: ATOMIC_SCHEMA_VERSION,
        });
    }
    if table_count != ATOMIC_TABLE_COUNT {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "incomplete atomic schema".to_owned(),
        });
    }
    let meta_rows = count_rows(
        tx,
        "SELECT COUNT(*) FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
        &[],
    )?;
    if meta_rows != 1 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "atomic metadata row missing".to_owned(),
        });
    }
    let budget_rows = count_rows(
        tx,
        "SELECT COUNT(*) FROM atomic_budget WHERE singleton_id = 1;",
        &[],
    )?;
    if budget_rows != 1 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "atomic budget row missing".to_owned(),
        });
    }
    let row = tx.query_row(
        "SELECT schema_version FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
        &[],
    )?;
    let found = u32::try_from(row.get_i64(0)?).map_err(|_| StorageError::IncompatibleSchema {
        found: 0,
        expected: ATOMIC_SCHEMA_VERSION,
    })?;
    if found != ATOMIC_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchema {
            found,
            expected: ATOMIC_SCHEMA_VERSION,
        });
    }
    Ok(found)
}

fn file_profile(tx: &StorageTx<'_>) -> Result<String, StorageError> {
    let row = tx.query_row(
        "SELECT profile_id FROM _guanxi_storage_meta WHERE singleton_id = 1;",
        &[],
    )?;
    Ok(row.get_text(0)?.to_owned())
}

fn require_file_profile(tx: &StorageTx<'_>, expected: &ProfileId) -> Result<(), StorageError> {
    if file_profile(tx)? != expected.as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    Ok(())
}

fn require_authority(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
) -> Result<(), StorageError> {
    let scope = [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Text(method.to_owned()),
    ];
    let count = count_rows(
        tx,
        "SELECT COUNT(*) FROM atomic_authority
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
        &scope,
    )?;
    if count == 0 {
        return Err(refuse(AtomicError::PolicyDenied));
    }
    let row = tx.query_row(
        "SELECT revision, revoked FROM atomic_authority
         WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
        &scope,
    )?;
    let revision = u64_from_i64(row.get_i64(0)?)?;
    let revoked = row.get_i64(1)?;
    if revoked != 0 || revision != ctx.authority_revision() {
        return Err(refuse(AtomicError::PolicyDenied));
    }
    Ok(())
}

fn receipt_scope(ctx: &TrustedContext, method: &str, operation_key: &str) -> [SqlValue; 4] {
    [
        SqlValue::Text(ctx.owner_id().to_owned()),
        SqlValue::Text(ctx.profile_id().as_str().to_owned()),
        SqlValue::Text(method.to_owned()),
        SqlValue::Text(operation_key.to_owned()),
    ]
}

fn row_delivery_state(row: &SqlRow, index: usize) -> Result<Option<DeliveryState>, StorageError> {
    match row.get(index) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Text(value)) if value == "not_sent" => Ok(Some(DeliveryState::NotSent)),
        Some(SqlValue::Text(value)) if value == "acked" => Ok(Some(DeliveryState::Acked)),
        _ => Err(StorageError::IntegrityCheckFailed {
            detail: "invalid delivery_state".to_owned(),
        }),
    }
}

/// Runs `task.create` through the shared `#102` [`AtomicHandler`] path inside an existing
/// caller-owned transaction without spawning a second writer or session.
///
/// Defaults to checking cross-method key uniqueness within `task.create` and
/// `task.append_journal` only, so callers without verified access to `vault.use_domain_binding`
/// cannot probe protected keys. Callers that have already verified live protected access in the
/// same transaction must use [`create_task_in_protected_tx_with_key_scope`].
#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn create_task_in_protected_tx(
    tx: &mut StorageTx<'_>,
    expected_profile_id: &ProfileId,
    prepared: PreparedCreateTask,
    expected_generation: ExpectedGeneration<'_>,
) -> Result<TaskRecord, StorageError> {
    create_task_in_protected_tx_with_key_scope(
        tx,
        expected_profile_id,
        prepared,
        expected_generation,
        false,
    )
}

/// Runs `task.create` inside a caller-owned protected transaction with explicit key-scope check.
///
/// `check_trust_method_key` must be `true` only after the caller has verified live access to
/// `vault.use_domain_binding` in the same transaction; otherwise `task.create` checks only
/// `task.create` and `task.append_journal` to avoid cross-method idempotency oracles.
#[cfg(unix)]
pub(crate) fn create_task_in_protected_tx_with_key_scope(
    tx: &mut StorageTx<'_>,
    expected_profile_id: &ProfileId,
    prepared: PreparedCreateTask,
    expected_generation: ExpectedGeneration<'_>,
    check_trust_method_key: bool,
) -> Result<TaskRecord, StorageError> {
    let handler = protected_handler(expected_profile_id);
    let ctx_profile = prepared.ctx.profile_id().clone();
    handler.verify_profile(tx, Some(&ctx_profile))?;
    match handler.exec_create_task(
        tx,
        prepared,
        Some(expected_generation),
        check_trust_method_key,
    )? {
        AtomicOutput::Create { record, .. } => Ok(record),
        _ => Err(StorageError::TransactionFailed(
            "unexpected atomic output".to_owned(),
        )),
    }
}

/// Runs `task.append_journal` through the shared `#102` [`AtomicHandler`] path inside an existing
/// caller-owned transaction without spawning a second writer or session.
///
/// Defaults to checking cross-method key uniqueness within `task.create` and
/// `task.append_journal` only, so callers without verified access to `vault.use_domain_binding`
/// cannot probe protected keys. Callers that have already verified live protected access in the
/// same transaction must use [`append_journal_in_protected_tx_with_key_scope`].
#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn append_journal_in_protected_tx(
    tx: &mut StorageTx<'_>,
    expected_profile_id: &ProfileId,
    prepared: PreparedAppendJournal,
    expected_generation: ExpectedGeneration<'_>,
) -> Result<AppendJournalAck, StorageError> {
    append_journal_in_protected_tx_with_key_scope(
        tx,
        expected_profile_id,
        prepared,
        expected_generation,
        false,
    )
}

/// Runs `task.append_journal` inside a caller-owned protected transaction with explicit key-scope
/// check.
///
/// `check_trust_method_key` must be `true` only after the caller has verified live access to
/// `vault.use_domain_binding` in the same transaction; otherwise `task.append_journal` checks
/// only `task.create` and `task.append_journal` to avoid cross-method idempotency oracles.
#[cfg(unix)]
pub(crate) fn append_journal_in_protected_tx_with_key_scope(
    tx: &mut StorageTx<'_>,
    expected_profile_id: &ProfileId,
    prepared: PreparedAppendJournal,
    expected_generation: ExpectedGeneration<'_>,
    check_trust_method_key: bool,
) -> Result<AppendJournalAck, StorageError> {
    let handler = protected_handler(expected_profile_id);
    let ctx_profile = prepared.ctx.profile_id().clone();
    handler.verify_profile(tx, Some(&ctx_profile))?;
    match handler.exec_append(
        tx,
        prepared,
        Some(expected_generation),
        check_trust_method_key,
    )? {
        AtomicOutput::Append { ack, .. } => Ok(ack),
        _ => Err(StorageError::TransactionFailed(
            "unexpected atomic output".to_owned(),
        )),
    }
}

/// Runs read-only `task.get_handoff` through the shared `#102` [`AtomicHandler`] path inside an
/// existing caller-owned transaction without spawning a second writer or session.
#[cfg(unix)]
pub(crate) fn get_handoff_in_protected_tx(
    tx: &mut StorageTx<'_>,
    expected_profile_id: &ProfileId,
    prepared: PreparedGetHandoff,
) -> Result<HandoffEnvelope, StorageError> {
    let handler = protected_handler(expected_profile_id);
    let ctx_profile = prepared.ctx.profile_id().clone();
    handler.verify_profile(tx, Some(&ctx_profile))?;
    match handler.exec_get_handoff(tx, prepared)? {
        AtomicOutput::Handoff(handoff) => Ok(handoff),
        _ => Err(StorageError::TransactionFailed(
            "unexpected atomic output".to_owned(),
        )),
    }
}

#[cfg(unix)]
fn protected_handler(expected_profile_id: &ProfileId) -> AtomicHandler {
    AtomicHandler {
        profile_id: expected_profile_id.clone(),
        #[cfg(test)]
        fault_hook: None,
        local_test_fault: LocalTestFault::None,
        local_test_fault_method: None,
    }
}

#[cfg(unix)]
fn verify_protected_generation_tx(
    tx: &mut StorageTx<'_>,
    ctx: &TrustedContext,
    expected_generation: ExpectedGeneration<'_>,
) -> Result<(), StorageError> {
    verify_admission_epoch_tx(tx, ctx, Some(expected_generation))?
        .ok_or_else(|| StorageError::TransactionFailed("restore:not_initialized".to_owned()))?;
    Ok(())
}

#[cfg(unix)]
fn ensure_distinct_protected_task_operation_key(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<(), StorageError> {
    let count = count_rows(
        tx,
        "SELECT COUNT(*) FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND operation_key = ?3
           AND method IN (?4, ?5, ?6)
           AND method != ?7;",
        &[
            SqlValue::Text(ctx.owner_id().to_owned()),
            SqlValue::Text(ctx.profile_id().as_str().to_owned()),
            SqlValue::Text(operation_key.to_owned()),
            SqlValue::Text(ATOMIC_METHOD_CREATE.to_owned()),
            SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
            SqlValue::Text(TRUST_METHOD_USE.to_owned()),
            SqlValue::Text(method.to_owned()),
        ],
    )?;
    if count != 0 {
        return Err(refuse(AtomicError::IdempotencyConflict));
    }
    Ok(())
}

fn ensure_distinct_task_operation_key(
    tx: &StorageTx<'_>,
    ctx: &TrustedContext,
    method: &str,
    operation_key: &str,
) -> Result<(), StorageError> {
    let count = count_rows(
        tx,
        "SELECT COUNT(*) FROM atomic_receipts
         WHERE owner_id = ?1 AND profile_id = ?2 AND operation_key = ?3
           AND method IN ('task.create', 'task.append_journal')
           AND method != ?4;",
        &[
            SqlValue::Text(ctx.owner_id().to_owned()),
            SqlValue::Text(ctx.profile_id().as_str().to_owned()),
            SqlValue::Text(operation_key.to_owned()),
            SqlValue::Text(method.to_owned()),
        ],
    )?;
    if count != 0 {
        return Err(refuse(AtomicError::IdempotencyConflict));
    }
    Ok(())
}

fn reject_key_matching_request_id(
    id: &RpcRequestId,
    operation_key: &OperationKey,
) -> Result<(), AtomicError> {
    let matches = match id {
        RpcRequestId::Value(RpcId::String(text)) => text == operation_key.as_str(),
        RpcRequestId::Value(RpcId::Number(num)) => num.to_string() == operation_key.as_str(),
        RpcRequestId::Missing | RpcRequestId::Null => false,
    };
    if matches {
        return Err(AtomicError::InvalidParams(
            "operation_key must be distinct from request id",
        ));
    }
    Ok(())
}

fn validate_task_spec(spec: &TaskSpec) -> Result<(), AtomicError> {
    if !is_clean_identifier(spec.task_id.as_str(), 256) {
        return Err(AtomicError::InvalidParams("invalid task_id"));
    }
    if spec
        .parent_task_id
        .as_ref()
        .is_some_and(|parent| !is_clean_identifier(parent.as_str(), 256))
    {
        return Err(AtomicError::InvalidParams("invalid parent_task_id"));
    }
    if spec.goal.trim().is_empty() {
        return Err(AtomicError::InvalidParams("goal must not be empty"));
    }
    if !spec.budget.is_js_safe() {
        return Err(AtomicError::InvalidParams("budget exceeds MAX_SAFE_JS_INT"));
    }
    Ok(())
}

fn validate_context(ctx: &TrustedContext) -> Result<(), AtomicError> {
    if !is_clean_identifier(&ctx.owner_id, 256)
        || ctx.authority_revision == 0
        || ctx.profile_id.as_str().is_empty()
    {
        return Err(AtomicError::InvalidParams("invalid trusted context"));
    }
    Ok(())
}

fn validate_entry(entry: &TaskJournalEntry) -> Result<(), AtomicError> {
    if !is_clean_identifier(entry.task_id.as_str(), 256)
        || !is_clean_identifier(&entry.entry_id, 256)
    {
        return Err(AtomicError::InvalidParams(
            "invalid task or entry identifier",
        ));
    }
    if entry.step_index == u64::MAX || !is_js_safe_u64(entry.step_index) {
        return Err(AtomicError::InvalidParams(
            "step_index must be <= MAX_SAFE_JS_INT",
        ));
    }
    if !is_js_safe_u64(entry.timestamp_ms) {
        return Err(AtomicError::InvalidParams(
            "timestamp_ms must be <= MAX_SAFE_JS_INT",
        ));
    }
    if entry.fencing_epoch.get() == 0 || !is_js_safe_u64(entry.fencing_epoch.get()) {
        return Err(AtomicError::InvalidParams("invalid fencing_epoch"));
    }
    Ok(())
}

fn replay_error(_err: guanxi_contract::rpc::ReplayValidationError) -> AtomicError {
    AtomicError::InvalidParams("invalid replay request")
}

fn ensure_result_budget<T: Serialize>(
    budget: Option<usize>,
    value: &T,
) -> Result<(), StorageError> {
    if fits_result_budget_with(budget, |writer| serde_json::to_writer(writer, value)) {
        Ok(())
    } else {
        Err(refuse(AtomicError::CapacityLimitExceeded(
            "response exceeds MAX_FRAME_BYTES",
        )))
    }
}

fn finish_outcome<T, F>(
    operation_key: OperationKey,
    outcome: SubmitOutcome<AtomicOutput>,
    extract: F,
) -> AtomicOutcome<T>
where
    F: FnOnce(AtomicOutput) -> Result<(T, bool), StorageError>,
{
    match outcome {
        SubmitOutcome::RejectedPreAdmission(error) => AtomicOutcome::Refused {
            operation_key,
            error: AtomicError::Queue(error),
        },
        SubmitOutcome::CancelledBeforeStart { reason, .. } => AtomicOutcome::Refused {
            operation_key,
            error: AtomicError::Cancelled(reason),
        },
        SubmitOutcome::Committed {
            operation_key: committed_key,
            value,
        } => match extract(value) {
            Ok((value, replayed)) => AtomicOutcome::Committed {
                operation_key: committed_key,
                value,
                replayed,
            },
            Err(error) => AtomicOutcome::Refused {
                operation_key: committed_key,
                error: AtomicError::Storage(error),
            },
        },
        SubmitOutcome::RolledBackBeforeCommit {
            operation_key: rolled_key,
            error,
        } => AtomicOutcome::Refused {
            operation_key: rolled_key,
            error: decode_refusal(&error),
        },
        SubmitOutcome::UncertainOutcome {
            operation_key: uncertain_key,
            reason,
        } => AtomicOutcome::Uncertain {
            operation_key: uncertain_key,
            reason,
        },
    }
}

fn internal_work_spec(
    profile_id: &ProfileId,
    operation_key: OperationKey,
    ordering_name: &str,
    work_class: WorkClass,
) -> Result<WorkSpec, QueueError> {
    Ok(WorkSpec {
        profile_id: profile_id.clone(),
        source_id: SourceId::trusted_core("atomic-core")?,
        work_class,
        operation_key,
        ordering_key: Some(crate::storage::OrderingKey::new(ordering_name)?),
        coalesce: crate::storage::CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    })
}

fn internal_operation_key(raw: &str) -> OperationKey {
    OperationKey::new(raw).unwrap_or_else(|_| {
        OperationKey::new(INTERNAL_RECEIPT_KEY).expect("internal receipt key is valid")
    })
}

#[cfg(test)]
fn queue_to_storage(err: QueueError) -> StorageError {
    StorageError::TransactionFailed(format!("writer queue rejected: {err}"))
}

fn refuse(error: AtomicError) -> StorageError {
    let tag = match error {
        AtomicError::PolicyDenied => "policy_denied",
        AtomicError::ProfileMismatch => "profile_mismatch",
        AtomicError::InvalidParams(_) => "invalid_params",
        AtomicError::NotFound => "not_found",
        AtomicError::ReceiptNotFound => "receipt_not_found",
        AtomicError::FencingConflict => "fencing_conflict",
        AtomicError::IdempotencyConflict => "idempotency_conflict",
        AtomicError::CapacityLimitExceeded(_) => "capacity_limit",
        AtomicError::Queue(_) => "invalid_params",
        AtomicError::Cancelled(_) => "invalid_params",
        AtomicError::Storage(_) => "invalid_params",
    };
    StorageError::TransactionFailed(format!("{REFUSAL_PREFIX}{tag}"))
}

fn decode_refusal(error: &StorageError) -> AtomicError {
    let StorageError::TransactionFailed(message) = error else {
        return AtomicError::Storage(error.clone());
    };
    let Some(tag) = message.strip_prefix(REFUSAL_PREFIX) else {
        return AtomicError::Storage(error.clone());
    };
    match tag {
        "policy_denied" => AtomicError::PolicyDenied,
        "profile_mismatch" => AtomicError::ProfileMismatch,
        "invalid_params" => AtomicError::InvalidParams("request rejected"),
        "not_found" => AtomicError::NotFound,
        "receipt_not_found" => AtomicError::ReceiptNotFound,
        "fencing_conflict" => AtomicError::FencingConflict,
        "idempotency_conflict" => AtomicError::IdempotencyConflict,
        "capacity_limit" => AtomicError::CapacityLimitExceeded("capacity limit exceeded"),
        _ => AtomicError::Storage(error.clone()),
    }
}

fn map_constraint(error: StorageError, message: &'static str) -> StorageError {
    match &error {
        StorageError::Database {
            message: db_message,
            ..
        } if *db_message == "constraint violation" => refuse(AtomicError::InvalidParams(message)),
        _ => error,
    }
}

fn count_rows(tx: &StorageTx<'_>, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    tx.query_row(sql, params)?.get_i64(0)
}

fn u64_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::InvalidConfig("integer exceeds i64::MAX"))
}

fn u64_from_i64(value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::IntegrityCheckFailed {
        detail: "negative or invalid unsigned column".to_owned(),
    })
}

#[cfg(test)]
mod tests;

#[cfg(all(test, unix))]
mod protected_seam_tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Barrier;
    use std::thread;

    use guanxi_contract::mesh_ops::FencingEpoch;
    use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
    use guanxi_contract::CONTRACT_VERSION;
    use serde_json::{json, Value};

    use crate::authorization::{sha256_bytes, to_lower_hex};
    use crate::storage::restore::{
        boot_begin_tx, canonical_artifact_bytes, canonical_envelope_sha256, confirm_boot_tx,
        init_tx, prepare_tx, switch_tx, ArtifactPart, BuildEnvelope, BuildKind, BuildManifest,
        DependencyVersion, ExpectedGeneration, PreparedBuild, SwitchRequest, TrustedBuildPin,
        TrustedChannel, TrustedRecoveryAuthority,
    };
    use crate::storage::trust::TRUST_METHOD_USE;
    use crate::storage::{
        AdmissionGate, CoalescePolicy, OpenMode, OperationKey, ProfileId, ProfileResolver,
        ProfileStorage, ProfileTxHandler, ProfileWriter, ResolvedProfile, SourceId, SqlValue,
        StorageConfig, StorageError, StorageKey, StorageTx, SubmitOutcome, WorkClass, WorkSpec,
        WriterCommand, WriterConfig,
    };

    use super::{
        append_journal_in_protected_tx, append_journal_in_protected_tx_with_key_scope,
        create_task_in_protected_tx, create_task_in_protected_tx_with_key_scope, decode_refusal,
        get_handoff_in_protected_tx, migrate, prepare_append_journal_frame,
        prepare_create_task_frame, prepare_get_handoff_frame, set_authority_tx, AtomicError,
        AtomicLimits, PreparedAppendJournal, PreparedCreateTask, TrustedContext,
        ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE, ATOMIC_METHOD_GET_HANDOFF,
    };

    const OWNER: &str = "owner-seam-1";
    const TASK_ID: &str = "task-seam-1";
    const GEN_1: &str = "seam-gen-1";
    const GEN_2: &str = "seam-gen-2";
    const KEY_BYTE: u8 = 0x63;
    const OP_CREATE: &str = "opk-seam-create-00000000001";
    const OP_CREATE_ALT: &str = "opk-seam-create-00000000002";
    const OP_APPEND_1: &str = "opk-seam-append-00000000001";
    const OP_APPEND_2: &str = "opk-seam-append-00000000002";
    const OP_APPEND_3: &str = "opk-seam-append-00000000003";
    const OP_TRUST: &str = "opk-seam-trust-000000000001";
    const CREATED_AT_MS: u64 = 1_734_437_215_000;

    static SEAM_SEQ: AtomicU64 = AtomicU64::new(1);

    struct SeamTempDir {
        path: PathBuf,
    }

    impl SeamTempDir {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;

            let pid = std::process::id();
            let base = std::env::temp_dir();
            for _ in 0..64 {
                let seq = SEAM_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("gx-seam-{pid}-{seq}-{tag}"));
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&dir) {
                    Ok(()) => return Self { path: dir },
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("create temp dir {}: {err}", dir.display()),
                }
            }
            panic!("exhausted seam temp dir attempts for {tag}");
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for SeamTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct SeamResolver {
        path: PathBuf,
    }

    impl ProfileResolver for SeamResolver {
        fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key: StorageKey::from_raw_bytes([KEY_BYTE; 32])?,
            })
        }
    }

    fn open_storage(path: &Path, profile_id: &ProfileId, mode: OpenMode) -> ProfileStorage {
        ProfileStorage::open(
            &SeamResolver {
                path: path.to_path_buf(),
            },
            profile_id.clone(),
            mode,
            StorageConfig::default(),
        )
        .expect("open seam storage")
    }

    fn ctx(profile_id: &ProfileId) -> TrustedContext {
        TrustedContext::new(OWNER, profile_id.clone(), 1).expect("trusted context")
    }

    fn build_test_build(
        profile_id: &ProfileId,
        generation_id: &str,
        build_kind: BuildKind,
        db_schema_version: u32,
        settings: Value,
    ) -> (PreparedBuild, TrustedBuildPin) {
        let mut deps = BTreeMap::new();
        deps.insert(
            "guanxi-seam-test".to_owned(),
            DependencyVersion {
                version: "1.0.0".to_owned(),
                lock_sha256: to_lower_hex(&sha256_bytes(b"guanxi-seam-test-dep-v1")),
            },
        );
        let manifest = BuildManifest {
            theme: json!({}),
            layout: json!({}),
            ui_components: Vec::new(),
            features: Vec::new(),
            plugins: Vec::new(),
            dependency_versions: deps,
            settings,
        };
        let envelope = BuildEnvelope {
            generation_id: generation_id.to_owned(),
            build_kind,
            built_at_ms: i64::try_from(CREATED_AT_MS).expect("timestamp fits i64"),
            contract_version: CONTRACT_VERSION.to_owned(),
            db_schema_min: 1,
            db_schema_max: db_schema_version,
            build_metadata_version: 1,
            manifest,
        };
        let mut artifacts = BTreeMap::new();
        let mut digest_input = Vec::new();
        digest_input.extend_from_slice(b"guanxi.atomic_seam.test.build.v1\0");
        for part in ArtifactPart::ALL {
            let bytes =
                canonical_artifact_bytes(part, &envelope.manifest).expect("canonical artifact");
            digest_input.extend_from_slice(part.as_str().as_bytes());
            digest_input.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            digest_input.extend_from_slice(&bytes);
            artifacts.insert(part, bytes);
        }
        let digest_sha256 = to_lower_hex(&sha256_bytes(&digest_input));
        let envelope_sha256 = canonical_envelope_sha256(&envelope).expect("envelope sha256");
        let pin = TrustedBuildPin::new(
            profile_id.as_str(),
            generation_id,
            &digest_sha256,
            &envelope_sha256,
            1,
        )
        .expect("trusted build pin");
        (
            PreparedBuild {
                digest_sha256,
                envelope,
                artifacts,
            },
            pin,
        )
    }

    fn setup_db(
        tag: &str,
        initial_budget_units: i64,
    ) -> (SeamTempDir, PathBuf, ProfileId, TrustedBuildPin) {
        let tmp = SeamTempDir::new(tag);
        let db = tmp.join("seam.db");
        let seq = SEAM_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = ProfileId::new(format!("prof-seam-{seq}")).expect("profile id");
        let mut storage = open_storage(&db, &pid, OpenMode::CreateNew);
        let limits = AtomicLimits {
            initial_budget_units,
            append_reserve_units: 1,
            ..AtomicLimits::default()
        };
        migrate(&mut storage, limits).expect("migrate atomic schema");
        let schema_version = storage.build_info().schema_version;
        let (build1, pin1) = build_test_build(
            &pid,
            GEN_1,
            BuildKind::BuiltinSafe,
            schema_version,
            json!({}),
        );
        let authority = TrustedRecoveryAuthority::new(
            1,
            vec![pin1.clone()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("recovery authority");
        let channel = TrustedChannel::new(pid.clone(), OWNER).expect("restore channel");
        storage
            .with_transaction(|tx| {
                for method in [
                    ATOMIC_METHOD_CREATE,
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    ATOMIC_METHOD_GET_HANDOFF,
                ] {
                    set_authority_tx(tx, OWNER, &pid, method, 1, false)?;
                }
                init_tx(tx, &channel, tmp.path(), &build1, &authority)?;
                let decision = boot_begin_tx(tx, &channel, tmp.path(), &authority)?;
                let state = confirm_boot_tx(
                    tx,
                    &channel,
                    tmp.path(),
                    GEN_1,
                    decision.attempt_epoch,
                    decision.attempt_sequence,
                    &authority,
                )?;
                assert!(state.admission_open);
                assert_eq!(state.generation_epoch, 1);
                Ok(())
            })
            .expect("seed seam db");
        storage.close().expect("close seam storage");
        (tmp, db, pid, pin1)
    }

    fn create_frame(id: Value, op_key: &str, schema_ver: u32, goal: &str) -> Vec<u8> {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": ATOMIC_METHOD_CREATE,
            "params": {
                "task_id": TASK_ID,
                "goal": goal,
                "budget": {
                    "max_usd_micros": 1000,
                    "max_tokens": 100,
                    "max_wall_time_ms": 5000,
                    "max_steps": 5
                },
                "locality": "local_bound",
                "lease_scope": "LocalSingleNode"
            },
            "operation_key": op_key,
            "params_schema_version": schema_ver
        })
        .to_string()
        .into_bytes()
    }

    fn append_frame(
        id: Value,
        op_key: &str,
        schema_ver: u32,
        entry_id: &str,
        step_index: u64,
        expected_task_version: u64,
    ) -> Vec<u8> {
        let entry = TaskJournalEntry {
            entry_id: entry_id.to_owned(),
            task_id: TaskId::new(TASK_ID).expect("task id"),
            step_index,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: "synthetic seam step".to_owned(),
            artifacts: Vec::new(),
            verdict: None,
            timestamp_ms: CREATED_AT_MS,
        };
        let mut params = serde_json::to_value(entry).expect("serialize entry");
        params["expected_task_version"] = json!(expected_task_version);
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": ATOMIC_METHOD_APPEND_JOURNAL,
            "params": params,
            "operation_key": op_key,
            "params_schema_version": schema_ver
        })
        .to_string()
        .into_bytes()
    }

    fn handoff_frame(id: Value) -> Vec<u8> {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": ATOMIC_METHOD_GET_HANDOFF,
            "params": {
                "task_id": TASK_ID
            }
        })
        .to_string()
        .into_bytes()
    }

    fn counts(storage: &mut ProfileStorage) -> (i64, i64, i64, i64, i64, i64) {
        storage
            .with_transaction(|tx| {
                let tasks = tx
                    .query_row("SELECT COUNT(*) FROM atomic_tasks;", &[])?
                    .get_i64(0)?;
                let journal = tx
                    .query_row("SELECT COUNT(*) FROM atomic_journal;", &[])?
                    .get_i64(0)?;
                let receipts = tx
                    .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                    .get_i64(0)?;
                let outbox = tx
                    .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                    .get_i64(0)?;
                let budget = tx
                    .query_row(
                        "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                        &[],
                    )?
                    .get_i64(0)?;
                let used = tx
                    .query_row(
                        "SELECT used_bytes FROM _guanxi_atomic_meta WHERE singleton_id = 1;",
                        &[],
                    )?
                    .get_i64(0)?;
                Ok((tasks, journal, receipts, outbox, budget, used))
            })
            .expect("read counts")
    }

    #[test]
    fn cross_method_and_payload_conflicts_leave_state_unchanged() {
        let (_tmp, db, pid, _pin1) = setup_db("conflict", 10);
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        let good_ctx = ctx(&pid);
        let gen1 = ExpectedGeneration {
            generation_id: GEN_1,
            generation_epoch: 1,
        };

        let create_req = prepare_create_task_frame(
            &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create");
        storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, create_req, gen1))
            .expect("create task");
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "INSERT INTO atomic_receipts (
                        owner_id, profile_id, method, operation_key, params_schema_version,
                        canonical_payload, canonical_payload_len, result_json, receipt_state,
                        delivery_state, outbox_event_id
                     ) VALUES (?1, ?2, ?3, ?4, 1, X'7B7D', 2, '{}', 'committed', NULL, NULL);",
                    &[
                        SqlValue::Text(OWNER.to_owned()),
                        SqlValue::Text(pid.as_str().to_owned()),
                        SqlValue::Text(TRUST_METHOD_USE.to_owned()),
                        SqlValue::Text(OP_TRUST.to_owned()),
                    ],
                )?;
                Ok(())
            })
            .expect("seed trust receipt");
        let before = counts(&mut storage);

        // Reuse task.create key in task.append_journal (schema v1 and v2).
        for schema_ver in [1_u32, 2_u32] {
            let append_conflict = prepare_append_journal_frame(
                &append_frame(json!(2), OP_CREATE, schema_ver, "e-1", 1, 1),
                good_ctx.clone(),
            )
            .expect("prepare append conflict");
            let err = storage
                .with_transaction(|tx| {
                    append_journal_in_protected_tx(tx, &pid, append_conflict, gen1)
                })
                .expect_err("cross-method create->append must fail");
            assert_eq!(decode_refusal(&err), AtomicError::IdempotencyConflict);
        }

        // Reuse task.create key with altered payload.
        let payload_conflict = prepare_create_task_frame(
            &create_frame(json!(3), OP_CREATE, 1, "goal-b"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare payload conflict");
        let err = storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, payload_conflict, gen1))
            .expect_err("payload conflict must fail");
        assert_eq!(decode_refusal(&err), AtomicError::IdempotencyConflict);

        // Reuse vault.use_domain_binding key in task.create and task.append_journal (schema v2)
        // when the caller explicitly passes `check_trust_method_key = true` (live trust access).
        let trust_create = prepare_create_task_frame(
            &create_frame(json!(4), OP_TRUST, 2, "goal-c"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare trust create conflict");
        let err = storage
            .with_transaction(|tx| {
                create_task_in_protected_tx_with_key_scope(tx, &pid, trust_create, gen1, true)
            })
            .expect_err("trust->create key conflict must fail when authorized");
        assert_eq!(decode_refusal(&err), AtomicError::IdempotencyConflict);

        let trust_append = prepare_append_journal_frame(
            &append_frame(json!(5), OP_TRUST, 2, "e-2", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare trust append conflict");
        let err = storage
            .with_transaction(|tx| {
                append_journal_in_protected_tx_with_key_scope(tx, &pid, trust_append, gen1, true)
            })
            .expect_err("trust->append key conflict must fail when authorized");
        assert_eq!(decode_refusal(&err), AtomicError::IdempotencyConflict);

        // Without trust access (`check_trust_method_key = false`), task.create and
        // task.append_journal must not leak the existence of a `vault.use_domain_binding` key.
        let mut missing_append_trust = append_frame(json!(7), OP_TRUST, 1, "e-miss-1", 1, 1);
        let mut missing_append_trust_val: Value =
            serde_json::from_slice(&missing_append_trust).expect("parse append frame");
        missing_append_trust_val["params"]["task_id"] = json!("missing-task-id");
        missing_append_trust = missing_append_trust_val.to_string().into_bytes();
        let mut missing_append_unknown_val = missing_append_trust_val;
        missing_append_unknown_val["id"] = json!(8);
        missing_append_unknown_val["operation_key"] = json!(OP_APPEND_2);
        let missing_append_unknown = missing_append_unknown_val.to_string().into_bytes();
        let prep_miss_trust = prepare_append_journal_frame(&missing_append_trust, good_ctx.clone())
            .expect("prepare missing append with trust key");
        let prep_miss_unknown =
            prepare_append_journal_frame(&missing_append_unknown, good_ctx.clone())
                .expect("prepare missing append with unknown key");
        let err_miss_trust = storage
            .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, prep_miss_trust, gen1))
            .expect_err("missing task append with trust key must fail");
        let err_miss_unknown = storage
            .with_transaction(|tx| {
                append_journal_in_protected_tx(tx, &pid, prep_miss_unknown, gen1)
            })
            .expect_err("missing task append with unknown key must fail");
        assert_eq!(decode_refusal(&err_miss_trust), AtomicError::NotFound);
        assert_eq!(err_miss_trust, err_miss_unknown);

        let dup_create_trust = prepare_create_task_frame(
            &create_frame(json!(9), OP_TRUST, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare duplicate task create with trust key");
        let dup_create_unknown = prepare_create_task_frame(
            &create_frame(json!(10), OP_CREATE_ALT, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare duplicate task create with unknown key");
        let err_dup_trust = storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, dup_create_trust, gen1))
            .expect_err("duplicate task create with trust key must fail");
        let err_dup_unknown = storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, dup_create_unknown, gen1))
            .expect_err("duplicate task create with unknown key must fail");
        assert_eq!(err_dup_trust, err_dup_unknown);

        // Writer profile mismatch is rejected inside the seam.
        let other_pid = ProfileId::new("prof-seam-other").expect("other profile id");
        let wrong_ctx = prepare_create_task_frame(
            &create_frame(json!(6), OP_CREATE_ALT, 1, "goal-d"),
            good_ctx,
            CREATED_AT_MS,
        )
        .expect("prepare wrong profile");
        let err = storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &other_pid, wrong_ctx, gen1))
            .expect_err("mismatched writer profile must fail");
        assert_eq!(decode_refusal(&err), AtomicError::ProfileMismatch);

        assert_eq!(counts(&mut storage), before);
        storage.close().expect("close");
    }

    #[test]
    fn append_journal_rejects_malformed_enum_and_verdict_shape_without_effects() {
        let (_tmp, db, pid, _pin1) = setup_db("bad-shape", 10);
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        let good_ctx = ctx(&pid);
        let gen1 = ExpectedGeneration {
            generation_id: GEN_1,
            generation_epoch: 1,
        };

        let create_req = prepare_create_task_frame(
            &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create");
        storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, create_req, gen1))
            .expect("create task");
        let before = counts(&mut storage);

        let bad_cases = [
            (
                "opk-seam-bad-role-obj-0001",
                json!({ "executor": null }),
                Value::Null,
            ),
            (
                "opk-seam-bad-role-arr-0001",
                json!(["executor"]),
                Value::Null,
            ),
            (
                "opk-seam-bad-verdict-00001",
                json!("executor"),
                json!({ "outcome": { "pass": null }, "reason": "ok" }),
            ),
            (
                "opk-seam-bad-verdict-00002",
                json!("executor"),
                json!(["pass"]),
            ),
        ];
        for (op_key, actor_role, verdict) in bad_cases {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": ATOMIC_METHOD_APPEND_JOURNAL,
                "params": {
                    "entry_id": "e-bad-shape",
                    "task_id": TASK_ID,
                    "step_index": 1,
                    "fencing_epoch": 1,
                    "actor_role": actor_role,
                    "summary": "synthetic seam step",
                    "verdict": verdict,
                    "timestamp_ms": CREATED_AT_MS,
                    "expected_task_version": 1
                },
                "operation_key": op_key,
                "params_schema_version": 1
            })
            .to_string()
            .into_bytes();
            // `PreparedAppendJournal` is constructed only here, so this gates both the normal
            // writer path and `append_journal_in_protected_tx`.
            let err = prepare_append_journal_frame(&frame, good_ctx.clone())
                .expect_err("malformed TaskJournalEntry shape must fail");
            assert_eq!(
                err,
                AtomicError::InvalidParams("invalid TaskJournalEntry shape")
            );
        }

        assert_eq!(counts(&mut storage), before);
        storage.close().expect("close");
    }

    #[test]
    fn fresh_stale_epoch_rejected_before_mutation_while_replay_rechecks_authority() {
        let (tmp, db, pid, pin1) = setup_db("epoch", 10);
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        let good_ctx = ctx(&pid);
        let gen1 = ExpectedGeneration {
            generation_id: GEN_1,
            generation_epoch: 1,
        };
        let stale_future = ExpectedGeneration {
            generation_id: GEN_1,
            generation_epoch: 2,
        };

        // Fresh create with wrong epoch fails before any mutation.
        let stale_create = prepare_create_task_frame(
            &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create");
        let err = storage
            .with_transaction(|tx| {
                create_task_in_protected_tx(tx, &pid, stale_create, stale_future)
            })
            .expect_err("fresh create with wrong epoch must fail");
        assert_eq!(
            err,
            StorageError::TransactionFailed("restore:fencing_conflict".to_owned())
        );
        assert_eq!(counts(&mut storage), (0, 0, 0, 0, 10, 0));

        // Create and append at epoch 1.
        let create_req = prepare_create_task_frame(
            &create_frame(json!(2), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create");
        storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, create_req, gen1))
            .expect("create at epoch 1");
        let append_req = prepare_append_journal_frame(
            &append_frame(json!(3), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare append");
        let first_ack = storage
            .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, append_req, gen1))
            .expect("append at epoch 1");
        let schema_version = storage.build_info().schema_version;

        // Advance generation epoch from 1 -> 2.
        let (build2, pin2) = build_test_build(
            &pid,
            GEN_2,
            BuildKind::UserBuild,
            schema_version,
            json!({ "v": 2 }),
        );
        let authority = TrustedRecoveryAuthority::new(
            1,
            vec![pin1, pin2],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("authority for gen2");
        let channel = TrustedChannel::new(pid.clone(), OWNER).expect("restore channel");
        storage
            .with_transaction(|tx| {
                prepare_tx(tx, &channel, tmp.path(), &build2, &authority)?;
                switch_tx(
                    tx,
                    &channel,
                    tmp.path(),
                    &SwitchRequest {
                        expected_generation_id: GEN_1.to_owned(),
                        expected_epoch: 1,
                        target_generation_id: GEN_2.to_owned(),
                    },
                    &authority,
                )?;
                let decision = boot_begin_tx(tx, &channel, tmp.path(), &authority)?;
                let state = confirm_boot_tx(
                    tx,
                    &channel,
                    tmp.path(),
                    GEN_2,
                    decision.attempt_epoch,
                    decision.attempt_sequence,
                    &authority,
                )?;
                assert_eq!(state.generation_epoch, 2);
                Ok(())
            })
            .expect("advance to gen2");
        let after_gen2 = counts(&mut storage);

        // Fresh append with stale epoch 1 fails before mutating task, journal, or budget.
        let fresh_stale = prepare_append_journal_frame(
            &append_frame(json!(4), OP_APPEND_2, 1, "e-2", 2, 2),
            good_ctx.clone(),
        )
        .expect("prepare stale append");
        let err = storage
            .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, fresh_stale, gen1))
            .expect_err("fresh append with stale epoch must fail");
        assert_eq!(
            err,
            StorageError::TransactionFailed("restore:fencing_conflict".to_owned())
        );
        assert_eq!(counts(&mut storage), after_gen2);

        // Replay of committed OP_APPEND_1 succeeds without new write or budget debit even with epoch 1.
        let replay_ok = prepare_append_journal_frame(
            &append_frame(json!(5), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare replay");
        let replayed_ack = storage
            .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, replay_ok, gen1))
            .expect("replay committed append");
        assert_eq!(replayed_ack, first_ack);
        assert_eq!(counts(&mut storage), after_gen2);

        // Revoking authority blocks replay of create/append and handoff reads.
        storage
            .with_transaction(|tx| {
                for method in [
                    ATOMIC_METHOD_CREATE,
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    ATOMIC_METHOD_GET_HANDOFF,
                ] {
                    set_authority_tx(tx, OWNER, &pid, method, 1, true)?;
                }
                Ok(())
            })
            .expect("revoke authorities");
        let revoked_create = prepare_create_task_frame(
            &create_frame(json!(6), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare revoked create replay");
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| create_task_in_protected_tx(
                        tx,
                        &pid,
                        revoked_create,
                        gen1
                    ))
                    .expect_err("revoked create replay must fail")
            ),
            AtomicError::PolicyDenied
        );
        let revoked_append = prepare_append_journal_frame(
            &append_frame(json!(7), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare revoked append replay");
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| append_journal_in_protected_tx(
                        tx,
                        &pid,
                        revoked_append,
                        gen1
                    ))
                    .expect_err("revoked append replay must fail")
            ),
            AtomicError::PolicyDenied
        );
        let revoked_handoff =
            prepare_get_handoff_frame(&handoff_frame(json!(8)), good_ctx).expect("prepare handoff");
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| get_handoff_in_protected_tx(tx, &pid, revoked_handoff))
                    .expect_err("revoked handoff must fail")
            ),
            AtomicError::PolicyDenied
        );
        assert_eq!(counts(&mut storage), after_gen2);
        storage.close().expect("close");
    }

    enum SeamCmd {
        Create(Box<PreparedCreateTask>),
        Append(Box<PreparedAppendJournal>),
    }

    impl WriterCommand for SeamCmd {
        fn payload_bytes(&self) -> usize {
            512
        }
    }

    struct SeamWriterHandler {
        profile_id: ProfileId,
    }

    impl ProfileTxHandler for SeamWriterHandler {
        type Command = SeamCmd;
        type Output = ();

        fn execute_tx(&mut self, tx: &mut StorageTx<'_>, cmd: SeamCmd) -> Result<(), StorageError> {
            let gen1 = ExpectedGeneration {
                generation_id: GEN_1,
                generation_epoch: 1,
            };
            match cmd {
                SeamCmd::Create(req) => {
                    create_task_in_protected_tx(tx, &self.profile_id, *req, gen1).map(|_| ())
                }
                SeamCmd::Append(req) => {
                    append_journal_in_protected_tx(tx, &self.profile_id, *req, gen1).map(|_| ())
                }
            }
        }
    }

    #[test]
    fn toctou_version_conflict_and_concurrent_duplicate_key_mutate_once() {
        let (_tmp, db, pid, _pin1) = setup_db("toctou", 10);
        let storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        let writer = ProfileWriter::spawn(
            storage,
            SeamWriterHandler {
                profile_id: pid.clone(),
            },
            AdmissionGate::new(),
            WriterConfig::default(),
        )
        .expect("spawn seam writer");
        let handle = writer.handle();
        let good_ctx = ctx(&pid);

        let make_spec = |key: &str| WorkSpec {
            profile_id: pid.clone(),
            source_id: SourceId::trusted_core("seam-test").expect("source"),
            work_class: WorkClass::NewCommand,
            operation_key: OperationKey::new(key).expect("op key"),
            ordering_key: None,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };

        let create_req = prepare_create_task_frame(
            &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create");
        let p = handle
            .try_reserve(make_spec(OP_CREATE), 512)
            .expect("reserve create");
        assert!(matches!(
            handle
                .submit_reserved(p, SeamCmd::Create(Box::new(create_req)))
                .expect("submit create")
                .wait(),
            SubmitOutcome::Committed { .. }
        ));

        // Two concurrent appends with the same operation_key mutate state and journal once.
        let barrier = Barrier::new(2);
        let outcomes = thread::scope(|scope| {
            let h1 = scope.spawn(|| {
                let req = prepare_append_journal_frame(
                    &append_frame(json!(2), OP_APPEND_1, 1, "e-1", 1, 1),
                    good_ctx.clone(),
                )
                .expect("prepare append 1");
                barrier.wait();
                let permit = handle
                    .try_reserve(make_spec(OP_APPEND_1), 512)
                    .expect("reserve append 1");
                handle
                    .submit_reserved(permit, SeamCmd::Append(Box::new(req)))
                    .expect("submit append 1")
                    .wait()
            });
            let h2 = scope.spawn(|| {
                let req = prepare_append_journal_frame(
                    &append_frame(json!(3), OP_APPEND_1, 1, "e-1", 1, 1),
                    good_ctx.clone(),
                )
                .expect("prepare append 2");
                barrier.wait();
                let permit = handle
                    .try_reserve(make_spec(OP_APPEND_1), 512)
                    .expect("reserve append 2");
                handle
                    .submit_reserved(permit, SeamCmd::Append(Box::new(req)))
                    .expect("submit append 2")
                    .wait()
            });
            (h1.join().expect("thread 1"), h2.join().expect("thread 2"))
        });
        assert!(matches!(outcomes.0, SubmitOutcome::Committed { .. }));
        assert!(matches!(outcomes.1, SubmitOutcome::Committed { .. }));

        // Stale expected_task_version (1 when current version is 2) rolls back atomically.
        let stale_ver = prepare_append_journal_frame(
            &append_frame(json!(4), OP_APPEND_3, 1, "e-stale", 2, 1),
            good_ctx,
        )
        .expect("prepare stale version");
        let p = handle
            .try_reserve(make_spec(OP_APPEND_3), 512)
            .expect("reserve stale");
        let stale_outcome = handle
            .submit_reserved(p, SeamCmd::Append(Box::new(stale_ver)))
            .expect("submit stale")
            .wait();
        match stale_outcome {
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => {
                assert_eq!(decode_refusal(&error), AtomicError::FencingConflict);
            }
            other => panic!("expected fencing rollback, got {other:?}"),
        }
        writer.shutdown_drain().expect("shutdown writer");

        let mut reopened = open_storage(&db, &pid, OpenMode::OpenExisting);
        let (tasks, journal, receipts, outbox, budget, _used) = counts(&mut reopened);
        assert_eq!((tasks, journal, receipts, outbox, budget), (1, 1, 2, 0, 9));
        reopened.close().expect("close");
    }

    #[test]
    fn reserve_failure_budget_overflow_and_rollback_leak_nothing() {
        let (_tmp, db, pid, _pin1) = setup_db("reserve-rollback", 0);
        let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
        let good_ctx = ctx(&pid);
        let gen1 = ExpectedGeneration {
            generation_id: GEN_1,
            generation_epoch: 1,
        };

        // Exhausted response budget refuses create with zero writes.
        let mut no_budget_create = prepare_create_task_frame(
            &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create without budget");
        no_budget_create.result_budget = None;
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| create_task_in_protected_tx(
                        tx,
                        &pid,
                        no_budget_create,
                        gen1
                    ))
                    .expect_err("exhausted budget create must fail")
            ),
            AtomicError::CapacityLimitExceeded("capacity limit exceeded")
        );
        assert_eq!(counts(&mut storage), (0, 0, 0, 0, 0, 0));

        // Create succeeds without budget debit.
        let create_req = prepare_create_task_frame(
            &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
            good_ctx.clone(),
            CREATED_AT_MS,
        )
        .expect("prepare create");
        storage
            .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, create_req, gen1))
            .expect("create without reserve");
        let after_create = counts(&mut storage);
        assert_eq!(after_create.4, 0);

        // Append with insufficient reserve fails with zero state/journal/receipt changes.
        let no_reserve_append = prepare_append_journal_frame(
            &append_frame(json!(2), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare append");
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| append_journal_in_protected_tx(
                        tx,
                        &pid,
                        no_reserve_append,
                        gen1
                    ))
                    .expect_err("insufficient reserve must fail")
            ),
            AtomicError::CapacityLimitExceeded("capacity limit exceeded")
        );
        assert_eq!(counts(&mut storage), after_create);

        // Top up reserve, verify response-budget overflow refuses append and handoff without writes.
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE atomic_budget SET remaining_units = 5 WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(())
            })
            .expect("top up reserve");
        let topped = counts(&mut storage);
        let mut no_budget_append = prepare_append_journal_frame(
            &append_frame(json!(2), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare tight budget append");
        no_budget_append.result_budget = Some(1);
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| append_journal_in_protected_tx(
                        tx,
                        &pid,
                        no_budget_append,
                        gen1
                    ))
                    .expect_err("tight budget append must fail")
            ),
            AtomicError::CapacityLimitExceeded("capacity limit exceeded")
        );
        let mut no_budget_handoff =
            prepare_get_handoff_frame(&handoff_frame(json!(3)), good_ctx.clone())
                .expect("prepare handoff without budget");
        no_budget_handoff.result_budget = None;
        assert_eq!(
            decode_refusal(
                &storage
                    .with_transaction(|tx| get_handoff_in_protected_tx(tx, &pid, no_budget_handoff))
                    .expect_err("exhausted budget handoff must fail")
            ),
            AtomicError::CapacityLimitExceeded("capacity limit exceeded")
        );
        assert_eq!(counts(&mut storage), topped);

        // Pre-COMMIT failure rolls back task, journal, receipt, reserve, and used_bytes cleanly.
        let disk_full_append = prepare_append_journal_frame(
            &append_frame(json!(3), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx.clone(),
        )
        .expect("prepare disk full append");
        let err = storage
            .with_transaction(|tx| {
                let _ = append_journal_in_protected_tx(tx, &pid, disk_full_append, gen1)?;
                Err::<(), StorageError>(StorageError::Database {
                    code: 13,
                    extended_code: 13,
                    message: "disk full",
                })
            })
            .expect_err("simulated pre-commit failure");
        assert_eq!(
            err,
            StorageError::Database {
                code: 13,
                extended_code: 13,
                message: "disk full",
            }
        );
        assert_eq!(counts(&mut storage), topped);

        // Retry with the same key succeeds cleanly after rollback.
        let retry_append = prepare_append_journal_frame(
            &append_frame(json!(4), OP_APPEND_1, 1, "e-1", 1, 1),
            good_ctx,
        )
        .expect("prepare retry append");
        let ack = storage
            .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, retry_append, gen1))
            .expect("retry after rollback");
        assert_eq!(ack.step_index, 1);
        let final_counts = counts(&mut storage);
        assert_eq!(
            (
                final_counts.0,
                final_counts.1,
                final_counts.2,
                final_counts.3,
                final_counts.4
            ),
            (1, 1, 2, 0, 4)
        );
        storage.close().expect("close");
    }

    #[test]
    fn zero_outbox_and_stable_handoff_order_after_reopen() {
        let (_tmp, db, pid, _pin1) = setup_db("handoff-order", 10);
        let good_ctx = ctx(&pid);
        let gen1 = ExpectedGeneration {
            generation_id: GEN_1,
            generation_epoch: 1,
        };
        {
            let mut storage = open_storage(&db, &pid, OpenMode::OpenExisting);
            let create_req = prepare_create_task_frame(
                &create_frame(json!(1), OP_CREATE, 1, "goal-a"),
                good_ctx.clone(),
                CREATED_AT_MS,
            )
            .expect("prepare create");
            let append_1 = prepare_append_journal_frame(
                &append_frame(json!(2), OP_APPEND_1, 1, "entry-a", 1, 1),
                good_ctx.clone(),
            )
            .expect("prepare append 1");
            let append_2 = prepare_append_journal_frame(
                &append_frame(json!(3), OP_APPEND_2, 1, "entry-b", 2, 2),
                good_ctx.clone(),
            )
            .expect("prepare append 2");
            storage
                .with_transaction(|tx| create_task_in_protected_tx(tx, &pid, create_req, gen1))
                .expect("create task");
            storage
                .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, append_1, gen1))
                .expect("append 1");
            storage
                .with_transaction(|tx| append_journal_in_protected_tx(tx, &pid, append_2, gen1))
                .expect("append 2");
            storage.close().expect("close");
        }

        let mut reopened = open_storage(&db, &pid, OpenMode::OpenExisting);
        let handoff_req =
            prepare_get_handoff_frame(&handoff_frame(json!(4)), good_ctx).expect("prepare handoff");
        let handoff = reopened
            .with_transaction(|tx| get_handoff_in_protected_tx(tx, &pid, handoff_req))
            .expect("get handoff after reopen");
        assert_eq!(handoff.to_cycle, 2);
        assert_eq!(handoff.fencing_epoch.get(), 1);
        assert_eq!(
            handoff.confirmed_progress,
            vec![
                "seq=1:step=1:entry=entry-a".to_owned(),
                "seq=2:step=2:entry=entry-b".to_owned(),
            ]
        );
        let linked_receipts = reopened
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT COUNT(*) FROM atomic_receipts
                     WHERE outbox_event_id IS NOT NULL OR delivery_state IS NOT NULL;",
                    &[],
                )?
                .get_i64(0)
            })
            .expect("check receipt linkage");
        assert_eq!(linked_receipts, 0);
        let (tasks, journal, receipts, outbox, budget, _used) = counts(&mut reopened);
        assert_eq!((tasks, journal, receipts, outbox, budget), (1, 2, 3, 0, 8));
        reopened.close().expect("close");
    }
}
