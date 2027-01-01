//! Single-owner bounded write queue, fair scheduler, and admission gate for `ProfileStorage`
//! (`#32` / `#100` / `ADR-0007` / `ADR-0009` / `ADR-0010`).
//!
//! # Guarantees and boundaries
//! - Owns exactly one [`ProfileStorage`] by value inside one dedicated writer OS thread. Every
//!   profile read and write executes strictly through [`ProfileStorage::with_transaction`]; no
//!   second `Connection` is opened and `locking_mode = EXCLUSIVE` is never weakened.
//! - Callers cannot submit raw SQL strings or arbitrary closures with unaccounted captures. All
//!   work crosses a fixed trusted [`ProfileTxHandler`] with a sized [`WriterCommand`] and an RAII
//!   [`AdmissionPermit`] obtained **before** copying large payload buffers.
//! - In-memory admission does **not** confirm durable acceptance. Durability is confirmed strictly
//!   after `ProfileStorage::with_transaction` returns `Ok` (SQLCipher `COMMIT`).
//! - [`AdmissionGate`] closes new admissions (`NewCommand`, `DeliveryAssign`, `Background`)
//!   immediately without waiting for the writer thread or SQLCipher, while dedicated `Control`
//!   and `Settlement` reserves remain available to persist stop/revoke and settle in-flight work.
//! - This module is an in-memory pre-commit queue only; durable Outbox/receipt protocol lives in
//!   separate tasks (`#102`/`#107`/`#109`).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use guanxi_contract::is_clean_identifier;
use guanxi_contract::rpc::MAX_FRAME_BYTES;

use super::{ProfileId, ProfileStorage, StorageError, StorageTx};

/// Maximum UTF-8 byte length for [`SourceId`], [`OperationKey`], [`OrderingKey`], and
/// [`CoalesceKey`].
pub const MAX_WRITER_ID_LEN: usize = 128;
/// Conservative accounting charge in bytes per admitted command (envelope, keys, reply slot, and
/// queue node metadata) used by queue limits. This is a limit unit, not a measured hard bound on
/// actual RSS or allocator overhead.
pub const ENTRY_OVERHEAD_BYTES: usize = 512;
/// Conservative accounting charge in bytes per pending waiter blocked in `reserve_wait`. This is a
/// limit unit, not a measured hard bound on actual thread/synchronization memory.
pub const WAITER_SLOT_BYTES: usize = 256;
/// Number of work classes in [`WorkClass`].
pub const WORK_CLASS_COUNT: usize = 5;

/// Default shared normal pool command cap (`DeliveryAssign` + `NewCommand` + `Background`).
pub const DEFAULT_NORMAL_MAX_COMMANDS: usize = 256;
/// Default shared normal pool byte cap (`8 MiB`).
pub const DEFAULT_NORMAL_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Default `DeliveryAssign` sub-limit (commands).
pub const DEFAULT_DELIVERY_ASSIGN_MAX_COMMANDS: usize = 64;
/// Default `DeliveryAssign` sub-limit (`2 MiB`).
pub const DEFAULT_DELIVERY_ASSIGN_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Default `NewCommand` sub-limit (commands).
pub const DEFAULT_NEW_COMMAND_MAX_COMMANDS: usize = 192;
/// Default `NewCommand` sub-limit (`6 MiB`).
pub const DEFAULT_NEW_COMMAND_MAX_BYTES: usize = 6 * 1024 * 1024;
/// Default `Background` sub-limit (commands).
pub const DEFAULT_BACKGROUND_MAX_COMMANDS: usize = 64;
/// Default `Background` sub-limit (`1 MiB`).
pub const DEFAULT_BACKGROUND_MAX_BYTES: usize = 1024 * 1024;
/// Default dedicated `Settlement` reserve (commands).
pub const DEFAULT_SETTLEMENT_RESERVE_COMMANDS: usize = 64;
/// Default dedicated `Settlement` reserve (`2 MiB`).
pub const DEFAULT_SETTLEMENT_RESERVE_BYTES: usize = 2 * 1024 * 1024;
/// Default dedicated `Control` reserve (commands).
pub const DEFAULT_CONTROL_RESERVE_COMMANDS: usize = 16;
/// Default dedicated `Control` reserve (`256 KiB`).
pub const DEFAULT_CONTROL_RESERVE_BYTES: usize = 256 * 1024;
/// Default per-source normal pool caps.
///
/// Kept strictly below every normal class cap (`DeliveryAssign`: `64` / `2 MiB`,
/// `NewCommand`: `192` / `6 MiB`, `Background`: `64` / `1 MiB`) so a single source cannot
/// capture 100% of any normal class budget by count or bytes. Single commands larger than
/// `512 KiB` (up to `max_single_command_bytes`) require an explicit custom [`WriterConfig`].
pub const DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS: usize = 32;
pub const DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES: usize = 512 * 1024;
/// Default per-source `Settlement` reserve caps.
pub const DEFAULT_PER_SOURCE_SETTLEMENT_MAX_COMMANDS: usize = 32;
pub const DEFAULT_PER_SOURCE_SETTLEMENT_MAX_BYTES: usize = 1024 * 1024;
/// Default per-source `Control` reserve caps.
pub const DEFAULT_PER_SOURCE_CONTROL_MAX_COMMANDS: usize = 16;
pub const DEFAULT_PER_SOURCE_CONTROL_MAX_BYTES: usize = 256 * 1024;
/// Default cap on distinct active [`SourceId`] entries tracked simultaneously.
pub const DEFAULT_MAX_SOURCES: usize = 128;
/// Default cap on senders blocked in `reserve_wait`.
///
/// Waiters are split by confirmed [`SourceId`] and pool under this common ceiling: by default at
/// least `8` slots are protected for trusted `Control`/`Settlement` waiters (`4` each), `Normal`
/// waiters are capped at `56` total and `28` per source, and each source is capped at `32` waiters
/// overall, leaving a nonzero reserve for other sources.
pub const DEFAULT_MAX_PENDING_WAITERS: usize = 64;
/// Default raw latency sample ring capacity per [`WorkClass`] (`ADR-0010`).
pub const DEFAULT_METRICS_WINDOW_SAMPLES: usize = 4_096;

/// Deterministic non-`Control` class dispatch cycle guaranteeing bounded turn waits across all
/// classes (`Control` is always checked first).
///
/// Worst-case turn bounds when all classes are saturated (after `Control` empties):
/// - `Settlement`: <= 2 intervening non-`Settlement` dispatches (`<= 1` `NewCommand` turn)
/// - `DeliveryAssign`: <= 4 intervening dispatches
/// - `NewCommand`: <= 4 intervening dispatches
/// - `Background`: <= 4 intervening dispatches
const CLASS_SCHEDULE: [WorkClass; 5] = [
    WorkClass::Settlement,
    WorkClass::DeliveryAssign,
    WorkClass::Settlement,
    WorkClass::NewCommand,
    WorkClass::Background,
];

static NEXT_WRITER_ID: AtomicU64 = AtomicU64::new(1);

/// Priority and pool classification assigned strictly by the trusted core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkClass {
    Control,
    Settlement,
    DeliveryAssign,
    NewCommand,
    Background,
}

impl WorkClass {
    pub const ALL: [Self; WORK_CLASS_COUNT] = [
        Self::Control,
        Self::Settlement,
        Self::DeliveryAssign,
        Self::NewCommand,
        Self::Background,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Settlement => 1,
            Self::DeliveryAssign => 2,
            Self::NewCommand => 3,
            Self::Background => 4,
        }
    }

    /// Returns `true` when this class may still enter its dedicated reserve after
    /// [`AdmissionGate::close_admissions`] has been triggered.
    pub const fn is_allowed_when_gate_closed(self) -> bool {
        matches!(self, Self::Control | Self::Settlement)
    }

    /// Returns `true` when queued items of this class are automatically dropped upon passing their
    /// deadline strictly before execution begins.
    ///
    /// `Control` and `Settlement` are never silently auto-dropped once admitted so stop/revoke
    /// directives and settlement confirmations cannot be lost to writer stalls.
    pub const fn expires_in_queue(self) -> bool {
        matches!(
            self,
            Self::DeliveryAssign | Self::NewCommand | Self::Background
        )
    }

    /// Returns `true` when dropping a [`SubmitHandle`] cancels a still-queued item immediately
    /// (freeing capacity upon client disconnect). `Control` and `Settlement` detach instead so
    /// stop/revoke and settlements complete durably.
    pub const fn cancels_on_handle_drop_while_queued(self) -> bool {
        matches!(
            self,
            Self::DeliveryAssign | Self::NewCommand | Self::Background
        )
    }

    /// Returns `true` if this class requires a trusted core [`SourceId`].
    pub const fn requires_trusted_core(self) -> bool {
        matches!(self, Self::Control | Self::Settlement)
    }

    const fn order_domain(self) -> OrderDomain {
        match self {
            Self::Control => OrderDomain::Control,
            Self::Settlement => OrderDomain::Settlement,
            Self::DeliveryAssign | Self::NewCommand | Self::Background => OrderDomain::Work,
        }
    }

    const fn pool(self) -> PoolKind {
        match self {
            Self::Control => PoolKind::ControlReserve,
            Self::Settlement => PoolKind::SettlementReserve,
            Self::DeliveryAssign | Self::NewCommand | Self::Background => PoolKind::Normal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum OrderDomain {
    Control,
    Settlement,
    Work,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolKind {
    ControlReserve,
    SettlementReserve,
    Normal,
}

impl PoolKind {
    const fn index(self) -> usize {
        match self {
            Self::ControlReserve => 0,
            Self::SettlementReserve => 1,
            Self::Normal => 2,
        }
    }
}

/// Derived waiter quota split under the common `max_pending_waiters` ceiling.
///
/// Small configurations stay usable: `0` disables parking, `1` keeps one shared slot (so existing
/// single-slot callers still work), and `2` reserves one shared slot for trusted critical waiters.
/// From `3` onward at least two slots are protected for `Control`/`Settlement`, split between both
/// trusted pools once the reserve reaches two. Normal waiters can never consume critical reserves,
/// and the per-source Normal cap leaves at least half of the Normal waiter ceiling for other
/// confirmed sources whenever that ceiling is at least two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WaiterPolicy {
    max_total: usize,
    critical_reserve: usize,
    shared_critical_reserve: bool,
    control_reserve: usize,
    settlement_reserve: usize,
    normal_pool_max: usize,
    per_source_normal_max: usize,
    per_source_total_max: usize,
}

impl WaiterPolicy {
    fn for_max_pending(max_total: usize) -> Self {
        if max_total == 0 {
            return Self {
                max_total: 0,
                critical_reserve: 0,
                shared_critical_reserve: false,
                control_reserve: 0,
                settlement_reserve: 0,
                normal_pool_max: 0,
                per_source_normal_max: 0,
                per_source_total_max: 0,
            };
        }
        let critical_reserve = match max_total {
            0 | 1 => 0,
            2 => 1,
            n => (n / 8).max(2),
        };
        let shared_critical_reserve = critical_reserve == 1;
        let (control_reserve, settlement_reserve) = if critical_reserve >= 2 {
            let control = critical_reserve.div_ceil(2);
            (control, critical_reserve - control)
        } else {
            (0, 0)
        };
        let normal_pool_max = max_total.saturating_sub(critical_reserve);
        let per_source_normal_max = if normal_pool_max == 0 {
            0
        } else {
            (normal_pool_max / 2).max(1)
        };
        let per_source_total_max = (max_total / 2).max(1);
        Self {
            max_total,
            critical_reserve,
            shared_critical_reserve,
            control_reserve,
            settlement_reserve,
            normal_pool_max,
            per_source_normal_max,
            per_source_total_max,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SourceKind {
    Peer,
    TrustedCore,
}

/// Authenticated caller identity assigned by the trusted core.
///
/// `Peer` and `TrustedCore` are distinct in `Eq`/`Ord`/`Hash` so an untrusted peer named `"core"`
/// can never collide with or inherit the quota or priority of `SourceId::trusted_core("core")`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId {
    kind: SourceKind,
    id: String,
}

impl SourceId {
    /// Constructs a peer [`SourceId`] (cannot submit `Control` or `Settlement`).
    pub fn peer(raw: impl Into<String>) -> Result<Self, QueueError> {
        let id = validate_writer_id(raw.into())?;
        Ok(Self {
            kind: SourceKind::Peer,
            id,
        })
    }

    /// Constructs a trusted core [`SourceId`] allowed to submit `Control` and `Settlement`.
    ///
    /// Untrusted IPC handlers MUST never call this constructor.
    pub fn trusted_core(raw: impl Into<String>) -> Result<Self, QueueError> {
        let id = validate_writer_id(raw.into())?;
        Ok(Self {
            kind: SourceKind::TrustedCore,
            id,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.id
    }

    pub const fn is_trusted_core(&self) -> bool {
        matches!(self.kind, SourceKind::TrustedCore)
    }
}

impl fmt::Debug for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceId")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .finish()
    }
}

macro_rules! define_validated_key {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(raw: impl Into<String>) -> Result<Self, QueueError> {
                Ok(Self(validate_writer_id(raw.into())?))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }
    };
}

define_validated_key!(
    OperationKey,
    "Stable client-assigned reconciliation key (redacted only via caller discipline; do not embed secrets)."
);
define_validated_key!(
    OrderingKey,
    "Dependency key enforcing strict FIFO order within one scheduling domain (`Control`, `Settlement`, or `Work`: `DeliveryAssign | NewCommand | Background`)."
);
define_validated_key!(
    CoalesceKey,
    "Coalescing key allowed strictly for recoverable queued `Background` updates."
);

fn validate_writer_id(raw: String) -> Result<String, QueueError> {
    if !is_clean_identifier(&raw, MAX_WRITER_ID_LEN) {
        return Err(QueueError::InvalidIdentifier);
    }
    Ok(raw)
}

/// Coalescing behavior for a queued item. Only recoverable `Background` items may replace pending
/// entries; committed and in-flight work is never evicted or overwritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoalescePolicy {
    None,
    ReplacePending(CoalesceKey),
}

/// Trusted admission envelope describing one work item before copying its payload bytes.
#[derive(Debug, Clone)]
pub struct WorkSpec {
    pub profile_id: ProfileId,
    pub source_id: SourceId,
    pub work_class: WorkClass,
    pub operation_key: OperationKey,
    pub ordering_key: Option<OrderingKey>,
    pub coalesce: CoalescePolicy,
    pub deadline: Option<Instant>,
    pub extra_buffer_bytes: usize,
}

/// Configuration for [`ProfileWriter`] bounds, reserves, and SLA overrun thresholds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterConfig {
    pub normal_max_commands: usize,
    pub normal_max_bytes: usize,
    pub delivery_assign_max_commands: usize,
    pub delivery_assign_max_bytes: usize,
    pub new_command_max_commands: usize,
    pub new_command_max_bytes: usize,
    pub background_max_commands: usize,
    pub background_max_bytes: usize,
    pub settlement_reserve_commands: usize,
    pub settlement_reserve_bytes: usize,
    pub control_reserve_commands: usize,
    pub control_reserve_bytes: usize,
    pub per_source_normal_max_commands: usize,
    pub per_source_normal_max_bytes: usize,
    pub per_source_settlement_max_commands: usize,
    pub per_source_settlement_max_bytes: usize,
    pub per_source_control_max_commands: usize,
    pub per_source_control_max_bytes: usize,
    pub max_single_command_bytes: usize,
    pub max_sources: usize,
    pub max_pending_waiters: usize,
    pub metrics_window_samples: usize,
    /// Per-`WorkClass` wait latency thresholds in nanoseconds (`wait_ns >= threshold` is overrun).
    pub overrun_thresholds_ns: [u64; WORK_CLASS_COUNT],
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            normal_max_commands: DEFAULT_NORMAL_MAX_COMMANDS,
            normal_max_bytes: DEFAULT_NORMAL_MAX_BYTES,
            delivery_assign_max_commands: DEFAULT_DELIVERY_ASSIGN_MAX_COMMANDS,
            delivery_assign_max_bytes: DEFAULT_DELIVERY_ASSIGN_MAX_BYTES,
            new_command_max_commands: DEFAULT_NEW_COMMAND_MAX_COMMANDS,
            new_command_max_bytes: DEFAULT_NEW_COMMAND_MAX_BYTES,
            background_max_commands: DEFAULT_BACKGROUND_MAX_COMMANDS,
            background_max_bytes: DEFAULT_BACKGROUND_MAX_BYTES,
            settlement_reserve_commands: DEFAULT_SETTLEMENT_RESERVE_COMMANDS,
            settlement_reserve_bytes: DEFAULT_SETTLEMENT_RESERVE_BYTES,
            control_reserve_commands: DEFAULT_CONTROL_RESERVE_COMMANDS,
            control_reserve_bytes: DEFAULT_CONTROL_RESERVE_BYTES,
            per_source_normal_max_commands: DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS,
            per_source_normal_max_bytes: DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES,
            per_source_settlement_max_commands: DEFAULT_PER_SOURCE_SETTLEMENT_MAX_COMMANDS,
            per_source_settlement_max_bytes: DEFAULT_PER_SOURCE_SETTLEMENT_MAX_BYTES,
            per_source_control_max_commands: DEFAULT_PER_SOURCE_CONTROL_MAX_COMMANDS,
            per_source_control_max_bytes: DEFAULT_PER_SOURCE_CONTROL_MAX_BYTES,
            max_single_command_bytes: MAX_FRAME_BYTES,
            max_sources: DEFAULT_MAX_SOURCES,
            max_pending_waiters: DEFAULT_MAX_PENDING_WAITERS,
            metrics_window_samples: DEFAULT_METRICS_WINDOW_SAMPLES,
            overrun_thresholds_ns: [
                50_000_000,    // Control: 50 ms (Governor Gate SLA)
                200_000_000,   // Settlement: 200 ms
                500_000_000,   // DeliveryAssign: 500 ms
                500_000_000,   // NewCommand: 500 ms
                2_000_000_000, // Background: 2 000 ms
            ],
        }
    }
}

impl WriterConfig {
    /// Returns the total command capacity across normal pool plus `Settlement` and `Control`
    /// reserves, checked against `usize` overflow.
    pub fn profile_total_max_commands(&self) -> Result<usize, QueueError> {
        self.normal_max_commands
            .checked_add(self.settlement_reserve_commands)
            .and_then(|v| v.checked_add(self.control_reserve_commands))
            .ok_or(QueueError::SizeOverflow)
    }

    /// Returns the maximum accounted byte ceiling across normal pool, `Settlement` and `Control`
    /// reserves, and pending waiter slots, checked against `usize` overflow.
    pub fn profile_total_max_bytes(&self) -> Result<usize, QueueError> {
        let waiter_bytes = self.max_waiter_bytes()?;
        self.normal_max_bytes
            .checked_add(self.settlement_reserve_bytes)
            .and_then(|v| v.checked_add(self.control_reserve_bytes))
            .and_then(|v| v.checked_add(waiter_bytes))
            .ok_or(QueueError::SizeOverflow)
    }

    fn max_waiter_bytes(&self) -> Result<usize, QueueError> {
        self.max_pending_waiters
            .checked_mul(WAITER_SLOT_BYTES)
            .ok_or(QueueError::SizeOverflow)
    }

    fn class_max_commands(&self, class: WorkClass) -> usize {
        match class {
            WorkClass::Control => self.control_reserve_commands,
            WorkClass::Settlement => self.settlement_reserve_commands,
            WorkClass::DeliveryAssign => self.delivery_assign_max_commands,
            WorkClass::NewCommand => self.new_command_max_commands,
            WorkClass::Background => self.background_max_commands,
        }
    }

    fn class_max_bytes(&self, class: WorkClass) -> usize {
        match class {
            WorkClass::Control => self.control_reserve_bytes,
            WorkClass::Settlement => self.settlement_reserve_bytes,
            WorkClass::DeliveryAssign => self.delivery_assign_max_bytes,
            WorkClass::NewCommand => self.new_command_max_bytes,
            WorkClass::Background => self.background_max_bytes,
        }
    }

    fn pool_limits(&self, pool: PoolKind) -> (usize, usize) {
        match pool {
            PoolKind::ControlReserve => (self.control_reserve_commands, self.control_reserve_bytes),
            PoolKind::SettlementReserve => (
                self.settlement_reserve_commands,
                self.settlement_reserve_bytes,
            ),
            PoolKind::Normal => (self.normal_max_commands, self.normal_max_bytes),
        }
    }

    fn per_source_pool_limits(&self, pool: PoolKind) -> (usize, usize) {
        match pool {
            PoolKind::ControlReserve => (
                self.per_source_control_max_commands,
                self.per_source_control_max_bytes,
            ),
            PoolKind::SettlementReserve => (
                self.per_source_settlement_max_commands,
                self.per_source_settlement_max_bytes,
            ),
            PoolKind::Normal => (
                self.per_source_normal_max_commands,
                self.per_source_normal_max_bytes,
            ),
        }
    }

    fn per_source_total_limits(&self) -> Result<(usize, usize), QueueError> {
        let cmds = self
            .per_source_normal_max_commands
            .checked_add(self.per_source_settlement_max_commands)
            .and_then(|v| v.checked_add(self.per_source_control_max_commands))
            .ok_or(QueueError::SizeOverflow)?;
        let bytes = self
            .per_source_normal_max_bytes
            .checked_add(self.per_source_settlement_max_bytes)
            .and_then(|v| v.checked_add(self.per_source_control_max_bytes))
            .ok_or(QueueError::SizeOverflow)?;
        Ok((cmds, bytes))
    }

    /// Validates all queue bounds and ensures no aggregate cap overflows `usize`.
    pub fn validate(&self) -> Result<(), QueueError> {
        let nonzero_checks = [
            self.normal_max_commands,
            self.delivery_assign_max_commands,
            self.new_command_max_commands,
            self.background_max_commands,
            self.settlement_reserve_commands,
            self.control_reserve_commands,
            self.per_source_normal_max_commands,
            self.per_source_settlement_max_commands,
            self.per_source_control_max_commands,
            self.max_sources,
            self.metrics_window_samples,
        ];
        if nonzero_checks.contains(&0) {
            return Err(QueueError::InvalidConfig(
                "command caps, max_sources, and metrics_window_samples must be >= 1",
            ));
        }
        let min_bytes_checks = [
            self.normal_max_bytes,
            self.delivery_assign_max_bytes,
            self.new_command_max_bytes,
            self.background_max_bytes,
            self.settlement_reserve_bytes,
            self.control_reserve_bytes,
            self.per_source_normal_max_bytes,
            self.per_source_settlement_max_bytes,
            self.per_source_control_max_bytes,
        ];
        if min_bytes_checks.iter().any(|&b| b < ENTRY_OVERHEAD_BYTES) {
            return Err(QueueError::InvalidConfig(
                "byte caps must be >= ENTRY_OVERHEAD_BYTES (512)",
            ));
        }
        if self.delivery_assign_max_commands > self.normal_max_commands
            || self.new_command_max_commands > self.normal_max_commands
            || self.background_max_commands > self.normal_max_commands
        {
            return Err(QueueError::InvalidConfig(
                "normal class command caps must not exceed normal_max_commands",
            ));
        }
        if self.delivery_assign_max_bytes > self.normal_max_bytes
            || self.new_command_max_bytes > self.normal_max_bytes
            || self.background_max_bytes > self.normal_max_bytes
        {
            return Err(QueueError::InvalidConfig(
                "normal class byte caps must not exceed normal_max_bytes",
            ));
        }
        if self.per_source_normal_max_commands > self.normal_max_commands
            || self.per_source_normal_max_bytes > self.normal_max_bytes
            || self.per_source_settlement_max_commands > self.settlement_reserve_commands
            || self.per_source_settlement_max_bytes > self.settlement_reserve_bytes
            || self.per_source_control_max_commands > self.control_reserve_commands
            || self.per_source_control_max_bytes > self.control_reserve_bytes
        {
            return Err(QueueError::InvalidConfig(
                "per-source caps must not exceed their pool caps",
            ));
        }
        if self.overrun_thresholds_ns.contains(&0) {
            return Err(QueueError::InvalidConfig(
                "overrun_thresholds_ns entries must be >= 1",
            ));
        }
        let _ = self.profile_total_max_commands()?;
        let _ = self.profile_total_max_bytes()?;
        let _ = self.per_source_total_limits()?;
        Ok(())
    }
}

/// Sanitized errors returned before admission or enqueue (zero DB effects).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    InvalidConfig(&'static str),
    InvalidIdentifier,
    InvalidWorkSpec(&'static str),
    ProfileMismatch,
    UnauthorizedControl,
    UnauthorizedWorkClass,
    AdmissionClosed,
    WriterStopped,
    QueueFull,
    ByteLimitExceeded,
    SourceLimitExceeded,
    CommandTooLarge,
    SizeOverflow,
    DeadlineExpired,
    TooManyWaiters,
    TooManySources,
    WaiterTimedOut,
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid writer config: {msg}"),
            Self::InvalidIdentifier => f.write_str("invalid writer identifier"),
            Self::InvalidWorkSpec(msg) => write!(f, "invalid work specification: {msg}"),
            Self::ProfileMismatch => f.write_str("profile id does not match writer owner"),
            Self::UnauthorizedControl => {
                f.write_str("untrusted source may not assign Control priority")
            }
            Self::UnauthorizedWorkClass => {
                f.write_str("untrusted source may not assign Settlement priority")
            }
            Self::AdmissionClosed => f.write_str("admission gate is closed for new work"),
            Self::WriterStopped => f.write_str("profile writer is stopped or faulted"),
            Self::QueueFull => f.write_str("writer queue command limit reached"),
            Self::ByteLimitExceeded => f.write_str("writer queue byte limit reached"),
            Self::SourceLimitExceeded => f.write_str("per-source writer quota exceeded"),
            Self::CommandTooLarge => f.write_str("command exceeds max_single_command_bytes"),
            Self::SizeOverflow => f.write_str("checked byte or count accounting overflow"),
            Self::DeadlineExpired => f.write_str("command deadline already expired"),
            Self::TooManyWaiters => f.write_str("pending waiter limit reached"),
            Self::TooManySources => f.write_str("active source limit reached"),
            Self::WaiterTimedOut => f.write_str("timed out waiting for admission capacity"),
        }
    }
}

impl std::error::Error for QueueError {}

/// Reason a previously admitted item was cancelled strictly before SQLCipher execution started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    CallerCancelled,
    DeadlineExpired,
    AdmissionClosed,
    PeerDisconnected,
    CoalescedSuperseded,
    WriterShutdown,
}

/// Reason execution outcome could not be confirmed after dispatch or commit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncertaintyReason {
    TimeoutAfterDispatch,
    WaitTimedOutControlStillQueued,
    FailedDuringCommit,
    WriterExitedDuringExecution,
    WriterPanickedDuringExecution,
}

/// Result of an explicit [`SubmitHandle::cancel`] request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelResult {
    CancelledBeforeStart { operation_key: OperationKey },
    AlreadyDispatched,
    AlreadyCompleted,
}

/// Honest terminal outcome for a submitted operation.
///
/// Only [`Self::Committed`] confirms durability in SQLCipher. Any [`Self::UncertainOutcome`]
/// requires reconciling by the original [`OperationKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome<T> {
    RejectedPreAdmission(QueueError),
    CancelledBeforeStart {
        operation_key: OperationKey,
        reason: CancelReason,
    },
    Committed {
        operation_key: OperationKey,
        value: T,
    },
    RolledBackBeforeCommit {
        operation_key: OperationKey,
        error: StorageError,
    },
    UncertainOutcome {
        operation_key: OperationKey,
        reason: UncertaintyReason,
    },
}

/// Observable durability state of [`AdmissionGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatePhase {
    Open,
    ClosedPendingPersist,
    ClosedPersisted,
    ClosedPersistFailed,
}

/// Lock-free-compatible snapshot of [`AdmissionGate`] state without waiting on SQLCipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionGateSnapshot {
    pub phase: GatePhase,
    pub is_open: bool,
    pub stop_epoch: u64,
    pub persisted_stop_epoch: u64,
    pub stop_requests: u64,
    pub durably_persisted: bool,
    pub already_closed: bool,
    pub already_persisted: bool,
}

struct GateDetail {
    phase: GatePhase,
    stop_epoch: u64,
    persisted_stop_epoch: u64,
    failed_stop_epoch: Option<u64>,
    stop_requests: u64,
}

/// Independent fast-path gate closing new admissions (`NewCommand`, `DeliveryAssign`, `Background`)
/// without waiting for the SQLCipher writer thread.
///
/// Closing the gate never reports `durably_persisted == true`; only a successful SQLCipher
/// `COMMIT` of a `Control` command returning `control_stop_epoch() == Some(epoch)` advances
/// `persisted_stop_epoch`.
#[derive(Clone)]
pub struct AdmissionGate {
    inner: Arc<AdmissionGateInner>,
}

struct AdmissionGateInner {
    open: AtomicBool,
    detail: Mutex<GateDetail>,
    waiter_cvs: Mutex<Vec<Weak<Condvar>>>,
}

impl Default for AdmissionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AdmissionGate {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(AdmissionGateInner {
                open: AtomicBool::new(true),
                detail: Mutex::new(GateDetail {
                    phase: GatePhase::Open,
                    stop_epoch: 0,
                    persisted_stop_epoch: 0,
                    failed_stop_epoch: None,
                    stop_requests: 0,
                }),
                waiter_cvs: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Creates a closed gate initialized from a durably persisted stop epoch so callers restore
    /// fail-closed admission state before spawning [`ProfileWriter`] or admitting any work.
    pub fn closed_persisted(persisted_stop_epoch: u64) -> Result<Self, QueueError> {
        if persisted_stop_epoch == 0 {
            return Err(QueueError::InvalidWorkSpec(
                "persisted stop epoch must be >= 1",
            ));
        }
        Ok(Self {
            inner: Arc::new(AdmissionGateInner {
                open: AtomicBool::new(false),
                detail: Mutex::new(GateDetail {
                    phase: GatePhase::ClosedPersisted,
                    stop_epoch: persisted_stop_epoch,
                    persisted_stop_epoch,
                    failed_stop_epoch: None,
                    stop_requests: 0,
                }),
                waiter_cvs: Mutex::new(Vec::new()),
            }),
        })
    }

    fn register_waiter_cv(&self, cv: &Arc<Condvar>) {
        let mut cvs = self
            .inner
            .waiter_cvs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cvs.retain(|weak| weak.strong_count() > 0);
        cvs.push(Arc::downgrade(cv));
    }

    fn notify_waiter_cvs(&self) {
        let to_notify: Vec<Arc<Condvar>> = {
            let mut cvs = self
                .inner
                .waiter_cvs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut live = Vec::with_capacity(cvs.len());
            cvs.retain(|weak| match weak.upgrade() {
                Some(arc) => {
                    live.push(arc);
                    true
                }
                None => false,
            });
            live
        };
        for cv in to_notify {
            cv.notify_all();
        }
    }

    /// Lock-free check indicating whether new non-reserve admissions are currently open.
    #[inline]
    pub fn is_open(&self) -> bool {
        self.inner.open.load(Ordering::SeqCst)
    }

    /// Immediately closes new admissions without waiting for the writer thread or SQLCipher.
    ///
    /// Repeated calls while already closed are idempotent and monotonic (never re-open and never
    /// claim durable persistence before `COMMIT`).
    pub fn close_admissions(&self) -> AdmissionGateSnapshot {
        // Flip the atomic flag strictly first so concurrent admissions stop instantaneously.
        self.inner.open.store(false, Ordering::SeqCst);
        let mut detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.open.store(false, Ordering::SeqCst);

        let already_closed = detail.phase != GatePhase::Open;
        let already_persisted = detail.phase == GatePhase::ClosedPersisted
            && detail.persisted_stop_epoch >= detail.stop_epoch
            && detail.stop_epoch > 0;
        if !already_closed {
            detail.stop_epoch = detail.stop_epoch.saturating_add(1);
            detail.phase = GatePhase::ClosedPendingPersist;
            detail.failed_stop_epoch = None;
        }
        detail.stop_requests = detail.stop_requests.saturating_add(1);
        let snap = snapshot_from_detail(&detail, false, already_closed, already_persisted);
        drop(detail);
        self.notify_waiter_cvs();
        snap
    }

    fn try_ensure_closed_for_epoch(&self, epoch: u64) -> Result<AdmissionGateSnapshot, QueueError> {
        let mut detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        if epoch == 0 {
            return Err(QueueError::InvalidWorkSpec(
                "control_stop_epoch requires Control and epoch >= 1",
            ));
        }
        if epoch <= detail.persisted_stop_epoch || epoch < detail.stop_epoch {
            return Err(QueueError::InvalidWorkSpec(
                "stale control_stop_epoch has already been persisted or superseded",
            ));
        }
        self.inner.open.store(false, Ordering::SeqCst);
        let already_closed = detail.phase != GatePhase::Open;
        if epoch > detail.stop_epoch {
            detail.stop_epoch = epoch;
        }
        detail.phase = GatePhase::ClosedPendingPersist;
        detail.failed_stop_epoch = None;
        let snap = snapshot_from_detail(&detail, false, already_closed, false);
        drop(detail);
        self.notify_waiter_cvs();
        Ok(snap)
    }

    /// Returns `true` when `epoch` is zero or has already been covered by a durably persisted stop
    /// epoch and must not execute against storage.
    pub(crate) fn is_stop_epoch_stale(&self, epoch: u64) -> bool {
        let detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        epoch == 0 || epoch <= detail.persisted_stop_epoch
    }

    /// Marks `epoch` as durably persisted strictly after SQLCipher `COMMIT` succeeded.
    pub(crate) fn mark_stop_persisted(&self, epoch: u64) {
        let mut detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        if detail.phase == GatePhase::Open || epoch == 0 {
            return;
        }
        if epoch > detail.persisted_stop_epoch {
            detail.persisted_stop_epoch = epoch;
        }
        if detail.failed_stop_epoch.is_some_and(|f| epoch >= f) {
            detail.failed_stop_epoch = None;
        }
        if detail.persisted_stop_epoch >= detail.stop_epoch {
            detail.phase = GatePhase::ClosedPersisted;
        }
    }

    /// Marks durable persistence of `epoch` as failed while keeping admissions closed.
    pub(crate) fn mark_stop_persist_failed(&self, epoch: u64) {
        let mut detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        if detail.persisted_stop_epoch < epoch && epoch >= detail.stop_epoch {
            self.inner.open.store(false, Ordering::SeqCst);
            detail.failed_stop_epoch = Some(
                detail
                    .failed_stop_epoch
                    .map_or(epoch, |prev| prev.max(epoch)),
            );
            detail.phase = GatePhase::ClosedPersistFailed;
        }
    }

    /// Re-opens admissions only for a trusted core recovery caller when the expected stop epoch
    /// has already been durably persisted in SQLCipher (prevents stale ABA reopen).
    pub fn reopen_if_persisted(
        &self,
        source_id: &SourceId,
        expected_stop_epoch: u64,
    ) -> Result<AdmissionGateSnapshot, QueueError> {
        if !source_id.is_trusted_core() {
            return Err(QueueError::UnauthorizedControl);
        }
        let mut detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        if detail.phase != GatePhase::ClosedPersisted
            || detail.stop_epoch != expected_stop_epoch
            || detail.persisted_stop_epoch < detail.stop_epoch
        {
            return Err(QueueError::InvalidWorkSpec(
                "cannot reopen gate before expected stop epoch is durably persisted",
            ));
        }
        detail.phase = GatePhase::Open;
        detail.failed_stop_epoch = None;
        self.inner.open.store(true, Ordering::SeqCst);
        Ok(snapshot_from_detail(&detail, true, false, false))
    }

    pub fn snapshot(&self) -> AdmissionGateSnapshot {
        let detail = self.inner.detail.lock().unwrap_or_else(|e| e.into_inner());
        let is_open = self.inner.open.load(Ordering::SeqCst) && detail.phase == GatePhase::Open;
        snapshot_from_detail(&detail, is_open, !is_open, false)
    }
}

fn snapshot_from_detail(
    detail: &GateDetail,
    is_open: bool,
    already_closed: bool,
    already_persisted: bool,
) -> AdmissionGateSnapshot {
    let durably_persisted = detail.stop_epoch > 0
        && detail.persisted_stop_epoch >= detail.stop_epoch
        && detail.failed_stop_epoch.is_none()
        && matches!(detail.phase, GatePhase::ClosedPersisted | GatePhase::Open);
    AdmissionGateSnapshot {
        phase: detail.phase,
        is_open,
        stop_epoch: detail.stop_epoch,
        persisted_stop_epoch: detail.persisted_stop_epoch,
        stop_requests: detail.stop_requests,
        durably_persisted,
        already_closed,
        already_persisted,
    }
}

/// Sized domain command executed strictly by the trusted [`ProfileTxHandler`].
///
/// Must NOT expose raw SQL strings or arbitrary closures with unaccounted captures.
pub trait WriterCommand: Send + 'static {
    /// Exact payload byte size checked against the caller's [`AdmissionPermit`].
    fn payload_bytes(&self) -> usize;

    /// If `Some(epoch)`, this `Control` command persists a stop/revoke directive for `epoch` and
    /// advances [`AdmissionGate`] to `ClosedPersisted` strictly after SQLCipher `COMMIT`.
    fn control_stop_epoch(&self) -> Option<u64> {
        None
    }

    /// Returns `true` iff this command is a recoverable `Background` update safe to coalesce while
    /// still queued. Committed and in-flight work is never coalesced or evicted.
    fn is_recoverable_background(&self) -> bool {
        false
    }
}

/// Fixed trusted transaction handler bound to one [`ProfileStorage`] inside [`ProfileWriter`].
pub trait ProfileTxHandler: Send + 'static {
    type Command: WriterCommand;
    type Output: Send + 'static;

    /// Runs a single short transaction without external I/O or long non-DB computation.
    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: Self::Command,
    ) -> Result<Self::Output, StorageError>;

    /// Invoked strictly after SQLCipher `COMMIT` succeeded (outside `StorageTx`).
    fn on_committed(&mut self, _key: &OperationKey, _work_class: WorkClass) {}
}

/// Pre-admission rejection counts kept strictly separate from admitted latency metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreAdmissionMetrics {
    pub total_rejected: u64,
    pub queue_full: u64,
    pub byte_limit_exceeded: u64,
    pub source_limit_exceeded: u64,
    pub command_too_large: u64,
    pub size_overflow: u64,
    pub admission_closed: u64,
    pub unauthorized_control: u64,
    pub unauthorized_work_class: u64,
    pub profile_mismatch: u64,
    pub deadline_expired: u64,
    pub too_many_waiters: u64,
    pub too_many_sources: u64,
    pub waiter_timed_out: u64,
    pub writer_stopped: u64,
    pub invalid_work_spec: u64,
}

impl PreAdmissionMetrics {
    fn record(&mut self, err: &QueueError) {
        self.total_rejected = self.total_rejected.saturating_add(1);
        match err {
            QueueError::QueueFull => self.queue_full = self.queue_full.saturating_add(1),
            QueueError::ByteLimitExceeded => {
                self.byte_limit_exceeded = self.byte_limit_exceeded.saturating_add(1);
            }
            QueueError::SourceLimitExceeded => {
                self.source_limit_exceeded = self.source_limit_exceeded.saturating_add(1);
            }
            QueueError::CommandTooLarge => {
                self.command_too_large = self.command_too_large.saturating_add(1);
            }
            QueueError::SizeOverflow => self.size_overflow = self.size_overflow.saturating_add(1),
            QueueError::AdmissionClosed => {
                self.admission_closed = self.admission_closed.saturating_add(1);
            }
            QueueError::UnauthorizedControl => {
                self.unauthorized_control = self.unauthorized_control.saturating_add(1);
            }
            QueueError::UnauthorizedWorkClass => {
                self.unauthorized_work_class = self.unauthorized_work_class.saturating_add(1);
            }
            QueueError::ProfileMismatch => {
                self.profile_mismatch = self.profile_mismatch.saturating_add(1);
            }
            QueueError::DeadlineExpired => {
                self.deadline_expired = self.deadline_expired.saturating_add(1);
            }
            QueueError::TooManyWaiters => {
                self.too_many_waiters = self.too_many_waiters.saturating_add(1);
            }
            QueueError::TooManySources => {
                self.too_many_sources = self.too_many_sources.saturating_add(1);
            }
            QueueError::WriterStopped => {
                self.writer_stopped = self.writer_stopped.saturating_add(1);
            }
            QueueError::InvalidWorkSpec(_)
            | QueueError::InvalidIdentifier
            | QueueError::InvalidConfig(_) => {
                self.invalid_work_spec = self.invalid_work_spec.saturating_add(1);
            }
            QueueError::WaiterTimedOut => {
                self.waiter_timed_out = self.waiter_timed_out.saturating_add(1);
            }
        }
    }
}

/// Metrics snapshot for one [`WorkClass`] (`ADR-0010`: explicit denominators, nearest-rank
/// `ceil(p * N)` percentiles, zero payload bodies or secrets).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClassMetricsSnapshot {
    pub work_class: WorkClass,
    pub depth: usize,
    pub in_flight: usize,
    pub reserved_commands: usize,
    pub bytes: usize,
    pub oldest_wait_ns: u64,
    pub max_gap_ns: u64,
    pub sample_count: usize,
    pub total_wait_observations: u64,
    pub wait_p50_ns: Option<u64>,
    pub wait_p95_ns: Option<u64>,
    pub wait_p99_ns: Option<u64>,
    pub wait_max_ns: Option<u64>,
    pub admitted_total: u64,
    pub completed_committed: u64,
    pub rolled_back_before_commit: u64,
    pub cancelled_before_start: u64,
    pub coalesced_replaced: u64,
    pub uncertain_outcomes: u64,
    pub response_lost: u64,
    pub timeouts: u64,
    pub overruns: u64,
    pub overrun_ratio: Option<f64>,
    pub pre_admission: PreAdmissionMetrics,
}

/// Sanitized point-in-time metrics snapshot across all five [`WorkClass`]es.
///
/// Contains strictly numeric/enum telemetry — never command bodies, keys, or secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueMetricsSnapshot {
    pub profile_total_commands: usize,
    pub profile_total_bytes: usize,
    pub normal_pool_commands: usize,
    pub normal_pool_bytes: usize,
    pub settlement_reserve_commands: usize,
    pub settlement_reserve_bytes: usize,
    pub control_reserve_commands: usize,
    pub control_reserve_bytes: usize,
    pub pending_waiters: usize,
    pub waiter_bytes: usize,
    pub active_sources: usize,
    pub peak_total_commands: usize,
    pub peak_total_bytes: usize,
    pub gate: AdmissionGateSnapshot,
    pub writer_alive: bool,
    pub pre_admission_total: PreAdmissionMetrics,
    pub classes: [ClassMetricsSnapshot; WORK_CLASS_COUNT],
}

impl QueueMetricsSnapshot {
    pub fn class(&self, work_class: WorkClass) -> &ClassMetricsSnapshot {
        &self.classes[work_class.index()]
    }
}

/// Computes exact 1-indexed nearest-rank percentile `ceil(pct * N / 100)` over a sorted slice.
pub(crate) fn nearest_rank_sorted(sorted: &[u64], pct: u8) -> Option<u64> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    let rank = ((n as u128)
        .saturating_mul(u128::from(pct))
        .saturating_add(99))
        / 100;
    let idx = usize::try_from(rank.saturating_sub(1))
        .unwrap_or(n - 1)
        .min(n - 1);
    Some(sorted[idx])
}

fn duration_to_u64_ns(dur: Duration) -> u64 {
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Default)]
struct SourceUsage {
    normal_commands: usize,
    normal_bytes: usize,
    settlement_commands: usize,
    settlement_bytes: usize,
    control_commands: usize,
    control_bytes: usize,
}

impl SourceUsage {
    fn pool_mut(&mut self, pool: PoolKind) -> (&mut usize, &mut usize) {
        match pool {
            PoolKind::ControlReserve => (&mut self.control_commands, &mut self.control_bytes),
            PoolKind::SettlementReserve => {
                (&mut self.settlement_commands, &mut self.settlement_bytes)
            }
            PoolKind::Normal => (&mut self.normal_commands, &mut self.normal_bytes),
        }
    }

    fn pool_counts(&self, pool: PoolKind) -> (usize, usize) {
        match pool {
            PoolKind::ControlReserve => (self.control_commands, self.control_bytes),
            PoolKind::SettlementReserve => (self.settlement_commands, self.settlement_bytes),
            PoolKind::Normal => (self.normal_commands, self.normal_bytes),
        }
    }

    fn total_commands(&self) -> Option<usize> {
        self.normal_commands
            .checked_add(self.settlement_commands)?
            .checked_add(self.control_commands)
    }

    fn total_bytes(&self) -> Option<usize> {
        self.normal_bytes
            .checked_add(self.settlement_bytes)?
            .checked_add(self.control_bytes)
    }

    fn is_empty(&self) -> bool {
        self.normal_commands == 0
            && self.settlement_commands == 0
            && self.control_commands == 0
            && self.normal_bytes == 0
            && self.settlement_bytes == 0
            && self.control_bytes == 0
    }
}

#[derive(Default)]
struct WaiterUsage {
    total: usize,
    per_pool: [usize; 3],
}

impl WaiterUsage {
    fn pool(&self, pool: PoolKind) -> usize {
        self.per_pool[pool.index()]
    }

    fn pool_mut(&mut self, pool: PoolKind) -> &mut usize {
        &mut self.per_pool[pool.index()]
    }

    fn is_empty(&self) -> bool {
        self.total == 0 && self.per_pool.iter().all(|&count| count == 0)
    }
}

struct ClassMetricsState {
    depth: usize,
    in_flight: usize,
    reserved_commands: usize,
    bytes: usize,
    backlog_started_at: Option<Instant>,
    max_gap_ns: u64,
    wait_samples: VecDeque<u64>,
    total_wait_observations: u64,
    wait_max_ns: Option<u64>,
    admitted_total: u64,
    completed_committed: u64,
    rolled_back_before_commit: u64,
    cancelled_before_start: u64,
    coalesced_replaced: u64,
    uncertain_outcomes: u64,
    response_lost: u64,
    timeouts: u64,
    overruns: u64,
    pre_admission: PreAdmissionMetrics,
}

impl ClassMetricsState {
    fn new(window_cap: usize) -> Self {
        Self {
            depth: 0,
            in_flight: 0,
            reserved_commands: 0,
            bytes: 0,
            backlog_started_at: None,
            max_gap_ns: 0,
            wait_samples: VecDeque::with_capacity(window_cap.min(64)),
            total_wait_observations: 0,
            wait_max_ns: None,
            admitted_total: 0,
            completed_committed: 0,
            rolled_back_before_commit: 0,
            cancelled_before_start: 0,
            coalesced_replaced: 0,
            uncertain_outcomes: 0,
            response_lost: 0,
            timeouts: 0,
            overruns: 0,
            pre_admission: PreAdmissionMetrics::default(),
        }
    }

    fn record_wait(&mut self, wait_ns: u64, threshold_ns: u64, window_cap: usize) {
        if self.wait_samples.len() >= window_cap {
            let _ = self.wait_samples.pop_front();
        }
        self.wait_samples.push_back(wait_ns);
        self.total_wait_observations = self.total_wait_observations.saturating_add(1);
        self.wait_max_ns = Some(self.wait_max_ns.map_or(wait_ns, |prev| prev.max(wait_ns)));
        if wait_ns >= threshold_ns {
            self.overruns = self.overruns.saturating_add(1);
        }
    }
}

struct ReplyState<O> {
    outcome: Option<SubmitOutcome<O>>,
    caller_detached: bool,
    detached_by_timeout: bool,
}

struct ReplySlot<O> {
    state: Mutex<ReplyState<O>>,
    ready: Condvar,
}

impl<O> ReplySlot<O> {
    fn new() -> Self {
        Self {
            state: Mutex::new(ReplyState {
                outcome: None,
                caller_detached: false,
                detached_by_timeout: false,
            }),
            ready: Condvar::new(),
        }
    }

    /// Delivers a terminal outcome while respecting lock ordering (`QueueInner -> ReplySlot`).
    /// Returns `(caller_detached, detached_by_timeout)` so caller counters stay exact.
    fn resolve(&self, outcome: SubmitOutcome<O>) -> (bool, bool) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let detached = guard.caller_detached;
        let by_timeout = guard.detached_by_timeout;
        if guard.outcome.is_none() {
            guard.outcome = Some(outcome);
            self.ready.notify_all();
        }
        (detached, by_timeout)
    }

    fn has_outcome(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outcome
            .is_some()
    }
}

struct QueuedEntry<C, O> {
    item_id: u64,
    enqueue_seq: u64,
    admitted_at: Instant,
    spec: WorkSpec,
    command: C,
    stop_epoch: Option<u64>,
    accounted_bytes: usize,
    reply: Arc<ReplySlot<O>>,
}

struct InFlightMeta {
    item_id: u64,
    work_class: WorkClass,
    source_id: SourceId,
    ordering_key: Option<OrderingKey>,
    accounted_bytes: usize,
}

struct QueueInner<C, O> {
    next_item_id: u64,
    next_enqueue_seq: u64,
    schedule_cursor: usize,
    writer_alive: bool,
    shutting_down: bool,
    drain_on_shutdown: bool,
    total_commands: usize,
    total_bytes: usize,
    normal_commands: usize,
    normal_bytes: usize,
    settlement_commands: usize,
    settlement_bytes: usize,
    control_commands: usize,
    control_bytes: usize,
    pending_waiters: usize,
    waiter_bytes: usize,
    waiter_pools: [usize; 3],
    waiter_sources: BTreeMap<SourceId, WaiterUsage>,
    peak_total_commands: usize,
    peak_total_bytes: usize,
    sources: BTreeMap<SourceId, SourceUsage>,
    active_normal_sources: usize,
    source_rings: [VecDeque<SourceId>; WORK_CLASS_COUNT],
    queues: [BTreeMap<SourceId, VecDeque<QueuedEntry<C, O>>>; WORK_CLASS_COUNT],
    order_queues: BTreeMap<(OrderDomain, OrderingKey), VecDeque<u64>>,
    in_flight: Option<InFlightMeta>,
    close_error: Option<StorageError>,
    class_metrics: [ClassMetricsState; WORK_CLASS_COUNT],
    pre_admission_total: PreAdmissionMetrics,
}

impl<C, O> QueueInner<C, O> {
    fn new(cfg: &WriterConfig) -> Self {
        let cap = cfg.metrics_window_samples;
        Self {
            next_item_id: 1,
            next_enqueue_seq: 1,
            schedule_cursor: 0,
            writer_alive: true,
            shutting_down: false,
            drain_on_shutdown: false,
            total_commands: 0,
            total_bytes: 0,
            normal_commands: 0,
            normal_bytes: 0,
            settlement_commands: 0,
            settlement_bytes: 0,
            control_commands: 0,
            control_bytes: 0,
            pending_waiters: 0,
            waiter_bytes: 0,
            waiter_pools: [0; 3],
            waiter_sources: BTreeMap::new(),
            peak_total_commands: 0,
            peak_total_bytes: 0,
            sources: BTreeMap::new(),
            active_normal_sources: 0,
            source_rings: std::array::from_fn(|_| VecDeque::new()),
            queues: std::array::from_fn(|_| BTreeMap::new()),
            order_queues: BTreeMap::new(),
            in_flight: None,
            close_error: None,
            class_metrics: std::array::from_fn(|_| ClassMetricsState::new(cap)),
            pre_admission_total: PreAdmissionMetrics::default(),
        }
    }

    fn pool_mut(&mut self, pool: PoolKind) -> (&mut usize, &mut usize) {
        match pool {
            PoolKind::ControlReserve => (&mut self.control_commands, &mut self.control_bytes),
            PoolKind::SettlementReserve => {
                (&mut self.settlement_commands, &mut self.settlement_bytes)
            }
            PoolKind::Normal => (&mut self.normal_commands, &mut self.normal_bytes),
        }
    }

    fn pool_counts(&self, pool: PoolKind) -> (usize, usize) {
        match pool {
            PoolKind::ControlReserve => (self.control_commands, self.control_bytes),
            PoolKind::SettlementReserve => (self.settlement_commands, self.settlement_bytes),
            PoolKind::Normal => (self.normal_commands, self.normal_bytes),
        }
    }

    fn record_rejection(&mut self, class: WorkClass, err: &QueueError) {
        self.pre_admission_total.record(err);
        self.class_metrics[class.index()].pre_admission.record(err);
    }

    fn try_reserve_accounting(
        &mut self,
        cfg: &WriterConfig,
        gate: &AdmissionGate,
        profile_id: &ProfileId,
        spec: &WorkSpec,
        payload_bytes: usize,
        swept_freed: &mut bool,
    ) -> Result<usize, QueueError> {
        let now = Instant::now();
        if !self.writer_alive || self.shutting_down {
            return Err(QueueError::WriterStopped);
        }
        if &spec.profile_id != profile_id {
            return Err(QueueError::ProfileMismatch);
        }
        if spec.work_class == WorkClass::Control && !spec.source_id.is_trusted_core() {
            return Err(QueueError::UnauthorizedControl);
        }
        if spec.work_class == WorkClass::Settlement && !spec.source_id.is_trusted_core() {
            return Err(QueueError::UnauthorizedWorkClass);
        }
        if matches!(spec.coalesce, CoalescePolicy::ReplacePending(_))
            && spec.work_class != WorkClass::Background
        {
            return Err(QueueError::InvalidWorkSpec(
                "coalescing is allowed strictly for recoverable Background updates",
            ));
        }
        if matches!(spec.coalesce, CoalescePolicy::ReplacePending(_)) && spec.ordering_key.is_some()
        {
            return Err(QueueError::InvalidWorkSpec(
                "coalescing cannot be combined with ordering_key",
            ));
        }
        if !spec.work_class.is_allowed_when_gate_closed() && !gate.is_open() {
            return Err(QueueError::AdmissionClosed);
        }
        if spec.deadline.is_some_and(|d| now >= d) {
            return Err(QueueError::DeadlineExpired);
        }

        let command_bytes = payload_bytes
            .checked_add(spec.extra_buffer_bytes)
            .ok_or(QueueError::SizeOverflow)?;
        let entry_bytes = command_bytes
            .checked_add(ENTRY_OVERHEAD_BYTES)
            .ok_or(QueueError::SizeOverflow)?;
        if command_bytes > cfg.max_single_command_bytes {
            return Err(QueueError::CommandTooLarge);
        }

        match self.try_reserve_capacity(cfg, spec, entry_bytes) {
            Ok(()) => Ok(entry_bytes),
            Err(err)
                if matches!(
                    err,
                    QueueError::QueueFull
                        | QueueError::ByteLimitExceeded
                        | QueueError::SourceLimitExceeded
                        | QueueError::TooManySources
                ) =>
            {
                if self.sweep_expirable_locked(gate, cfg, now) {
                    *swept_freed = true;
                    self.try_reserve_capacity(cfg, spec, entry_bytes)?;
                    Ok(entry_bytes)
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    fn try_reserve_capacity(
        &mut self,
        cfg: &WriterConfig,
        spec: &WorkSpec,
        entry_bytes: usize,
    ) -> Result<(), QueueError> {
        let class = spec.work_class;
        let class_idx = class.index();
        let pool = class.pool();

        let total_max_cmds = cfg.profile_total_max_commands()?;
        let total_max_bytes = cfg.profile_total_max_bytes()?;
        let (pool_max_cmds, pool_max_bytes) = cfg.pool_limits(pool);
        let class_max_cmds = cfg.class_max_commands(class);
        let class_max_bytes = cfg.class_max_bytes(class);
        let (src_pool_max_cmds, src_pool_max_bytes) = cfg.per_source_pool_limits(pool);
        let (src_total_max_cmds, src_total_max_bytes) = cfg.per_source_total_limits()?;

        let next_total_cmds = self
            .total_commands
            .checked_add(1)
            .ok_or(QueueError::SizeOverflow)?;
        let next_total_bytes = self
            .total_bytes
            .checked_add(entry_bytes)
            .ok_or(QueueError::SizeOverflow)?;
        if next_total_cmds > total_max_cmds {
            return Err(QueueError::QueueFull);
        }
        if next_total_bytes > total_max_bytes {
            return Err(QueueError::ByteLimitExceeded);
        }

        let (pool_cmds, pool_bytes) = self.pool_counts(pool);
        let next_pool_cmds = pool_cmds.checked_add(1).ok_or(QueueError::SizeOverflow)?;
        let next_pool_bytes = pool_bytes
            .checked_add(entry_bytes)
            .ok_or(QueueError::SizeOverflow)?;
        if next_pool_cmds > pool_max_cmds {
            return Err(QueueError::QueueFull);
        }
        if next_pool_bytes > pool_max_bytes {
            return Err(QueueError::ByteLimitExceeded);
        }

        let cm = &self.class_metrics[class_idx];
        let class_active_cmds = cm
            .depth
            .checked_add(cm.in_flight)
            .and_then(|v| v.checked_add(cm.reserved_commands))
            .ok_or(QueueError::SizeOverflow)?;
        let next_class_cmds = class_active_cmds
            .checked_add(1)
            .ok_or(QueueError::SizeOverflow)?;
        let next_class_bytes = cm
            .bytes
            .checked_add(entry_bytes)
            .ok_or(QueueError::SizeOverflow)?;
        if next_class_cmds > class_max_cmds {
            return Err(QueueError::QueueFull);
        }
        if next_class_bytes > class_max_bytes {
            return Err(QueueError::ByteLimitExceeded);
        }

        let existing_src = self.sources.get(&spec.source_id);
        let has_normal_usage = existing_src.is_some_and(|usage| usage.normal_commands > 0);
        if pool == PoolKind::Normal
            && !has_normal_usage
            && self.active_normal_sources >= cfg.max_sources
        {
            return Err(QueueError::TooManySources);
        }
        if let Some(usage) = existing_src {
            let (sp_cmds, sp_bytes) = usage.pool_counts(pool);
            let next_sp_cmds = sp_cmds.checked_add(1).ok_or(QueueError::SizeOverflow)?;
            let next_sp_bytes = sp_bytes
                .checked_add(entry_bytes)
                .ok_or(QueueError::SizeOverflow)?;
            let next_st_cmds = usage
                .total_commands()
                .and_then(|v| v.checked_add(1))
                .ok_or(QueueError::SizeOverflow)?;
            let next_st_bytes = usage
                .total_bytes()
                .and_then(|v| v.checked_add(entry_bytes))
                .ok_or(QueueError::SizeOverflow)?;
            if next_sp_cmds > src_pool_max_cmds
                || next_sp_bytes > src_pool_max_bytes
                || next_st_cmds > src_total_max_cmds
                || next_st_bytes > src_total_max_bytes
            {
                return Err(QueueError::SourceLimitExceeded);
            }
        } else if entry_bytes > src_pool_max_bytes || entry_bytes > src_total_max_bytes {
            return Err(QueueError::SourceLimitExceeded);
        }

        // All checks passed: commit reservation atomically.
        self.total_commands = next_total_cmds;
        self.total_bytes = next_total_bytes;
        let (p_cmds_mut, p_bytes_mut) = self.pool_mut(pool);
        *p_cmds_mut = next_pool_cmds;
        *p_bytes_mut = next_pool_bytes;
        let cm_mut = &mut self.class_metrics[class_idx];
        cm_mut.reserved_commands = cm_mut.reserved_commands.saturating_add(1);
        cm_mut.bytes = next_class_bytes;
        let usage = self.sources.entry(spec.source_id.clone()).or_default();
        let (sp_cmds_mut, sp_bytes_mut) = usage.pool_mut(pool);
        let was_zero = *sp_cmds_mut == 0;
        *sp_cmds_mut = sp_cmds_mut.saturating_add(1);
        *sp_bytes_mut = sp_bytes_mut.saturating_add(entry_bytes);
        if pool == PoolKind::Normal && was_zero {
            self.active_normal_sources = self.active_normal_sources.saturating_add(1);
        }

        self.peak_total_commands = self.peak_total_commands.max(self.total_commands);
        self.peak_total_bytes = self.peak_total_bytes.max(self.total_bytes);
        Ok(())
    }

    fn release_charge(&mut self, class: WorkClass, source_id: &SourceId, bytes: usize) {
        let pool = class.pool();
        self.total_commands = self.total_commands.saturating_sub(1);
        self.total_bytes = self.total_bytes.saturating_sub(bytes);
        let (p_cmds, p_bytes) = self.pool_mut(pool);
        *p_cmds = p_cmds.saturating_sub(1);
        *p_bytes = p_bytes.saturating_sub(bytes);
        let cm = &mut self.class_metrics[class.index()];
        cm.bytes = cm.bytes.saturating_sub(bytes);
        if let Some(usage) = self.sources.get_mut(source_id) {
            let (sp_cmds, sp_bytes) = usage.pool_mut(pool);
            let dropped_last_normal = pool == PoolKind::Normal && *sp_cmds == 1;
            *sp_cmds = sp_cmds.saturating_sub(1);
            *sp_bytes = sp_bytes.saturating_sub(bytes);
            if usage.is_empty() {
                self.sources.remove(source_id);
            }
            if dropped_last_normal {
                self.active_normal_sources = self.active_normal_sources.saturating_sub(1);
            }
        }
    }

    fn release_reserved_bytes_only(
        &mut self,
        class: WorkClass,
        source_id: &SourceId,
        slack: usize,
    ) {
        if slack == 0 {
            return;
        }
        let pool = class.pool();
        self.total_bytes = self.total_bytes.saturating_sub(slack);
        let (_, p_bytes) = self.pool_mut(pool);
        *p_bytes = p_bytes.saturating_sub(slack);
        let cm = &mut self.class_metrics[class.index()];
        cm.bytes = cm.bytes.saturating_sub(slack);
        if let Some(usage) = self.sources.get_mut(source_id) {
            let (_, sp_bytes) = usage.pool_mut(pool);
            *sp_bytes = sp_bytes.saturating_sub(slack);
        }
    }

    fn try_park_waiter(
        &mut self,
        cfg: &WriterConfig,
        source_id: &SourceId,
        pool: PoolKind,
    ) -> Result<(), QueueError> {
        let policy = WaiterPolicy::for_max_pending(cfg.max_pending_waiters);
        let next_waiters = self
            .pending_waiters
            .checked_add(1)
            .ok_or(QueueError::SizeOverflow)?;
        if next_waiters > policy.max_total {
            return Err(QueueError::TooManyWaiters);
        }

        let usage = self.waiter_sources.get(source_id);
        let src_total = usage.map_or(0, |u| u.total);
        let src_pool = usage.map_or(0, |u| u.pool(pool));
        if src_total >= policy.per_source_total_max {
            return Err(QueueError::TooManyWaiters);
        }
        if pool == PoolKind::Normal && src_pool >= policy.per_source_normal_max {
            return Err(QueueError::TooManyWaiters);
        }
        let next_src_total = src_total.checked_add(1).ok_or(QueueError::SizeOverflow)?;
        let next_src_pool = src_pool.checked_add(1).ok_or(QueueError::SizeOverflow)?;

        let normal_in_use = self.waiter_pools[PoolKind::Normal.index()];
        let control_in_use = self.waiter_pools[PoolKind::ControlReserve.index()];
        let settlement_in_use = self.waiter_pools[PoolKind::SettlementReserve.index()];
        if pool == PoolKind::Normal && normal_in_use >= policy.normal_pool_max {
            return Err(QueueError::TooManyWaiters);
        }
        let next_pool_count = self.waiter_pools[pool.index()]
            .checked_add(1)
            .ok_or(QueueError::SizeOverflow)?;

        let critical_split_active = !policy.shared_critical_reserve && policy.critical_reserve > 0;
        let unmet_other_critical = if !critical_split_active {
            0
        } else {
            let unmet_control = if pool == PoolKind::ControlReserve {
                0
            } else {
                policy.control_reserve.saturating_sub(control_in_use)
            };
            let unmet_settlement = if pool == PoolKind::SettlementReserve {
                0
            } else {
                policy.settlement_reserve.saturating_sub(settlement_in_use)
            };
            unmet_control
                .checked_add(unmet_settlement)
                .ok_or(QueueError::SizeOverflow)?
        };
        let available_for_new = policy
            .max_total
            .checked_sub(unmet_other_critical)
            .ok_or(QueueError::TooManyWaiters)?;
        if next_waiters > available_for_new {
            return Err(QueueError::TooManyWaiters);
        }

        let max_waiter_bytes = cfg.max_waiter_bytes()?;
        let total_max_bytes = cfg.profile_total_max_bytes()?;
        let next_waiter_bytes = self
            .waiter_bytes
            .checked_add(WAITER_SLOT_BYTES)
            .ok_or(QueueError::SizeOverflow)?;
        if next_waiter_bytes > max_waiter_bytes {
            return Err(QueueError::SizeOverflow);
        }
        let next_total_bytes = self
            .total_bytes
            .checked_add(WAITER_SLOT_BYTES)
            .ok_or(QueueError::SizeOverflow)?;
        if next_total_bytes > total_max_bytes {
            return Err(QueueError::ByteLimitExceeded);
        }
        let next_peak_total_bytes = self.peak_total_bytes.max(next_total_bytes);

        // All checks passed: commit the waiter charge atomically.
        self.pending_waiters = next_waiters;
        self.waiter_bytes = next_waiter_bytes;
        self.total_bytes = next_total_bytes;
        self.peak_total_bytes = next_peak_total_bytes;
        self.waiter_pools[pool.index()] = next_pool_count;
        let usage = self.waiter_sources.entry(source_id.clone()).or_default();
        usage.total = next_src_total;
        *usage.pool_mut(pool) = next_src_pool;
        Ok(())
    }

    fn release_waiter_locked(&mut self, source_id: &SourceId, pool: PoolKind) {
        self.pending_waiters = self.pending_waiters.saturating_sub(1);
        self.waiter_bytes = self.waiter_bytes.saturating_sub(WAITER_SLOT_BYTES);
        self.total_bytes = self.total_bytes.saturating_sub(WAITER_SLOT_BYTES);
        self.waiter_pools[pool.index()] = self.waiter_pools[pool.index()].saturating_sub(1);
        let remove_empty = if let Some(usage) = self.waiter_sources.get_mut(source_id) {
            usage.total = usage.total.saturating_sub(1);
            let pool_count = usage.pool_mut(pool);
            *pool_count = pool_count.saturating_sub(1);
            usage.is_empty()
        } else {
            false
        };
        if remove_empty {
            self.waiter_sources.remove(source_id);
        }
    }

    fn register_order_seq(&mut self, domain: OrderDomain, key: &OrderingKey, seq: u64) {
        self.order_queues
            .entry((domain, key.clone()))
            .or_default()
            .push_back(seq);
    }

    fn remove_order_seq(&mut self, domain: OrderDomain, key: &OrderingKey, seq: u64) {
        let map_key = (domain, key.clone());
        let mut remove_map_entry = false;
        if let Some(seqs) = self.order_queues.get_mut(&map_key) {
            if let Some(pos) = seqs.iter().position(|&s| s == seq) {
                seqs.remove(pos);
            }
            remove_map_entry = seqs.is_empty();
        }
        if remove_map_entry {
            self.order_queues.remove(&map_key);
        }
    }

    fn is_order_ready(&self, entry: &QueuedEntry<C, O>) -> bool {
        match &entry.spec.ordering_key {
            None => true,
            Some(key) => self
                .order_queues
                .get(&(entry.spec.work_class.order_domain(), key.clone()))
                .and_then(|q| q.front().copied())
                .is_none_or(|front| front == entry.enqueue_seq),
        }
    }

    fn remove_from_ring_if_empty(&mut self, class_idx: usize, source_id: &SourceId) {
        let empty = self.queues[class_idx]
            .get(source_id)
            .is_none_or(VecDeque::is_empty);
        if empty {
            self.queues[class_idx].remove(source_id);
            if let Some(pos) = self.source_rings[class_idx]
                .iter()
                .position(|s| s == source_id)
            {
                self.source_rings[class_idx].remove(pos);
            }
        }
    }

    fn coalesce_pending_background(
        &mut self,
        source_id: &SourceId,
        key: &CoalesceKey,
    ) -> Option<QueuedEntry<C, O>> {
        let bg_idx = WorkClass::Background.index();
        let deque = self.queues[bg_idx].get_mut(source_id)?;
        let pos = deque.iter().position(
            |entry| matches!(&entry.spec.coalesce, CoalescePolicy::ReplacePending(k) if k == key),
        )?;
        let removed = deque.remove(pos)?;
        self.remove_from_ring_if_empty(bg_idx, source_id);
        if let Some(ord_key) = &removed.spec.ordering_key {
            self.remove_order_seq(OrderDomain::Work, ord_key, removed.enqueue_seq);
        }
        let cm = &mut self.class_metrics[bg_idx];
        cm.depth = cm.depth.saturating_sub(1);
        cm.coalesced_replaced = cm.coalesced_replaced.saturating_add(1);
        // Preserve `backlog_started_at`: `submit_reserved` immediately enqueues the replacement.
        self.release_charge(WorkClass::Background, source_id, removed.accounted_bytes);
        Some(removed)
    }

    fn sweep_expirable_locked(
        &mut self,
        gate: &AdmissionGate,
        cfg: &WriterConfig,
        now: Instant,
    ) -> bool {
        let before_total = self.total_commands;
        let gate_open = gate.is_open();
        let mut to_resolve: Vec<(Arc<ReplySlot<O>>, SubmitOutcome<O>)> = Vec::new();
        for class in [
            WorkClass::DeliveryAssign,
            WorkClass::NewCommand,
            WorkClass::Background,
        ] {
            let class_idx = class.index();
            let source_keys: Vec<SourceId> = self.queues[class_idx].keys().cloned().collect();
            for src in source_keys {
                let mut removed_entries = Vec::new();
                if let Some(deque) = self.queues[class_idx].get_mut(&src) {
                    let mut idx = 0;
                    while idx < deque.len() {
                        let reason = if !gate_open {
                            Some(CancelReason::AdmissionClosed)
                        } else if deque[idx].spec.deadline.is_some_and(|d| now >= d) {
                            Some(CancelReason::DeadlineExpired)
                        } else {
                            None
                        };
                        if let Some(cancel_reason) = reason {
                            if let Some(entry) = deque.remove(idx) {
                                removed_entries.push((entry, cancel_reason));
                            }
                        } else {
                            idx += 1;
                        }
                    }
                }
                for (entry, cancel_reason) in removed_entries {
                    if let Some(ord_key) = &entry.spec.ordering_key {
                        self.remove_order_seq(class.order_domain(), ord_key, entry.enqueue_seq);
                    }
                    let cm = &mut self.class_metrics[class_idx];
                    cm.depth = cm.depth.saturating_sub(1);
                    cm.cancelled_before_start = cm.cancelled_before_start.saturating_add(1);
                    if cancel_reason == CancelReason::DeadlineExpired {
                        let wait_ns =
                            duration_to_u64_ns(now.saturating_duration_since(entry.admitted_at));
                        cm.record_wait(
                            wait_ns,
                            cfg.overrun_thresholds_ns[class_idx],
                            cfg.metrics_window_samples,
                        );
                        cm.timeouts = cm.timeouts.saturating_add(1);
                    }
                    if cm.depth == 0 {
                        cm.backlog_started_at = None;
                    }
                    self.release_charge(class, &entry.spec.source_id, entry.accounted_bytes);
                    to_resolve.push((
                        entry.reply,
                        SubmitOutcome::CancelledBeforeStart {
                            operation_key: entry.spec.operation_key,
                            reason: cancel_reason,
                        },
                    ));
                }
                self.remove_from_ring_if_empty(class_idx, &src);
            }
        }
        for (reply, outcome) in to_resolve {
            let _ = reply.resolve(outcome);
        }
        self.total_commands < before_total
    }

    fn cancel_queued_by_id(
        &mut self,
        class: WorkClass,
        source_id: &SourceId,
        item_id: u64,
        reason: CancelReason,
        cfg: &WriterConfig,
        now: Instant,
    ) -> Option<QueuedEntry<C, O>> {
        let class_idx = class.index();
        let deque = self.queues[class_idx].get_mut(source_id)?;
        let pos = deque.iter().position(|entry| entry.item_id == item_id)?;
        let entry = deque.remove(pos)?;
        self.remove_from_ring_if_empty(class_idx, source_id);
        if let Some(ord_key) = &entry.spec.ordering_key {
            self.remove_order_seq(class.order_domain(), ord_key, entry.enqueue_seq);
        }
        let cm = &mut self.class_metrics[class_idx];
        cm.depth = cm.depth.saturating_sub(1);
        cm.cancelled_before_start = cm.cancelled_before_start.saturating_add(1);
        if reason == CancelReason::DeadlineExpired {
            let wait_ns = duration_to_u64_ns(now.saturating_duration_since(entry.admitted_at));
            cm.record_wait(
                wait_ns,
                cfg.overrun_thresholds_ns[class_idx],
                cfg.metrics_window_samples,
            );
            cm.timeouts = cm.timeouts.saturating_add(1);
        }
        if cm.depth == 0 {
            cm.backlog_started_at = None;
        }
        self.release_charge(class, source_id, entry.accounted_bytes);
        Some(entry)
    }

    fn cancel_all_queued(&mut self, reason: CancelReason) -> bool {
        let mut drained = Vec::new();
        for class in WorkClass::ALL {
            let class_idx = class.index();
            let queues = std::mem::take(&mut self.queues[class_idx]);
            self.source_rings[class_idx].clear();
            for (_src, deque) in queues {
                for entry in deque {
                    drained.push(entry);
                }
            }
        }
        let had_any = !drained.is_empty();
        for entry in drained {
            let class = entry.spec.work_class;
            if let Some(ord_key) = &entry.spec.ordering_key {
                self.remove_order_seq(class.order_domain(), ord_key, entry.enqueue_seq);
            }
            let cm = &mut self.class_metrics[class.index()];
            cm.depth = cm.depth.saturating_sub(1);
            cm.cancelled_before_start = cm.cancelled_before_start.saturating_add(1);
            if cm.depth == 0 {
                cm.backlog_started_at = None;
            }
            self.release_charge(class, &entry.spec.source_id, entry.accounted_bytes);
            let _ = entry.reply.resolve(SubmitOutcome::CancelledBeforeStart {
                operation_key: entry.spec.operation_key,
                reason,
            });
        }
        had_any
    }

    fn try_pop_ready_in_class(&mut self, class: WorkClass) -> Option<QueuedEntry<C, O>> {
        let class_idx = class.index();
        let ring_len = self.source_rings[class_idx].len();
        let mut chosen_pos = None;
        for pos in 0..ring_len {
            let src = &self.source_rings[class_idx][pos];
            if let Some(front) = self.queues[class_idx].get(src).and_then(VecDeque::front) {
                if self.is_order_ready(front) {
                    chosen_pos = Some(pos);
                    break;
                }
            }
        }
        let pos = chosen_pos?;
        let src = self.source_rings[class_idx].remove(pos)?;
        let entry = self.queues[class_idx].get_mut(&src)?.pop_front()?;
        let still_has_items = self.queues[class_idx]
            .get(&src)
            .is_some_and(|d| !d.is_empty());
        if still_has_items {
            self.source_rings[class_idx].push_back(src);
        } else {
            self.queues[class_idx].remove(&src);
        }
        Some(entry)
    }

    fn pick_next_ready(
        &mut self,
        gate: &AdmissionGate,
        cfg: &WriterConfig,
        now: Instant,
    ) -> (Option<QueuedEntry<C, O>>, bool) {
        let freed_space = self.sweep_expirable_locked(gate, cfg, now);

        let picked = if let Some(entry) = self.try_pop_ready_in_class(WorkClass::Control) {
            Some(entry)
        } else {
            let mut found = None;
            for offset in 0..CLASS_SCHEDULE.len() {
                let slot = (self.schedule_cursor + offset) % CLASS_SCHEDULE.len();
                let class = CLASS_SCHEDULE[slot];
                if let Some(entry) = self.try_pop_ready_in_class(class) {
                    self.schedule_cursor = (slot + 1) % CLASS_SCHEDULE.len();
                    found = Some(entry);
                    break;
                }
            }
            found
        };

        if let Some(ref entry) = picked {
            let class = entry.spec.work_class;
            let class_idx = class.index();
            let wait_ns = duration_to_u64_ns(now.saturating_duration_since(entry.admitted_at));
            let cm = &mut self.class_metrics[class_idx];
            cm.depth = cm.depth.saturating_sub(1);
            cm.in_flight = cm.in_flight.saturating_add(1);
            if let Some(started) = cm.backlog_started_at {
                let gap_ns = duration_to_u64_ns(now.saturating_duration_since(started));
                cm.max_gap_ns = cm.max_gap_ns.max(gap_ns);
            }
            cm.backlog_started_at = if cm.depth == 0 { None } else { Some(now) };
            cm.record_wait(
                wait_ns,
                cfg.overrun_thresholds_ns[class_idx],
                cfg.metrics_window_samples,
            );
        }

        (picked, freed_space)
    }

    /// Oldest queued wait is derived from the minimum `admitted_at` across all queued entries,
    /// not only `deque.front()`: coalesced `Background` replacements are appended at the back
    /// while inheriting the superseded entry's older `admitted_at`.
    fn oldest_wait_ns_for_class(&self, class_idx: usize, now: Instant) -> u64 {
        let mut oldest = 0u64;
        for deque in self.queues[class_idx].values() {
            for entry in deque {
                oldest = oldest.max(duration_to_u64_ns(
                    now.saturating_duration_since(entry.admitted_at),
                ));
            }
        }
        oldest
    }

    fn build_metrics(&self, gate: &AdmissionGate) -> QueueMetricsSnapshot {
        let now = Instant::now();
        let classes = std::array::from_fn(|idx| {
            let cm = &self.class_metrics[idx];
            let mut sorted: Vec<u64> = cm.wait_samples.iter().copied().collect();
            sorted.sort_unstable();
            let active_gap = cm
                .backlog_started_at
                .map_or(0, |t| duration_to_u64_ns(now.saturating_duration_since(t)));
            let overrun_ratio = if cm.total_wait_observations == 0 {
                None
            } else {
                Some(cm.overruns as f64 / cm.total_wait_observations as f64)
            };
            ClassMetricsSnapshot {
                work_class: WorkClass::ALL[idx],
                depth: cm.depth,
                in_flight: cm.in_flight,
                reserved_commands: cm.reserved_commands,
                bytes: cm.bytes,
                oldest_wait_ns: self.oldest_wait_ns_for_class(idx, now),
                max_gap_ns: cm.max_gap_ns.max(active_gap),
                sample_count: sorted.len(),
                total_wait_observations: cm.total_wait_observations,
                wait_p50_ns: nearest_rank_sorted(&sorted, 50),
                wait_p95_ns: nearest_rank_sorted(&sorted, 95),
                wait_p99_ns: nearest_rank_sorted(&sorted, 99),
                wait_max_ns: cm.wait_max_ns,
                admitted_total: cm.admitted_total,
                completed_committed: cm.completed_committed,
                rolled_back_before_commit: cm.rolled_back_before_commit,
                cancelled_before_start: cm.cancelled_before_start,
                coalesced_replaced: cm.coalesced_replaced,
                uncertain_outcomes: cm.uncertain_outcomes,
                response_lost: cm.response_lost,
                timeouts: cm.timeouts,
                overruns: cm.overruns,
                overrun_ratio,
                pre_admission: cm.pre_admission,
            }
        });

        QueueMetricsSnapshot {
            profile_total_commands: self.total_commands,
            profile_total_bytes: self.total_bytes,
            normal_pool_commands: self.normal_commands,
            normal_pool_bytes: self.normal_bytes,
            settlement_reserve_commands: self.settlement_commands,
            settlement_reserve_bytes: self.settlement_bytes,
            control_reserve_commands: self.control_commands,
            control_reserve_bytes: self.control_bytes,
            pending_waiters: self.pending_waiters,
            waiter_bytes: self.waiter_bytes,
            active_sources: self.sources.len(),
            peak_total_commands: self.peak_total_commands,
            peak_total_bytes: self.peak_total_bytes,
            gate: gate.snapshot(),
            writer_alive: self.writer_alive,
            pre_admission_total: self.pre_admission_total,
            classes,
        }
    }
}

struct WriterShared<C, O> {
    writer_id: u64,
    profile_id: ProfileId,
    config: WriterConfig,
    gate: AdmissionGate,
    inner: Mutex<QueueInner<C, O>>,
    writer_cv: Condvar,
    reserve_cv: Arc<Condvar>,
}

impl<C, O> WriterShared<C, O> {
    fn release_permit_locked(
        &self,
        inner: &mut QueueInner<C, O>,
        class: WorkClass,
        src: &SourceId,
        bytes: usize,
    ) {
        let cm = &mut inner.class_metrics[class.index()];
        cm.reserved_commands = cm.reserved_commands.saturating_sub(1);
        inner.release_charge(class, src, bytes);
    }

    fn reject_reserved_locked(
        &self,
        inner: &mut QueueInner<C, O>,
        permit: &mut AdmissionPermit<C, O>,
        spec: &WorkSpec,
        err: QueueError,
    ) -> QueueError {
        permit.armed = false;
        self.release_permit_locked(
            inner,
            spec.work_class,
            &spec.source_id,
            permit.reserved_bytes,
        );
        inner.record_rejection(spec.work_class, &err);
        self.reserve_cv.notify_all();
        err
    }

    fn release_waiter_locked(
        &self,
        inner: &mut QueueInner<C, O>,
        source_id: &SourceId,
        pool: PoolKind,
    ) {
        inner.release_waiter_locked(source_id, pool);
        self.reserve_cv.notify_all();
    }

    fn release_waiter(&self, source_id: &SourceId, pool: PoolKind) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.release_waiter_locked(&mut inner, source_id, pool);
    }
}

struct WaiterGuard<'a, C, O> {
    shared: &'a WriterShared<C, O>,
    source_id: SourceId,
    pool: PoolKind,
    armed: bool,
}

impl<C, O> Drop for WaiterGuard<'_, C, O> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.release_waiter(&self.source_id, self.pool);
        }
    }
}

/// RAII capacity reservation acquired **before** copying large payload buffers.
///
/// Dropping an unsubmitted permit immediately returns its command slot and reserved bytes to both
/// the profile pool and the caller's [`SourceId`].
pub struct AdmissionPermit<C, O> {
    shared: Arc<WriterShared<C, O>>,
    spec: Option<WorkSpec>,
    declared_payload_bytes: usize,
    reserved_bytes: usize,
    armed: bool,
}

impl<C, O> AdmissionPermit<C, O> {
    pub fn declared_payload_bytes(&self) -> usize {
        self.declared_payload_bytes
    }

    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    pub fn operation_key(&self) -> Option<&OperationKey> {
        self.spec.as_ref().map(|s| &s.operation_key)
    }

    pub fn work_class(&self) -> Option<WorkClass> {
        self.spec.as_ref().map(|s| s.work_class)
    }
}

impl<C, O> fmt::Debug for AdmissionPermit<C, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmissionPermit")
            .field("declared_payload_bytes", &self.declared_payload_bytes)
            .field("reserved_bytes", &self.reserved_bytes)
            .field("armed", &self.armed)
            .finish()
    }
}

impl<C, O> Drop for AdmissionPermit<C, O> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(spec) = self.spec.take() {
            let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.shared.release_permit_locked(
                &mut inner,
                spec.work_class,
                &spec.source_id,
                self.reserved_bytes,
            );
            self.shared.reserve_cv.notify_all();
        }
    }
}

/// Handle returned when an item is admitted into the in-memory queue.
///
/// Dropping this handle while a `DeliveryAssign`, `NewCommand`, or `Background` item is still
/// queued cancels it immediately and releases capacity. `Control` and `Settlement` detach
/// instead so stop/revoke and settlement confirmations complete durably.
pub struct SubmitHandle<C, O> {
    shared: Arc<WriterShared<C, O>>,
    item_id: u64,
    work_class: WorkClass,
    source_id: SourceId,
    operation_key: OperationKey,
    reply: Arc<ReplySlot<O>>,
    outcome_taken: bool,
}

impl<C, O> SubmitHandle<C, O> {
    pub fn operation_key(&self) -> &OperationKey {
        &self.operation_key
    }

    /// Attempts to cancel this operation strictly before the writer thread starts executing it.
    pub fn cancel(&mut self) -> CancelResult {
        if self.outcome_taken {
            return CancelResult::AlreadyCompleted;
        }
        let now = Instant::now();
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner.cancel_queued_by_id(
            self.work_class,
            &self.source_id,
            self.item_id,
            CancelReason::CallerCancelled,
            &self.shared.config,
            now,
        ) {
            let key = entry.spec.operation_key;
            let outcome = SubmitOutcome::CancelledBeforeStart {
                operation_key: key.clone(),
                reason: CancelReason::CallerCancelled,
            };
            let _ = entry.reply.resolve(outcome);
            self.outcome_taken = true;
            self.shared.reserve_cv.notify_all();
            CancelResult::CancelledBeforeStart { operation_key: key }
        } else if self.reply.has_outcome() {
            CancelResult::AlreadyCompleted
        } else {
            CancelResult::AlreadyDispatched
        }
    }

    /// Blocks until the operation completes, is cancelled before start, or becomes uncertain.
    pub fn wait(mut self) -> SubmitOutcome<O> {
        let mut guard = self.reply.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.outcome.is_none() {
            guard = self
                .reply
                .ready
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        self.outcome_taken = true;
        guard
            .outcome
            .take()
            .unwrap_or_else(|| SubmitOutcome::UncertainOutcome {
                operation_key: self.operation_key.clone(),
                reason: UncertaintyReason::WriterExitedDuringExecution,
            })
    }

    /// Waits up to `timeout` for a terminal outcome.
    ///
    /// - If the item is still queued and belongs to an expirable class, it is cancelled before
    ///   start (`CancelledBeforeStart::DeadlineExpired`, 0 DB effects).
    /// - If the writer already started executing it (or a `Control`/`Settlement` item remains
    ///   queued so stop/settlement is not dropped), returns [`SubmitOutcome::UncertainOutcome`].
    pub fn wait_timeout(mut self, timeout: Duration) -> SubmitOutcome<O> {
        let deadline = Instant::now().checked_add(timeout);
        {
            let mut guard = self.reply.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(outcome) = guard.outcome.take() {
                self.outcome_taken = true;
                return outcome;
            }
            if !timeout.is_zero() {
                while guard.outcome.is_none() {
                    match deadline {
                        Some(dl) => {
                            let now = Instant::now();
                            if now >= dl {
                                break;
                            }
                            let (next_guard, wait_res) = self
                                .reply
                                .ready
                                .wait_timeout(guard, dl.saturating_duration_since(now))
                                .unwrap_or_else(|e| e.into_inner());
                            guard = next_guard;
                            if wait_res.timed_out() {
                                break;
                            }
                        }
                        None => {
                            // `Instant::now() + timeout` overflowed: wait saturatingly until resolved.
                            guard = self
                                .reply
                                .ready
                                .wait(guard)
                                .unwrap_or_else(|e| e.into_inner());
                        }
                    }
                }
                if let Some(outcome) = guard.outcome.take() {
                    self.outcome_taken = true;
                    return outcome;
                }
            }
        }

        // Strict lock order: lock QueueInner before ReplySlot.
        let now = Instant::now();
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.work_class.expires_in_queue() {
            let reason = if !self.shared.gate.is_open() {
                CancelReason::AdmissionClosed
            } else {
                CancelReason::DeadlineExpired
            };
            if let Some(entry) = inner.cancel_queued_by_id(
                self.work_class,
                &self.source_id,
                self.item_id,
                reason,
                &self.shared.config,
                now,
            ) {
                let key = entry.spec.operation_key;
                let _ = entry.reply.resolve(SubmitOutcome::CancelledBeforeStart {
                    operation_key: key.clone(),
                    reason,
                });
                self.outcome_taken = true;
                self.shared.reserve_cv.notify_all();
                return SubmitOutcome::CancelledBeforeStart {
                    operation_key: key,
                    reason,
                };
            }
        } else {
            let is_still_queued = inner.queues[self.work_class.index()]
                .get(&self.source_id)
                .is_some_and(|d| d.iter().any(|e| e.item_id == self.item_id));
            if is_still_queued {
                let mut reply_guard = self.reply.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(outcome) = reply_guard.outcome.take() {
                    self.outcome_taken = true;
                    return outcome;
                }
                reply_guard.caller_detached = true;
                reply_guard.detached_by_timeout = true;
                let cm = &mut inner.class_metrics[self.work_class.index()];
                cm.timeouts = cm.timeouts.saturating_add(1);
                cm.uncertain_outcomes = cm.uncertain_outcomes.saturating_add(1);
                self.outcome_taken = true;
                return SubmitOutcome::UncertainOutcome {
                    operation_key: self.operation_key.clone(),
                    reason: UncertaintyReason::WaitTimedOutControlStillQueued,
                };
            }
        }

        let mut reply_guard = self.reply.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(outcome) = reply_guard.outcome.take() {
            self.outcome_taken = true;
            return outcome;
        }
        reply_guard.caller_detached = true;
        reply_guard.detached_by_timeout = true;
        let cm = &mut inner.class_metrics[self.work_class.index()];
        cm.timeouts = cm.timeouts.saturating_add(1);
        cm.uncertain_outcomes = cm.uncertain_outcomes.saturating_add(1);
        self.outcome_taken = true;
        SubmitOutcome::UncertainOutcome {
            operation_key: self.operation_key.clone(),
            reason: UncertaintyReason::TimeoutAfterDispatch,
        }
    }
}

impl<C, O> Drop for SubmitHandle<C, O> {
    fn drop(&mut self) {
        if self.outcome_taken {
            return;
        }
        let now = Instant::now();
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.work_class.cancels_on_handle_drop_while_queued() {
            if let Some(entry) = inner.cancel_queued_by_id(
                self.work_class,
                &self.source_id,
                self.item_id,
                CancelReason::PeerDisconnected,
                &self.shared.config,
                now,
            ) {
                let _ = entry.reply.resolve(SubmitOutcome::CancelledBeforeStart {
                    operation_key: entry.spec.operation_key,
                    reason: CancelReason::PeerDisconnected,
                });
                self.shared.reserve_cv.notify_all();
                return;
            }
        }
        let mut reply_guard = self.reply.state.lock().unwrap_or_else(|e| e.into_inner());
        if reply_guard.outcome.is_none() {
            reply_guard.caller_detached = true;
        }
    }
}

/// Cloneable producer handle sharing admission control and queue metrics for one profile.
pub struct WriterHandle<C, O> {
    shared: Arc<WriterShared<C, O>>,
}

impl<C, O> Clone for WriterHandle<C, O> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: WriterCommand, O: Send + 'static> WriterHandle<C, O> {
    /// Returns the [`ProfileId`] permanently bound to this writer.
    pub fn profile_id(&self) -> &ProfileId {
        &self.shared.profile_id
    }

    /// Returns the independent [`AdmissionGate`] handle (closes new admissions without blocking).
    pub fn admission_gate(&self) -> AdmissionGate {
        self.shared.gate.clone()
    }

    /// Non-blocking capacity check and reservation performed **before** copying large payloads.
    pub fn try_reserve(
        &self,
        spec: WorkSpec,
        payload_bytes: usize,
    ) -> Result<AdmissionPermit<C, O>, QueueError> {
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut swept_freed = false;
        let res = inner.try_reserve_accounting(
            &self.shared.config,
            &self.shared.gate,
            &self.shared.profile_id,
            &spec,
            payload_bytes,
            &mut swept_freed,
        );
        if swept_freed {
            self.shared.reserve_cv.notify_all();
        }
        match res {
            Ok(reserved_bytes) => Ok(AdmissionPermit {
                shared: Arc::clone(&self.shared),
                spec: Some(spec),
                declared_payload_bytes: payload_bytes,
                reserved_bytes,
                armed: true,
            }),
            Err(err) => {
                inner.record_rejection(spec.work_class, &err);
                Err(err)
            }
        }
    }

    fn can_ever_fit(&self, cfg: &WriterConfig, spec: &WorkSpec, payload_bytes: usize) -> bool {
        let Some(entry_bytes) = payload_bytes
            .checked_add(spec.extra_buffer_bytes)
            .and_then(|v| v.checked_add(ENTRY_OVERHEAD_BYTES))
        else {
            return false;
        };
        let pool = spec.work_class.pool();
        let (_, pool_max_bytes) = cfg.pool_limits(pool);
        let (_, src_pool_max_bytes) = cfg.per_source_pool_limits(pool);
        let class_max_bytes = cfg.class_max_bytes(spec.work_class);
        entry_bytes <= pool_max_bytes
            && entry_bytes <= src_pool_max_bytes
            && entry_bytes <= class_max_bytes
    }

    /// Bounded blocking wait for capacity without allocating or copying payload bytes while waiting.
    ///
    /// Waiters are accounted per confirmed [`SourceId`] and pool under the common
    /// `max_pending_waiters` ceiling, with protected reserves for trusted `Control`/`Settlement`
    /// waiters and a per-source reserve for other senders. A directly available permit is returned
    /// before any waiter-quota check. Senders with pre-allocated `extra_buffer_bytes` are rejected
    /// explicitly if they would have to park (`QueueError::InvalidWorkSpec`); they do not hold
    /// unaccounted buffers while waiting.
    pub fn reserve_wait(
        &self,
        spec: WorkSpec,
        payload_bytes: usize,
        wait_timeout: Duration,
    ) -> Result<AdmissionPermit<C, O>, QueueError> {
        let deadline = Instant::now().checked_add(wait_timeout);
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let retryable = |err: &QueueError| {
            matches!(
                err,
                QueueError::QueueFull
                    | QueueError::ByteLimitExceeded
                    | QueueError::SourceLimitExceeded
            )
        };

        let mut swept_freed = false;
        let initial_res = inner.try_reserve_accounting(
            &self.shared.config,
            &self.shared.gate,
            &self.shared.profile_id,
            &spec,
            payload_bytes,
            &mut swept_freed,
        );
        if swept_freed {
            self.shared.reserve_cv.notify_all();
        }
        match initial_res {
            Ok(reserved_bytes) => {
                return Ok(AdmissionPermit {
                    shared: Arc::clone(&self.shared),
                    spec: Some(spec),
                    declared_payload_bytes: payload_bytes,
                    reserved_bytes,
                    armed: true,
                });
            }
            Err(err)
                if retryable(&err)
                    && !wait_timeout.is_zero()
                    && self.can_ever_fit(&self.shared.config, &spec, payload_bytes) => {}
            Err(err) => {
                inner.record_rejection(spec.work_class, &err);
                return Err(err);
            }
        }

        if spec.extra_buffer_bytes > 0 {
            let err = QueueError::InvalidWorkSpec(
                "reserve_wait cannot park with pre-allocated extra_buffer_bytes",
            );
            inner.record_rejection(spec.work_class, &err);
            return Err(err);
        }

        let waiter_pool = spec.work_class.pool();
        if let Err(err) = inner.try_park_waiter(&self.shared.config, &spec.source_id, waiter_pool) {
            inner.record_rejection(spec.work_class, &err);
            return Err(err);
        }
        let mut waiter_guard = WaiterGuard {
            shared: &self.shared,
            source_id: spec.source_id.clone(),
            pool: waiter_pool,
            armed: true,
        };
        drop(inner);

        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let mut swept_freed = false;
            let res = inner.try_reserve_accounting(
                &self.shared.config,
                &self.shared.gate,
                &self.shared.profile_id,
                &spec,
                payload_bytes,
                &mut swept_freed,
            );
            if swept_freed {
                self.shared.reserve_cv.notify_all();
            }
            match res {
                Ok(reserved_bytes) => {
                    self.shared.release_waiter_locked(
                        &mut inner,
                        &waiter_guard.source_id,
                        waiter_guard.pool,
                    );
                    waiter_guard.armed = false;
                    return Ok(AdmissionPermit {
                        shared: Arc::clone(&self.shared),
                        spec: Some(spec),
                        declared_payload_bytes: payload_bytes,
                        reserved_bytes,
                        armed: true,
                    });
                }
                Err(err) if retryable(&err) => {
                    // Cap each sleep slice at 5 ms to close the rare lost-wakeup window between
                    // `gate.open.store(false)` and parking on `reserve_cv`, and treat `Instant`
                    // overflow (`deadline == None`) as a saturating wait.
                    let wait_for = match deadline {
                        Some(dl) => {
                            let now = Instant::now();
                            if now >= dl {
                                inner
                                    .record_rejection(spec.work_class, &QueueError::WaiterTimedOut);
                                return Err(QueueError::WaiterTimedOut);
                            }
                            dl.saturating_duration_since(now)
                                .min(Duration::from_millis(5))
                        }
                        None => Duration::from_millis(5),
                    };
                    let (next_inner, _) = self
                        .shared
                        .reserve_cv
                        .wait_timeout(inner, wait_for)
                        .unwrap_or_else(|e| e.into_inner());
                    inner = next_inner;
                }
                Err(err) => {
                    inner.record_rejection(spec.work_class, &err);
                    return Err(err);
                }
            }
        }
    }

    /// Consumes a pre-admitted [`AdmissionPermit`] and enqueues `command` atomically.
    ///
    /// Rejects cross-writer permits, payloads exceeding the reservation, invalid `Background`
    /// coalescing flags, late stop epochs, and expired deadlines before touching the queue.
    pub fn submit_reserved(
        &self,
        mut permit: AdmissionPermit<C, O>,
        command: C,
    ) -> Result<SubmitHandle<C, O>, QueueError> {
        // Read command metadata before disarming the permit so a panic here unwinds with the
        // permit still able to return its reserved command slot and bytes on Drop.
        let actual_payload = command.payload_bytes();
        let stop_epoch = command.control_stop_epoch();
        let recoverable_bg = command.is_recoverable_background();
        let Some(spec) = permit.spec.take() else {
            return Err(QueueError::InvalidWorkSpec("permit already consumed"));
        };
        let now = Instant::now();

        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());

        if permit.shared.writer_id != self.shared.writer_id {
            let err = QueueError::InvalidWorkSpec("permit belongs to a different writer");
            inner.record_rejection(spec.work_class, &err);
            // Foreign permit releases back into its owning writer on drop.
            permit.spec = Some(spec);
            drop(inner);
            drop(permit);
            return Err(err);
        }
        if !inner.writer_alive || inner.shutting_down {
            return Err(self.shared.reject_reserved_locked(
                &mut inner,
                &mut permit,
                &spec,
                QueueError::WriterStopped,
            ));
        }
        if actual_payload > permit.declared_payload_bytes {
            return Err(self.shared.reject_reserved_locked(
                &mut inner,
                &mut permit,
                &spec,
                QueueError::InvalidWorkSpec("command payload exceeds reserved bytes"),
            ));
        }
        if spec.deadline.is_some_and(|d| now >= d) {
            return Err(self.shared.reject_reserved_locked(
                &mut inner,
                &mut permit,
                &spec,
                QueueError::DeadlineExpired,
            ));
        }
        if matches!(spec.coalesce, CoalescePolicy::ReplacePending(_))
            && (spec.work_class != WorkClass::Background || !recoverable_bg)
        {
            return Err(self.shared.reject_reserved_locked(
                &mut inner,
                &mut permit,
                &spec,
                QueueError::InvalidWorkSpec("only recoverable Background updates may coalesce"),
            ));
        }
        if !spec.work_class.is_allowed_when_gate_closed() && !self.shared.gate.is_open() {
            return Err(self.shared.reject_reserved_locked(
                &mut inner,
                &mut permit,
                &spec,
                QueueError::AdmissionClosed,
            ));
        }
        if let Some(ep) = stop_epoch {
            if spec.work_class != WorkClass::Control || ep == 0 {
                return Err(self.shared.reject_reserved_locked(
                    &mut inner,
                    &mut permit,
                    &spec,
                    QueueError::InvalidWorkSpec(
                        "control_stop_epoch requires Control and epoch >= 1",
                    ),
                ));
            }
            if let Err(err) = self.shared.gate.try_ensure_closed_for_epoch(ep) {
                return Err(self.shared.reject_reserved_locked(
                    &mut inner,
                    &mut permit,
                    &spec,
                    err,
                ));
            }
        }

        // Convert reservation into queued entry without any gap in accounting.
        let slack = permit.declared_payload_bytes.saturating_sub(actual_payload);
        let accounted_bytes = permit.reserved_bytes.saturating_sub(slack);
        if slack > 0 {
            inner.release_reserved_bytes_only(spec.work_class, &spec.source_id, slack);
            self.shared.reserve_cv.notify_all();
        }
        permit.armed = false;

        let class = spec.work_class;
        let class_idx = class.index();
        inner.class_metrics[class_idx].reserved_commands = inner.class_metrics[class_idx]
            .reserved_commands
            .saturating_sub(1);

        // Coalesce only still-queued recoverable Background updates for the same (source, key).
        let superseded = match &spec.coalesce {
            CoalescePolicy::ReplacePending(key) => {
                inner.coalesce_pending_background(&spec.source_id, key)
            }
            CoalescePolicy::None => None,
        };

        let item_id = inner.next_item_id;
        inner.next_item_id = inner.next_item_id.wrapping_add(1).max(1);
        let enqueue_seq = inner.next_enqueue_seq;
        inner.next_enqueue_seq = inner.next_enqueue_seq.wrapping_add(1).max(1);

        if let Some(ref ord_key) = spec.ordering_key {
            inner.register_order_seq(class.order_domain(), ord_key, enqueue_seq);
        }

        let admitted_at = superseded
            .as_ref()
            .map_or(now, |old| old.admitted_at.min(now));
        let reply = Arc::new(ReplySlot::new());
        let src_clone = spec.source_id.clone();
        let key_clone = spec.operation_key.clone();
        let entry = QueuedEntry {
            item_id,
            enqueue_seq,
            admitted_at,
            spec,
            command,
            stop_epoch,
            accounted_bytes,
            reply: Arc::clone(&reply),
        };

        let pushed_new_source = {
            let deque = inner.queues[class_idx]
                .entry(src_clone.clone())
                .or_default();
            let was_empty = deque.is_empty();
            deque.push_back(entry);
            was_empty
        };
        if pushed_new_source {
            inner.source_rings[class_idx].push_back(src_clone.clone());
        }

        let cm = &mut inner.class_metrics[class_idx];
        cm.depth = cm.depth.saturating_add(1);
        cm.admitted_total = cm.admitted_total.saturating_add(1);
        if cm.backlog_started_at.is_none() {
            cm.backlog_started_at = Some(now);
        }

        if let Some(old) = superseded {
            let _ = old.reply.resolve(SubmitOutcome::CancelledBeforeStart {
                operation_key: old.spec.operation_key,
                reason: CancelReason::CoalescedSuperseded,
            });
            self.shared.reserve_cv.notify_all();
        }
        self.shared.writer_cv.notify_one();

        Ok(SubmitHandle {
            shared: Arc::clone(&self.shared),
            item_id,
            work_class: class,
            source_id: src_clone,
            operation_key: key_clone,
            reply,
            outcome_taken: false,
        })
    }

    /// Returns a sanitized point-in-time metrics snapshot (zero bodies or secrets).
    pub fn metrics(&self) -> QueueMetricsSnapshot {
        let inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.build_metrics(&self.shared.gate)
    }
}

/// Single-owner background SQLCipher writer thread wrapping one [`ProfileStorage`] by value.
pub struct ProfileWriter<C, O> {
    shared: Arc<WriterShared<C, O>>,
    worker: Option<JoinHandle<()>>,
}

impl<C: WriterCommand, O: Send + 'static> ProfileWriter<C, O> {
    /// Moves `storage` and `handler` by value into one dedicated writer OS thread.
    ///
    /// After this call, all profile reads and writes execute strictly through
    /// `ProfileStorage::with_transaction` on that single owner thread.
    pub fn spawn<H>(
        storage: ProfileStorage,
        handler: H,
        gate: AdmissionGate,
        config: WriterConfig,
    ) -> Result<Self, QueueError>
    where
        H: ProfileTxHandler<Command = C, Output = O>,
    {
        config.validate()?;
        let profile_id = storage.profile_id().clone();
        let writer_id = NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed);
        let reserve_cv = Arc::new(Condvar::new());
        gate.register_waiter_cv(&reserve_cv);
        let inner = Mutex::new(QueueInner::new(&config));
        let shared = Arc::new(WriterShared {
            writer_id,
            profile_id,
            config,
            gate,
            inner,
            writer_cv: Condvar::new(),
            reserve_cv,
        });
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("guanxid-profile-writer".to_owned())
            .spawn(move || writer_thread_main(storage, handler, worker_shared))
            .map_err(|_| QueueError::WriterStopped)?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    /// Returns a cloneable producer handle sharing this writer's bounded queues and metrics.
    pub fn handle(&self) -> WriterHandle<C, O> {
        WriterHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Returns the independent [`AdmissionGate`] handle.
    pub fn admission_gate(&self) -> AdmissionGate {
        self.shared.gate.clone()
    }

    /// Returns a sanitized metrics snapshot.
    pub fn metrics(&self) -> QueueMetricsSnapshot {
        self.handle().metrics()
    }

    /// Stops new admissions, drains already-admitted queued work, and closes `ProfileStorage`
    /// cleanly before returning.
    pub fn shutdown_drain(mut self) -> Result<(), StorageError> {
        self.signal_shutdown(true);
        self.join_worker()
    }

    /// Stops new admissions, cancels all not-yet-started queued items (`WriterShutdown`), waits
    /// for the single in-flight transaction (if any) to complete, and closes `ProfileStorage`.
    pub fn shutdown_now(mut self) -> Result<(), StorageError> {
        self.signal_shutdown(false);
        self.join_worker()
    }

    fn signal_shutdown(&self, drain: bool) {
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.shutting_down = true;
        inner.drain_on_shutdown = drain;
        if !drain {
            let _ = inner.cancel_all_queued(CancelReason::WriterShutdown);
        }
        self.shared.writer_cv.notify_all();
        self.shared.reserve_cv.notify_all();
    }

    fn join_worker(&mut self) -> Result<(), StorageError> {
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                inner.writer_alive = false;
                inner.shutting_down = true;
                let _ = inner.cancel_all_queued(CancelReason::WriterShutdown);
                self.shared.reserve_cv.notify_all();
                return Err(StorageError::TransactionFailed(
                    "profile writer thread panicked".to_owned(),
                ));
            }
        }
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(err) = inner.close_error.take() {
            return Err(err);
        }
        Ok(())
    }
}

impl<C, O> Drop for ProfileWriter<C, O> {
    fn drop(&mut self) {
        if self.worker.is_some() {
            {
                let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                inner.shutting_down = true;
                inner.drain_on_shutdown = false;
                let _ = inner.cancel_all_queued(CancelReason::WriterShutdown);
                self.shared.writer_cv.notify_all();
                self.shared.reserve_cv.notify_all();
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

fn writer_thread_main<H>(
    mut storage: ProfileStorage,
    mut handler: H,
    shared: Arc<WriterShared<H::Command, H::Output>>,
) where
    H: ProfileTxHandler,
{
    let mut faulted = false;
    loop {
        let entry = {
            let mut inner = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let now = Instant::now();
                if inner.shutting_down && !inner.drain_on_shutdown {
                    let _ = inner.cancel_all_queued(CancelReason::WriterShutdown);
                    inner.writer_alive = false;
                    shared.reserve_cv.notify_all();
                    break None;
                }
                let (picked, freed) = inner.pick_next_ready(&shared.gate, &shared.config, now);
                if freed {
                    shared.reserve_cv.notify_all();
                }
                if let Some(item) = picked {
                    let meta = InFlightMeta {
                        item_id: item.item_id,
                        work_class: item.spec.work_class,
                        source_id: item.spec.source_id.clone(),
                        ordering_key: item.spec.ordering_key.clone(),
                        accounted_bytes: item.accounted_bytes,
                    };
                    inner.in_flight = Some(meta);
                    break Some(item);
                }
                if inner.shutting_down {
                    inner.writer_alive = false;
                    shared.reserve_cv.notify_all();
                    break None;
                }
                inner = shared
                    .writer_cv
                    .wait(inner)
                    .unwrap_or_else(|e| e.into_inner());
            }
        };

        let Some(item) = entry else {
            break;
        };

        let work_class = item.spec.work_class;
        let op_key = item.spec.operation_key;
        let stop_epoch = item.stop_epoch;

        let (outcome, committed_ok, rolled_back, cancelled_stale, uncertain_exec) =
            if stop_epoch.is_some_and(|epoch| shared.gate.is_stop_epoch_stale(epoch)) {
                (
                    SubmitOutcome::CancelledBeforeStart {
                        operation_key: op_key,
                        reason: CancelReason::CoalescedSuperseded,
                    },
                    false,
                    false,
                    true,
                    false,
                )
            } else {
                let mut callback_completed = false;
                let exec_res = catch_unwind(AssertUnwindSafe(|| {
                    storage.with_transaction(|tx| {
                        let val = handler.execute_tx(tx, item.command)?;
                        callback_completed = true;
                        Ok(val)
                    })
                }));

                match exec_res {
                    Ok(Ok(value)) => {
                        if let Some(epoch) = stop_epoch {
                            // Advance gate persistence strictly AFTER SQLCipher COMMIT returned Ok.
                            shared.gate.mark_stop_persisted(epoch);
                        }
                        let hook_res = catch_unwind(AssertUnwindSafe(|| {
                            handler.on_committed(&op_key, work_class);
                        }));
                        if hook_res.is_ok() {
                            (
                                SubmitOutcome::Committed {
                                    operation_key: op_key,
                                    value,
                                },
                                true,
                                false,
                                false,
                                false,
                            )
                        } else {
                            faulted = true;
                            (
                                SubmitOutcome::UncertainOutcome {
                                    operation_key: op_key,
                                    reason: UncertaintyReason::WriterPanickedDuringExecution,
                                },
                                false,
                                false,
                                false,
                                true,
                            )
                        }
                    }
                    Ok(Err(err)) => {
                        if let Some(epoch) = stop_epoch {
                            shared.gate.mark_stop_persist_failed(epoch);
                        }
                        if callback_completed {
                            // Handler returned Ok; failure occurred during COMMIT inside with_transaction.
                            (
                                SubmitOutcome::UncertainOutcome {
                                    operation_key: op_key,
                                    reason: UncertaintyReason::FailedDuringCommit,
                                },
                                false,
                                false,
                                false,
                                true,
                            )
                        } else {
                            (
                                SubmitOutcome::RolledBackBeforeCommit {
                                    operation_key: op_key,
                                    error: err,
                                },
                                false,
                                true,
                                false,
                                false,
                            )
                        }
                    }
                    Err(_panic) => {
                        faulted = true;
                        if let Some(epoch) = stop_epoch {
                            shared.gate.mark_stop_persist_failed(epoch);
                        }
                        (
                            SubmitOutcome::UncertainOutcome {
                                operation_key: op_key,
                                reason: UncertaintyReason::WriterPanickedDuringExecution,
                            },
                            false,
                            false,
                            false,
                            true,
                        )
                    }
                }
            };

        {
            let mut inner = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(meta) = inner.in_flight.take() {
                debug_assert_eq!(meta.item_id, item.item_id);
                if let Some(ref ord_key) = meta.ordering_key {
                    inner.remove_order_seq(
                        meta.work_class.order_domain(),
                        ord_key,
                        item.enqueue_seq,
                    );
                }
                let cm = &mut inner.class_metrics[meta.work_class.index()];
                cm.in_flight = cm.in_flight.saturating_sub(1);
                inner.release_charge(meta.work_class, &meta.source_id, meta.accounted_bytes);
            }

            let (detached, by_timeout) = item.reply.resolve(outcome);
            let cm = &mut inner.class_metrics[work_class.index()];
            if committed_ok {
                cm.completed_committed = cm.completed_committed.saturating_add(1);
            } else if rolled_back {
                cm.rolled_back_before_commit = cm.rolled_back_before_commit.saturating_add(1);
            } else if cancelled_stale {
                cm.cancelled_before_start = cm.cancelled_before_start.saturating_add(1);
            }
            if detached {
                cm.response_lost = cm.response_lost.saturating_add(1);
            }
            if (uncertain_exec || detached) && !by_timeout {
                cm.uncertain_outcomes = cm.uncertain_outcomes.saturating_add(1);
            }

            if faulted {
                inner.writer_alive = false;
                inner.shutting_down = true;
                let _ = inner.cancel_all_queued(CancelReason::WriterShutdown);
            }
            shared.reserve_cv.notify_all();
        }

        if faulted {
            break;
        }
    }

    // Close the SQLCipher connection strictly before releasing OwnerGuard.
    if let Err(err) = storage.close() {
        let mut inner = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.close_error = Some(err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_uses_exact_ceil_and_handles_empty() {
        assert_eq!(nearest_rank_sorted(&[], 50), None);
        assert_eq!(nearest_rank_sorted(&[42], 50), Some(42));
        assert_eq!(nearest_rank_sorted(&[42], 99), Some(42));

        let s100: Vec<u64> = (1..=100).collect();
        assert_eq!(nearest_rank_sorted(&s100, 50), Some(50));
        assert_eq!(nearest_rank_sorted(&s100, 95), Some(95));
        assert_eq!(nearest_rank_sorted(&s100, 99), Some(99));

        let s200: Vec<u64> = (1..=200).collect();
        assert_eq!(nearest_rank_sorted(&s200, 99), Some(198));
        let s201: Vec<u64> = (1..=201).collect();
        assert_eq!(nearest_rank_sorted(&s201, 99), Some(199));
    }

    #[test]
    fn source_id_separates_peer_and_trusted_core_with_same_name() {
        let peer = SourceId::peer("core").unwrap();
        let core = SourceId::trusted_core("core").unwrap();
        assert_ne!(peer, core);
        assert!(!peer.is_trusted_core());
        assert!(core.is_trusted_core());
        assert_eq!(SourceId::peer(""), Err(QueueError::InvalidIdentifier));
        assert_eq!(SourceId::peer(" bad "), Err(QueueError::InvalidIdentifier));
        assert_eq!(
            SourceId::peer("a".repeat(MAX_WRITER_ID_LEN + 1)),
            Err(QueueError::InvalidIdentifier)
        );
    }

    #[test]
    fn writer_config_validates_defaults_and_catches_overflow() {
        let cfg = WriterConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.profile_total_max_commands().unwrap(),
            DEFAULT_NORMAL_MAX_COMMANDS
                + DEFAULT_SETTLEMENT_RESERVE_COMMANDS
                + DEFAULT_CONTROL_RESERVE_COMMANDS
        );
        assert_eq!(
            cfg.profile_total_max_bytes().unwrap(),
            DEFAULT_NORMAL_MAX_BYTES
                + DEFAULT_SETTLEMENT_RESERVE_BYTES
                + DEFAULT_CONTROL_RESERVE_BYTES
                + DEFAULT_MAX_PENDING_WAITERS * WAITER_SLOT_BYTES
        );

        let mut overflow_cfg = cfg.clone();
        overflow_cfg.normal_max_bytes = usize::MAX;
        assert_eq!(overflow_cfg.validate(), Err(QueueError::SizeOverflow));

        let mut bad_source = cfg;
        bad_source.per_source_normal_max_commands = bad_source.normal_max_commands + 1;
        assert!(matches!(
            bad_source.validate(),
            Err(QueueError::InvalidConfig(_))
        ));
    }

    #[test]
    fn waiter_policy_handles_zero_one_two_and_default_limits() {
        let p0 = WaiterPolicy::for_max_pending(0);
        assert_eq!(p0.max_total, 0);
        assert_eq!(p0.critical_reserve, 0);
        assert_eq!(p0.normal_pool_max, 0);
        assert_eq!(p0.per_source_normal_max, 0);
        assert_eq!(p0.per_source_total_max, 0);

        let p1 = WaiterPolicy::for_max_pending(1);
        assert_eq!(p1.critical_reserve, 0);
        assert_eq!(p1.normal_pool_max, 1);
        assert_eq!(p1.per_source_normal_max, 1);
        assert_eq!(p1.per_source_total_max, 1);

        let p2 = WaiterPolicy::for_max_pending(2);
        assert_eq!(p2.critical_reserve, 1);
        assert!(p2.shared_critical_reserve);
        assert_eq!(p2.normal_pool_max, 1);
        assert_eq!(p2.per_source_normal_max, 1);
        assert_eq!(p2.per_source_total_max, 1);

        let p4 = WaiterPolicy::for_max_pending(4);
        assert_eq!(p4.critical_reserve, 2);
        assert!(!p4.shared_critical_reserve);
        assert_eq!(p4.control_reserve, 1);
        assert_eq!(p4.settlement_reserve, 1);
        assert_eq!(p4.normal_pool_max, 2);
        assert_eq!(p4.per_source_normal_max, 1);
        assert_eq!(p4.per_source_total_max, 2);

        let default = WaiterPolicy::for_max_pending(DEFAULT_MAX_PENDING_WAITERS);
        assert_eq!(default.max_total, DEFAULT_MAX_PENDING_WAITERS);
        assert_eq!(default.critical_reserve, 8);
        assert!(!default.shared_critical_reserve);
        assert_eq!(default.control_reserve, 4);
        assert_eq!(default.settlement_reserve, 4);
        assert_eq!(default.normal_pool_max, 56);
        assert_eq!(default.per_source_normal_max, 28);
        assert_eq!(default.per_source_total_max, 32);
        assert_eq!(
            default.control_reserve + default.settlement_reserve,
            default.critical_reserve
        );
        assert_eq!(
            default.critical_reserve + default.normal_pool_max,
            default.max_total
        );
        assert!(default.per_source_normal_max < default.normal_pool_max);
    }

    #[test]
    fn waiter_accounting_tracks_source_and_pool_and_removes_empty_entries() {
        let cfg = WriterConfig {
            max_pending_waiters: 4,
            ..WriterConfig::default()
        };
        let mut inner = QueueInner::<(), ()>::new(&cfg);
        let peer_a = SourceId::peer("peer-a").unwrap();
        let peer_b = SourceId::peer("peer-b").unwrap();
        let peer_c = SourceId::peer("peer-c").unwrap();
        let core_ctl = SourceId::trusted_core("core-ctl").unwrap();
        let core_settle = SourceId::trusted_core("core-settle").unwrap();

        assert_eq!(
            inner.try_park_waiter(&cfg, &peer_a, PoolKind::Normal),
            Ok(())
        );
        // Per-source Normal waiter cap (1 for max_pending_waiters = 4) rejects A + 1.
        assert_eq!(
            inner.try_park_waiter(&cfg, &peer_a, PoolKind::Normal),
            Err(QueueError::TooManyWaiters)
        );
        assert_eq!(
            inner.try_park_waiter(&cfg, &peer_b, PoolKind::Normal),
            Ok(())
        );
        // Normal pool ceiling (2) rejects another source even though total has room.
        assert_eq!(
            inner.try_park_waiter(&cfg, &peer_c, PoolKind::Normal),
            Err(QueueError::TooManyWaiters)
        );
        assert_eq!(
            inner.try_park_waiter(&cfg, &core_ctl, PoolKind::ControlReserve),
            Ok(())
        );
        assert_eq!(
            inner.try_park_waiter(&cfg, &core_settle, PoolKind::SettlementReserve),
            Ok(())
        );
        assert_eq!(inner.pending_waiters, 4);
        assert_eq!(inner.waiter_bytes, 4 * WAITER_SLOT_BYTES);
        assert_eq!(inner.total_bytes, 4 * WAITER_SLOT_BYTES);
        assert_eq!(inner.waiter_pools, [1, 1, 2]);
        assert_eq!(inner.waiter_sources.len(), 4);
        assert_eq!(
            inner.try_park_waiter(&cfg, &core_ctl, PoolKind::ControlReserve),
            Err(QueueError::TooManyWaiters)
        );

        inner.release_waiter_locked(&peer_a, PoolKind::Normal);
        assert_eq!(inner.pending_waiters, 3);
        assert_eq!(inner.waiter_bytes, 3 * WAITER_SLOT_BYTES);
        assert_eq!(inner.waiter_pools, [1, 1, 1]);
        assert!(!inner.waiter_sources.contains_key(&peer_a));
        assert_eq!(inner.waiter_sources.len(), 3);

        inner.release_waiter_locked(&peer_b, PoolKind::Normal);
        inner.release_waiter_locked(&core_ctl, PoolKind::ControlReserve);
        inner.release_waiter_locked(&core_settle, PoolKind::SettlementReserve);
        assert_eq!(inner.pending_waiters, 0);
        assert_eq!(inner.waiter_bytes, 0);
        assert_eq!(inner.total_bytes, 0);
        assert_eq!(inner.waiter_pools, [0, 0, 0]);
        assert!(inner.waiter_sources.is_empty());

        // Freed slots and source entries are reusable without stale accounting.
        assert_eq!(
            inner.try_park_waiter(&cfg, &peer_a, PoolKind::Normal),
            Ok(())
        );
        inner.release_waiter_locked(&peer_a, PoolKind::Normal);
        assert!(inner.waiter_sources.is_empty());
        assert_eq!(inner.total_bytes, 0);
    }

    fn make_background_entry(
        profile_id: &ProfileId,
        source_id: &SourceId,
        coalesce_key: &CoalesceKey,
        item_id: u64,
        enqueue_seq: u64,
        admitted_at: Instant,
        operation_key: &str,
    ) -> QueuedEntry<(), ()> {
        QueuedEntry {
            item_id,
            enqueue_seq,
            admitted_at,
            spec: WorkSpec {
                profile_id: profile_id.clone(),
                source_id: source_id.clone(),
                work_class: WorkClass::Background,
                operation_key: OperationKey::new(operation_key).unwrap(),
                ordering_key: None,
                coalesce: CoalescePolicy::ReplacePending(coalesce_key.clone()),
                deadline: None,
                extra_buffer_bytes: 0,
            },
            command: (),
            stop_epoch: None,
            accounted_bytes: ENTRY_OVERHEAD_BYTES,
            reply: Arc::new(ReplySlot::new()),
        }
    }

    #[test]
    fn oldest_wait_uses_oldest_admitted_at_after_background_coalesce() {
        let cfg = WriterConfig::default();
        let mut inner = QueueInner::<(), ()>::new(&cfg);
        let pid = ProfileId::new("prof-oldest").unwrap();
        let peer = SourceId::peer("peer-bg").unwrap();
        let ck = CoalesceKey::new("status-card").unwrap();
        let bg_idx = WorkClass::Background.index();

        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(20);
        let t2 = t0 + Duration::from_millis(35);
        let now = t0 + Duration::from_millis(50);

        // [B1(t0, key k1), B2(t1)] in one source deque.
        let deque = inner.queues[bg_idx].entry(peer.clone()).or_default();
        deque.push_back(make_background_entry(&pid, &peer, &ck, 1, 1, t0, "bg-b1"));
        deque.push_back(make_background_entry(&pid, &peer, &ck, 2, 2, t1, "bg-b2"));
        inner.source_rings[bg_idx].push_back(peer.clone());
        inner.class_metrics[bg_idx].depth = 2;

        let superseded = inner
            .coalesce_pending_background(&peer, &ck)
            .expect("pending B1 must be superseded");
        assert_eq!(superseded.spec.operation_key.as_str(), "bg-b1");

        // Mirror submit_reserved: replacement B1' is appended at the back while inheriting t0.
        let replacement = make_background_entry(
            &pid,
            &peer,
            &ck,
            3,
            3,
            superseded.admitted_at.min(t2),
            "bg-b1-prime",
        );
        inner.queues[bg_idx]
            .get_mut(&peer)
            .unwrap()
            .push_back(replacement);
        inner.class_metrics[bg_idx].depth += 1;

        // Deque is [B2(t1), B1'(t0)]: the front is newer than the oldest admitted entry.
        let deque = inner.queues[bg_idx].get(&peer).unwrap();
        assert_eq!(deque.front().unwrap().admitted_at, t1);
        assert_eq!(deque.back().unwrap().admitted_at, t0);

        let expected = duration_to_u64_ns(now.saturating_duration_since(t0));
        let front_only = duration_to_u64_ns(now.saturating_duration_since(t1));
        assert_eq!(inner.oldest_wait_ns_for_class(bg_idx, now), expected);
        assert!(
            expected > front_only,
            "regression requires oldest entry to be older than deque.front()"
        );
    }

    #[test]
    fn admission_gate_repeated_stop_and_no_false_success_before_commit() {
        let gate = AdmissionGate::new();
        let peer = SourceId::peer("p1").unwrap();
        let core = SourceId::trusted_core("core").unwrap();
        assert!(gate.is_open());

        let s1 = gate.close_admissions();
        assert!(!s1.is_open);
        assert_eq!(s1.phase, GatePhase::ClosedPendingPersist);
        assert_eq!(s1.stop_epoch, 1);
        assert!(!s1.durably_persisted);
        assert!(!s1.already_closed);
        assert!(!s1.already_persisted);

        // Repeated stop is idempotent and stays unpersisted.
        let s2 = gate.close_admissions();
        assert!(!s2.is_open);
        assert_eq!(s2.stop_epoch, 1);
        assert_eq!(s2.stop_requests, 2);
        assert!(s2.already_closed);
        assert!(!s2.durably_persisted);

        // Persist failure keeps gate fail-closed.
        gate.mark_stop_persist_failed(1);
        let sf = gate.snapshot();
        assert!(!sf.is_open);
        assert_eq!(sf.phase, GatePhase::ClosedPersistFailed);
        assert!(!sf.durably_persisted);
        assert!(gate.reopen_if_persisted(&core, 1).is_err());

        // Only commit success advances persisted state.
        gate.mark_stop_persisted(1);
        let sp = gate.snapshot();
        assert!(!sp.is_open);
        assert_eq!(sp.phase, GatePhase::ClosedPersisted);
        assert!(sp.durably_persisted);
        assert_eq!(sp.persisted_stop_epoch, 1);

        // Repeated stop after persisted stays closed and reports already_persisted; stale epoch
        // cannot regress ClosedPersisted back to ClosedPendingPersist.
        let s3 = gate.close_admissions();
        assert!(!s3.is_open);
        assert!(s3.already_closed);
        assert!(s3.already_persisted);
        assert!(s3.durably_persisted);
        assert!(matches!(
            gate.try_ensure_closed_for_epoch(1),
            Err(QueueError::InvalidWorkSpec(_))
        ));
        assert_eq!(gate.snapshot().phase, GatePhase::ClosedPersisted);
        assert!(gate.snapshot().durably_persisted);

        // Untrusted peer or mismatched epoch cannot reopen.
        assert_eq!(
            gate.reopen_if_persisted(&peer, 1),
            Err(QueueError::UnauthorizedControl)
        );
        assert!(gate.reopen_if_persisted(&core, 2).is_err());
        let reopened = gate.reopen_if_persisted(&core, 1).unwrap();
        assert!(reopened.is_open);
        assert_eq!(reopened.phase, GatePhase::Open);

        // Stale epoch after reopen is rejected and leaves gate open and consistent.
        assert!(matches!(
            gate.try_ensure_closed_for_epoch(1),
            Err(QueueError::InvalidWorkSpec(_))
        ));
        gate.mark_stop_persist_failed(1);
        assert!(gate.is_open());
        assert_eq!(gate.snapshot().phase, GatePhase::Open);
        assert!(gate.snapshot().durably_persisted);
    }

    #[test]
    fn admission_gate_closed_persisted_blocks_until_reopen_and_detects_stale() {
        let peer = SourceId::peer("p1").unwrap();
        let core = SourceId::trusted_core("core").unwrap();

        assert!(matches!(
            AdmissionGate::closed_persisted(0),
            Err(QueueError::InvalidWorkSpec(_))
        ));

        let gate = AdmissionGate::closed_persisted(2).unwrap();
        let snap = gate.snapshot();
        assert!(!gate.is_open());
        assert!(!snap.is_open);
        assert_eq!(snap.phase, GatePhase::ClosedPersisted);
        assert_eq!(snap.stop_epoch, 2);
        assert_eq!(snap.persisted_stop_epoch, 2);
        assert!(snap.durably_persisted);
        assert!(snap.already_closed);

        assert!(gate.is_stop_epoch_stale(0));
        assert!(gate.is_stop_epoch_stale(1));
        assert!(gate.is_stop_epoch_stale(2));
        assert!(!gate.is_stop_epoch_stale(3));

        assert!(matches!(
            gate.try_ensure_closed_for_epoch(1),
            Err(QueueError::InvalidWorkSpec(_))
        ));
        assert!(matches!(
            gate.try_ensure_closed_for_epoch(2),
            Err(QueueError::InvalidWorkSpec(_))
        ));
        let repeated = gate.close_admissions();
        assert!(!repeated.is_open);
        assert!(repeated.already_closed);
        assert!(repeated.already_persisted);
        assert!(repeated.durably_persisted);
        assert_eq!(repeated.stop_epoch, 2);

        assert_eq!(
            gate.reopen_if_persisted(&peer, 2),
            Err(QueueError::UnauthorizedControl)
        );
        assert!(matches!(
            gate.reopen_if_persisted(&core, 1),
            Err(QueueError::InvalidWorkSpec(_))
        ));
        let reopened = gate.reopen_if_persisted(&core, 2).unwrap();
        assert!(reopened.is_open);
        assert_eq!(reopened.phase, GatePhase::Open);
        assert_eq!(reopened.stop_epoch, 2);
        assert_eq!(reopened.persisted_stop_epoch, 2);
        assert!(reopened.durably_persisted);
        assert!(gate.is_stop_epoch_stale(2));

        let next = gate.try_ensure_closed_for_epoch(3).unwrap();
        assert!(!next.is_open);
        assert_eq!(next.phase, GatePhase::ClosedPendingPersist);
        assert_eq!(next.stop_epoch, 3);
        assert_eq!(next.persisted_stop_epoch, 2);
        assert!(!next.durably_persisted);
    }

    #[test]
    fn default_per_source_caps_leave_headroom_and_preserve_custom_contract() {
        let cfg = WriterConfig::default();
        let gate = AdmissionGate::new();
        let pid = ProfileId::new("prof-default-cap").unwrap();
        let peer_a = SourceId::peer("peer-a").unwrap();
        let peer_b = SourceId::peer("peer-b").unwrap();

        assert!(cfg.per_source_normal_max_commands < cfg.delivery_assign_max_commands);
        assert!(cfg.per_source_normal_max_commands < cfg.background_max_commands);
        assert!(cfg.per_source_normal_max_commands < cfg.new_command_max_commands);
        assert!(cfg.per_source_normal_max_bytes < cfg.delivery_assign_max_bytes);
        assert!(cfg.per_source_normal_max_bytes < cfg.background_max_bytes);
        assert!(cfg.per_source_normal_max_bytes < cfg.new_command_max_bytes);

        let release_reserved = |inner: &mut QueueInner<(), ()>,
                                class: WorkClass,
                                source_id: &SourceId,
                                bytes: usize| {
            let cm = &mut inner.class_metrics[class.index()];
            assert!(cm.reserved_commands > 0);
            cm.reserved_commands -= 1;
            inner.release_charge(class, source_id, bytes);
        };

        for class in [WorkClass::DeliveryAssign, WorkClass::Background] {
            let mut inner = QueueInner::<(), ()>::new(&cfg);
            let spec_a = WorkSpec {
                profile_id: pid.clone(),
                source_id: peer_a.clone(),
                work_class: class,
                operation_key: OperationKey::new("a-op").unwrap(),
                ordering_key: None,
                coalesce: CoalescePolicy::None,
                deadline: None,
                extra_buffer_bytes: 0,
            };
            let spec_b = WorkSpec {
                profile_id: pid.clone(),
                source_id: peer_b.clone(),
                work_class: class,
                operation_key: OperationKey::new("b-op").unwrap(),
                ordering_key: None,
                coalesce: CoalescePolicy::None,
                deadline: None,
                extra_buffer_bytes: 0,
            };

            // 1. Count cap: peer-a hits SourceLimitExceeded at default cap + 1, leaving room.
            for _ in 0..cfg.per_source_normal_max_commands {
                let mut swept = false;
                inner
                    .try_reserve_accounting(&cfg, &gate, &pid, &spec_a, 0, &mut swept)
                    .expect("peer-a slot within default per-source cap");
            }
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&cfg, &gate, &pid, &spec_a, 0, &mut swept),
                Err(QueueError::SourceLimitExceeded)
            );
            for _ in 0..cfg.per_source_normal_max_commands {
                let mut swept = false;
                inner
                    .try_reserve_accounting(&cfg, &gate, &pid, &spec_b, 0, &mut swept)
                    .expect("peer-b slot reserved despite peer-a saturating its cap");
            }
            for _ in 0..cfg.per_source_normal_max_commands {
                release_reserved(&mut inner, class, &peer_a, ENTRY_OVERHEAD_BYTES);
                release_reserved(&mut inner, class, &peer_b, ENTRY_OVERHEAD_BYTES);
            }
            assert_eq!(inner.total_commands, 0);
            assert_eq!(inner.total_bytes, 0);
            assert_eq!(inner.normal_commands, 0);
            assert_eq!(inner.normal_bytes, 0);
            assert_eq!(inner.active_normal_sources, 0);
            assert_eq!(inner.class_metrics[class.index()].reserved_commands, 0);
            assert_eq!(inner.class_metrics[class.index()].bytes, 0);
            assert!(inner.sources.is_empty());

            // 2. Byte cap: peer-a hits SourceLimitExceeded at exact byte cap + 1, leaving room.
            let max_payload = cfg.per_source_normal_max_bytes - ENTRY_OVERHEAD_BYTES;
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&cfg, &gate, &pid, &spec_a, max_payload, &mut swept),
                Ok(cfg.per_source_normal_max_bytes)
            );
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&cfg, &gate, &pid, &spec_a, 0, &mut swept),
                Err(QueueError::SourceLimitExceeded)
            );
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&cfg, &gate, &pid, &spec_b, max_payload, &mut swept),
                Ok(cfg.per_source_normal_max_bytes)
            );
            release_reserved(&mut inner, class, &peer_a, cfg.per_source_normal_max_bytes);
            release_reserved(&mut inner, class, &peer_b, cfg.per_source_normal_max_bytes);
            assert_eq!(inner.total_commands, 0);
            assert_eq!(inner.total_bytes, 0);
            assert_eq!(inner.normal_commands, 0);
            assert_eq!(inner.normal_bytes, 0);
            assert_eq!(inner.active_normal_sources, 0);
            assert_eq!(inner.class_metrics[class.index()].reserved_commands, 0);
            assert_eq!(inner.class_metrics[class.index()].bytes, 0);
            assert!(inner.sources.is_empty());
        }

        // Custom config contract: explicit per_source == class cap still allows single source to
        // occupy the exact configured class capacity and returns QueueFull on +1.
        let slot_bytes = ENTRY_OVERHEAD_BYTES + 64;
        let custom = WriterConfig {
            normal_max_commands: 4,
            normal_max_bytes: 4 * slot_bytes,
            delivery_assign_max_commands: 2,
            delivery_assign_max_bytes: 2 * slot_bytes,
            new_command_max_commands: 2,
            new_command_max_bytes: 2 * slot_bytes,
            background_max_commands: 2,
            background_max_bytes: 2 * slot_bytes,
            per_source_normal_max_commands: 2,
            per_source_normal_max_bytes: 2 * slot_bytes,
            max_single_command_bytes: 64,
            ..WriterConfig::default()
        };
        custom.validate().expect("custom cfg valid");
        for class in [WorkClass::DeliveryAssign, WorkClass::Background] {
            let mut inner = QueueInner::<(), ()>::new(&custom);
            let spec_a = WorkSpec {
                profile_id: pid.clone(),
                source_id: peer_a.clone(),
                work_class: class,
                operation_key: OperationKey::new("custom-a").unwrap(),
                ordering_key: None,
                coalesce: CoalescePolicy::None,
                deadline: None,
                extra_buffer_bytes: 0,
            };
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&custom, &gate, &pid, &spec_a, 64, &mut swept),
                Ok(slot_bytes)
            );
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&custom, &gate, &pid, &spec_a, 64, &mut swept),
                Ok(slot_bytes)
            );
            let mut swept = false;
            assert_eq!(
                inner.try_reserve_accounting(&custom, &gate, &pid, &spec_a, 0, &mut swept),
                Err(QueueError::QueueFull)
            );
            release_reserved(&mut inner, class, &peer_a, slot_bytes);
            release_reserved(&mut inner, class, &peer_a, slot_bytes);
            assert_eq!(inner.total_commands, 0);
            assert_eq!(inner.total_bytes, 0);
            assert_eq!(inner.normal_commands, 0);
            assert_eq!(inner.normal_bytes, 0);
            assert_eq!(inner.active_normal_sources, 0);
            assert_eq!(inner.class_metrics[class.index()].reserved_commands, 0);
            assert_eq!(inner.class_metrics[class.index()].bytes, 0);
            assert!(inner.sources.is_empty());
        }
    }
}
