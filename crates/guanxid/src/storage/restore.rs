//! Domain generation restore for `guanxid` profile storage (`#87` / `#108`).
//!
//! All public entry points execute inside the caller-owned [`StorageTx`]; this module never
//! starts, commits, or rolls back a transaction and never opens a second database. On any error
//! the caller must propagate `Err` with `?` so the outer transaction rolls back.
//!
//! # Trust boundary
//! - [`TrustedChannel`] carries the authenticated owner/profile identity from the trusted channel,
//!   separately from request parameters.
//! - [`TrustedRecoveryAuthority`] is the current verified local index/decision supplied by the
//!   trusted layer. It pins full envelope digests, build digests, metadata versions, build
//!   revocations, and plugin bans. This crate does not implement TUF or Keychain.
//! - Exact artifact bytes are stored content-addressed under a trusted local root. Only verified
//!   owned bytes are returned; raw artifact paths are never exposed.

mod boot;
mod epoch_link;
mod lifecycle;
mod schema;
mod service;
mod store;
mod types;
mod verify;

pub use self::boot::{boot_begin_tx, confirm_boot_tx};
#[allow(unused_imports)]
pub(crate) use self::epoch_link::{
    admit_with_epoch_in_tx, advance_dispatch_generation_checked_tx,
    sync_dispatch_generation_if_present_tx, verify_admission_epoch_tx, EpochCheckedDispatchGuard,
    ExpectedGeneration,
};
pub use self::lifecycle::{
    check_epoch_tx, init_tx, load_confirmed_tx, prepare_tx, state_tx, switch_tx,
};
pub use self::service::{
    migrate_journal_tx, ConfirmBootRequest, EpochCheckRequest, RestoreCommandError,
    RestoreControlDispatcher, RestorePolicyGate, RestoreProfile, RollbackCommand, RollbackOutcome,
    RollbackReceipt, RollbackTimings, RESTORE_METHOD_SWITCH, RESTORE_OUTBOX_TOPIC,
};
pub use self::types::{
    ArtifactDigest, ArtifactPart, BootDecision, BootPhase, BuildEnvelope, BuildKind, BuildManifest,
    DeclaredPermissions, DependencyVersion, PluginManifest, PreparedBuild, PreparedGeneration,
    RestoreMode, RestoreState, SwitchRequest, TrustedBuildPin, TrustedChannel,
    TrustedRecoveryAuthority, VerifiedGeneration, MAX_ARTIFACT_BYTES, MAX_BOOT_ATTEMPTS,
    MAX_ENVELOPE_BYTES, MAX_TOTAL_ARTIFACT_BYTES,
};
pub use self::verify::{canonical_artifact_bytes, canonical_envelope_sha256};
