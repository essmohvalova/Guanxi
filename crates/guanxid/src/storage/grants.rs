//! Append-only local grant registry with immutable parent/version links, chain verification,
//! transactional mint/revoke/admit operations, a real Cedar `#85` admission adapter, and stage-2
//! `#102` command/receipt/outbox integration (`command.rs`).
//!
//! Stage 2 (`#104 × #102`): every production operation receives the caller's [`StorageTx`] and
//! never opens a connection, commits, or launches an external effect. Read-only path/root metadata
//! checks (`#85` `target_guard`) run inside the caller's transaction. Aggregate budget
//! reservation/settlement/hold (`#105`), the final pre-effect revocation recheck (`#106`), and
//! `AtomicProfile`/`operation.get_receipt` grant dispatch (`#102`/`#109`) are deliberately
//! external and not duplicated here. Internal control-path revocations route through
//! [`revoke_grant_with_context`] ([`revoke_grant_atomic`]) so revocation state, domain audit,
//! shared receipt, and outbox event commit together.
//!
//! Callers MUST propagate domain errors with `?` inside their own transaction closure so a failed
//! mint/revoke/admit rolls back every write and never commits partial state. Admission or issuance
//! derived from terminal audit records, summaries, receipts without full replay re-verification,
//! or untrusted DTOs instead of a fresh domain call is forbidden.

mod command;

pub(crate) use self::command::revoke_grant_with_context;
pub use self::command::{
    mint_child_grant_atomic, mint_root_grant_atomic, revoke_grant_atomic, GrantCommandContext,
    GrantCommandReceipt, GRANT_METHOD_MINT_ROOT, GRANT_METHOD_MINT_SUBGRANT, GRANT_METHOD_REVOKE,
};

use std::collections::BTreeSet;
#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::sync::Arc;

use guanxi_contract::policy::{
    is_non_root_posix_path, is_path_within_allowed, is_safe_posix_path, mint_subgrant, ActionClass,
    ActionEnvelope, BudgetEnvelope, EgressZone, GrantToken, PolicyEffect, PolicyError,
    PolicyRequestContext, SubgrantRequest, TaintLevel, TrustLevel,
};
use guanxi_contract::task_handoff::TaskId;
use guanxi_contract::vault_ipc::{DataSensitivityClass, PeerTrustScope, VaultRef};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, is_lower_sha256_hex, MAX_SAFE_JS_INT};

use crate::authorization::crypto::CanonicalWriter;
use crate::authorization::{
    sha256_bytes, strictest_taint, taint_rank, to_lower_hex, ActionFactsProvider, CedarAuthorizer,
    DecisionPolicyEvaluator, DomainBindingRecord, DomainDispatchFacts, DomainTrustProvider,
    FileAccessIntent, GrantProvider, GrantRecord, IdentityProvider, OwnerContext, PolicyClock,
    PolicyOutcomeCode, PolicySnapshot, SecUiApprovalProvider, SecUiApprovalRecord,
    TrustedActionFacts, VerifiedTarget,
};

use super::{SqlRow, SqlValue, StorageError, StorageTx};

const MAX_ID_LEN: usize = 128;
pub(super) const MAX_GRANT_ID_LEN: usize = 256;
const MAX_REASON_CODE_LEN: usize = 64;
const MAX_PATH_LIST_LEN: usize = 1024;
pub(crate) const MAX_CHAIN_DEPTH: usize = 32;

const GRANTS_TABLE: &str = "guanxi_grants";
const REVOCATIONS_TABLE: &str = "guanxi_grant_revocations";
const AUDIT_TABLE: &str = "guanxi_grant_audit";
const META_TABLE: &str = "_guanxi_storage_meta";

const DDL: [&str; 9] = [
    "CREATE TABLE IF NOT EXISTS guanxi_grants (
        profile_id TEXT NOT NULL,
        grant_id TEXT NOT NULL,
        version INTEGER NOT NULL CHECK (version >= 1),
        parent_grant_id TEXT,
        parent_version INTEGER,
        owner_user_id TEXT NOT NULL,
        project_id TEXT,
        session_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        area_id TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        executor_id TEXT NOT NULL,
        executor_version TEXT NOT NULL,
        artifact_sha256 TEXT NOT NULL,
        max_trust INTEGER NOT NULL,
        allowed_paths_json TEXT NOT NULL,
        max_usd_micros INTEGER NOT NULL,
        max_tokens INTEGER NOT NULL,
        max_wall_time_ms INTEGER NOT NULL,
        max_steps INTEGER NOT NULL,
        expires_at_ms INTEGER,
        allowed_actions_json TEXT NOT NULL,
        allowed_egress_json TEXT NOT NULL,
        inherited_taint INTEGER NOT NULL,
        owner_local_only INTEGER NOT NULL,
        allow_sensitive_transfer INTEGER NOT NULL,
        can_delegate INTEGER NOT NULL,
        policy_generation INTEGER NOT NULL,
        policy_bundle_sha256 TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL,
        record_sha256 TEXT NOT NULL,
        allowed_root_pins_json TEXT NOT NULL,
        PRIMARY KEY (profile_id, grant_id, version),
        UNIQUE (profile_id, grant_id)
    ) STRICT",
    "CREATE TABLE IF NOT EXISTS guanxi_grant_revocations (
        profile_id TEXT NOT NULL,
        grant_id TEXT NOT NULL,
        version INTEGER NOT NULL CHECK (version >= 1),
        kind TEXT NOT NULL CHECK (kind IN ('revoked', 'cancelled')),
        revoked_at_ms INTEGER NOT NULL,
        reason_code TEXT NOT NULL,
        policy_generation INTEGER NOT NULL,
        policy_bundle_sha256 TEXT NOT NULL,
        PRIMARY KEY (profile_id, grant_id, version)
    ) STRICT",
    "CREATE TABLE IF NOT EXISTS guanxi_grant_audit (
        profile_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (seq >= 1),
        event_kind TEXT NOT NULL,
        decision TEXT NOT NULL,
        reason_code TEXT NOT NULL,
        grant_id TEXT NOT NULL,
        grant_version INTEGER NOT NULL,
        parent_grant_id TEXT,
        parent_version INTEGER,
        actor_digest TEXT NOT NULL,
        recipient_digest TEXT NOT NULL,
        action_digest TEXT NOT NULL,
        policy_generation INTEGER NOT NULL,
        policy_bundle_sha256 TEXT NOT NULL,
        occurred_at_ms INTEGER NOT NULL,
        PRIMARY KEY (profile_id, seq)
    ) STRICT",
    "CREATE TRIGGER IF NOT EXISTS guanxi_grants_append_only_update
        BEFORE UPDATE ON guanxi_grants
        BEGIN SELECT RAISE(ABORT, 'grant registry is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS guanxi_grants_append_only_delete
        BEFORE DELETE ON guanxi_grants
        BEGIN SELECT RAISE(ABORT, 'grant registry is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS guanxi_grant_revocations_append_only_update
        BEFORE UPDATE ON guanxi_grant_revocations
        BEGIN SELECT RAISE(ABORT, 'grant revocations are append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS guanxi_grant_revocations_append_only_delete
        BEFORE DELETE ON guanxi_grant_revocations
        BEGIN SELECT RAISE(ABORT, 'grant revocations are append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS guanxi_grant_audit_append_only_update
        BEFORE UPDATE ON guanxi_grant_audit
        BEGIN SELECT RAISE(ABORT, 'grant audit is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS guanxi_grant_audit_append_only_delete
        BEFORE DELETE ON guanxi_grant_audit
        BEGIN SELECT RAISE(ABORT, 'grant audit is append-only'); END",
];

/// Trusted authority marker bound to one local profile.
///
/// Only the trusted local service may construct this value after authenticating the channel;
/// client DTOs never carry it. It is intentionally independent of grant/recipient identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAuthority {
    profile_id: String,
}

impl TrustedAuthority {
    /// Binds the trusted local service to a validated profile identifier.
    pub fn bind(profile_id: &str) -> Result<Self, StorageError> {
        if !is_clean_identifier(profile_id, MAX_ID_LEN) {
            return Err(deny("GRANT_INVALID_PROFILE_BINDING"));
        }
        Ok(Self {
            profile_id: profile_id.to_owned(),
        })
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
}

/// Immutable trusted binding of an actor/recipient to owner, profile, task, session, node,
/// executor version/artifact, and resource area.
///
/// Client-provided `grant_id`/`parent_task_id` alone can never construct this binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedActorBinding {
    pub owner_user_id: String,
    pub profile_id: String,
    pub project_id: Option<String>,
    pub session_id: String,
    pub task_id: String,
    pub node_id: String,
    pub area_id: String,
    pub recipient_id: String,
    pub executor_id: String,
    pub executor_version: String,
    pub artifact_sha256: String,
}

/// Local restrictions that are inherited monotonically by every descendant grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantConstraints {
    pub allowed_actions: Vec<ActionClass>,
    pub allowed_egress: Vec<EgressZone>,
    /// Strictest inherited data taint; a child can only keep or raise it.
    pub inherited_taint: TaintLevel,
    /// When true, only owner-local execution is admitted for the whole subtree.
    pub owner_local_only: bool,
    /// Transmission of `BankCard`/`GovIdDocument` is blocked unless the trusted root enabled it.
    pub allow_sensitive_transfer: bool,
    /// When false, this grant cannot issue children.
    pub can_delegate: bool,
}

/// Trusted root grant issued only by the local service (`#104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrantRequest {
    pub grant_id: String,
    pub binding: TrustedActorBinding,
    pub max_trust: TrustLevel,
    pub allowed_paths: Vec<String>,
    pub budget: BudgetEnvelope,
    pub expires_at_ms: Option<u64>,
    pub constraints: GrantConstraints,
}

/// Trusted request to attenuate an existing parent version into a child grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildGrantRequest {
    pub parent_grant_id: String,
    pub parent_version: u64,
    pub requested_grant_id: String,
    pub recipient: TrustedActorBinding,
    pub max_trust: TrustLevel,
    pub allowed_paths: Vec<String>,
    pub budget: BudgetEnvelope,
    pub expires_at_ms: Option<u64>,
    pub constraints: GrantConstraints,
}

/// Revocation kind. Both invalidate the affected subtree; cancellation is a distinct audit label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationKind {
    Revoked,
    Cancelled,
}

impl RevocationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Cancelled => "cancelled",
        }
    }

    pub(super) const fn audit_event_kind(self) -> &'static str {
        match self {
            Self::Revoked => "revoke",
            Self::Cancelled => "cancel",
        }
    }

    pub(super) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "revoked" => Some(Self::Revoked),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Trusted revocation request for a concrete immutable grant version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeGrantRequest {
    pub grant_id: String,
    pub expected_version: u64,
    pub kind: RevocationKind,
    pub reason_code: String,
}

/// Result of revocation; `already_revoked` is true for an idempotent repeat without new writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRevocation {
    pub grant_id: String,
    pub version: u64,
    pub kind: RevocationKind,
    pub revoked_at_ms: u64,
    pub reason_code: String,
    pub already_revoked: bool,
    pub audit_seq: Option<u64>,
}

/// Current policy generation and verified bundle digest supplied by the trusted policy store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBinding {
    pub generation: u64,
    pub bundle_sha256: String,
}

/// Trusted facts for one concrete action admission; every field comes from the trusted channel
/// and registry, never from an untrusted client envelope.
#[derive(Debug, Clone)]
pub struct TrustedActionRequest {
    pub binding: TrustedActorBinding,
    pub membership_revision: u64,
    pub grant_id: String,
    pub grant_version: u64,
    pub action_id: String,
    pub action_class: ActionClass,
    pub required_trust: TrustLevel,
    /// Canonical path string for file actions; concrete opaque target descriptor otherwise.
    pub target_resource: String,
    pub trusted_target_path: Option<PathBuf>,
    pub trusted_worktree_root: Option<PathBuf>,
    pub file_intent: Option<FileAccessIntent>,
    pub egress_zone: EgressZone,
    pub taint_level: TaintLevel,
    pub web_tainted: bool,
    pub sensitivity_class: Option<DataSensitivityClass>,
    pub target_origin: Option<String>,
    pub vault_refs: Vec<VaultRef>,
    pub is_owner_local: bool,
    pub peer_id: Option<String>,
    pub requested_budget: Option<BudgetEnvelope>,
    pub action_sha256: String,
}

/// Sanitized domain audit record. Contains only opaque identifiers, stable codes and one-way
/// digests; no raw paths, content, previews, or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAuditEvent {
    pub seq: u64,
    pub event_kind: String,
    pub decision: String,
    pub reason_code: String,
    pub grant_id: String,
    pub grant_version: u64,
    pub parent_grant_id: Option<String>,
    pub parent_version: Option<u64>,
    pub actor_digest: String,
    pub recipient_digest: String,
    pub action_digest: String,
    pub policy_generation: u64,
    pub policy_bundle_sha256: String,
    pub occurred_at_ms: u64,
}

/// Verified per-segment budget/validity limit captured from the chain of the current
/// admission transaction. `started_at_ms` is the segment grant's `issued_at_ms`; the list is
/// exposed in root-to-leaf order only to internal consumers (`#105` reserve, `#106` recheck).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantChainLimit {
    pub grant_id: String,
    pub grant_version: u64,
    pub limit: BudgetEnvelope,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
}

/// Verified domain-binding snapshot captured during `admit_grant_action_with_domain` for
/// internal consumption by `#105` (`bind_admitted_grant`).
///
/// `DestinationTrustStore` persistence and `binding_version` remain owned by `#106`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedDomainBinding {
    pub binding_id: String,
    pub max_budget: BudgetEnvelope,
    pub verified_at_ms: u64,
    pub expires_at_ms: u64,
    pub request_budget: BudgetEnvelope,
}

/// Non-reproducible admission result: private fields, no `Clone`, and at most one sealed
/// single-use [`VerifiedTarget`] handle for file actions. It is not a standalone effect permit:
/// `#106` must recheck revocation/cancellation immediately before the effect. Admission may only
/// be derived from a fresh domain call, never from terminal audit records, summaries, or forged
/// DTOs; callers must propagate domain errors with `?` inside their transaction.
pub struct AdmittedGrant {
    binding: TrustedActorBinding,
    grant_id: String,
    grant_version: u64,
    action_id: String,
    action_sha256: String,
    target_digest: String,
    policy: PolicyBinding,
    effective_taint: TaintLevel,
    egress_zone: EgressZone,
    audit_seq: u64,
    verified_target: Option<VerifiedTarget>,
    chain_limits: Vec<GrantChainLimit>,
    chain_sha256: [u8; 32],
    requested_budget: Option<BudgetEnvelope>,
    domain_binding: Option<AdmittedDomainBinding>,
}

impl AdmittedGrant {
    pub fn binding(&self) -> &TrustedActorBinding {
        &self.binding
    }

    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub const fn grant_version(&self) -> u64 {
        self.grant_version
    }

    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    pub fn action_sha256(&self) -> &str {
        &self.action_sha256
    }

    pub fn target_digest(&self) -> &str {
        &self.target_digest
    }

    pub fn policy(&self) -> &PolicyBinding {
        &self.policy
    }

    pub const fn effective_taint(&self) -> TaintLevel {
        self.effective_taint
    }

    pub const fn egress_zone(&self) -> EgressZone {
        self.egress_zone
    }

    pub const fn audit_seq(&self) -> u64 {
        self.audit_seq
    }

    /// Consumes and returns the sealed target handle once; never recreates an `Allow` from IDs.
    pub fn take_verified_target(&mut self) -> Option<VerifiedTarget> {
        self.verified_target.take()
    }

    /// Verified chain limits captured at admission time in root-to-leaf order. Never re-read
    /// from a client list or storage after the admission transaction.
    pub(crate) fn chain_limits(&self) -> &[GrantChainLimit] {
        &self.chain_limits
    }

    /// Deterministic domain-separated SHA-256 of the verified chain captured at admission.
    pub(crate) fn chain_sha256(&self) -> [u8; 32] {
        self.chain_sha256
    }

    /// Verified requested budget captured at admission time, if supplied by the action.
    pub(crate) const fn requested_budget(&self) -> Option<BudgetEnvelope> {
        self.requested_budget
    }

    /// Verified domain-binding snapshot captured at admission time (`ExternalWrite` only).
    pub(crate) fn domain_binding(&self) -> Option<&AdmittedDomainBinding> {
        self.domain_binding.as_ref()
    }
}

/// Creates the append-only grant tables and triggers inside the caller's transaction.
pub fn ensure_grant_schema(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    for ddl in DDL {
        tx.execute(ddl, &[])?;
    }
    Ok(())
}

/// Issues a trusted root grant version 1 after checking the active `#85` policy snapshot and
/// PolicyStore revocation state. Rejects duplicate IDs (even if previously revoked).
pub fn mint_root_grant(
    tx: &mut StorageTx<'_>,
    authorizer: &CedarAuthorizer,
    authority: &TrustedAuthority,
    request: &RootGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantAuditEvent, StorageError> {
    validate_policy(policy)?;
    validate_now(now_ms)?;
    validate_authority(authority)?;
    validate_root_request(request, authority, now_ms)?;
    let policy_snapshot = require_active_policy(authorizer, policy, now_ms)?;
    ensure_not_revoked_in_policy_store(&policy_snapshot, [request.grant_id.as_str()])?;
    require_current_profile(tx, &authority.profile_id)?;
    ensure_grant_schema(tx)?;
    ensure_grant_id_unused(tx, &authority.profile_id, &request.grant_id)?;
    let root_pins = resolve_root_pins(&request.allowed_paths)?;

    let stored = StoredGrant {
        version: 1,
        binding: request.binding.clone(),
        token: GrantToken {
            grant_id: request.grant_id.clone(),
            parent_grant_id: None,
            max_trust: request.max_trust,
            allowed_paths: request.allowed_paths.clone(),
            budget: request.budget,
            expires_at_ms: request.expires_at_ms,
        },
        root_pins,
        constraints: request.constraints.clone(),
        policy: policy.clone(),
        issued_at_ms: now_ms,
        parent: None,
    };
    validate_stored_grant(&stored)?;
    recheck_policy_before_mint(
        authorizer,
        policy,
        &policy_snapshot,
        &[request.grant_id.as_str()],
        now_ms,
    )?;
    insert_grant_row(tx, &stored)?;
    append_audit_event(
        tx,
        AuditInput {
            profile_id: &authority.profile_id,
            event_kind: "mint_root",
            decision: "recorded",
            reason_code: "ROOT_GRANT_ISSUED",
            grant_id: &stored.token.grant_id,
            grant_version: stored.version,
            parent_grant_id: None,
            parent_version: None,
            actor_digest: binding_actor_digest(&stored.binding),
            recipient_digest: binding_recipient_digest(&stored.binding),
            action_digest: none_digest(),
            policy,
            occurred_at_ms: now_ms,
        },
    )
}

/// Issues an attenuated child grant from an exact parent version after verifying caller identity,
/// delegation right, recipient binding, full chain in registry and PolicyStore `#85`, current
/// active policy snapshot, expiration, and uniqueness.
pub fn mint_child_grant(
    tx: &mut StorageTx<'_>,
    authorizer: &CedarAuthorizer,
    caller: &TrustedActorBinding,
    request: &ChildGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantAuditEvent, StorageError> {
    validate_binding(caller)?;
    validate_policy(policy)?;
    validate_now(now_ms)?;
    validate_child_request_shape(request, caller, now_ms)?;
    let policy_snapshot = require_active_policy(authorizer, policy, now_ms)?;
    require_current_profile(tx, &caller.profile_id)?;
    ensure_grant_schema(tx)?;

    let Some(parent) = load_grant_optional(
        tx,
        &caller.profile_id,
        &request.parent_grant_id,
        request.parent_version,
    )?
    else {
        return Err(deny("GRANT_PARENT_NOT_FOUND_OR_STALE_VERSION"));
    };

    if &parent.binding != caller {
        return Err(deny("GRANT_CALLER_NOT_BOUND_TO_PARENT"));
    }
    if !parent.constraints.can_delegate {
        return Err(deny("GRANT_DELEGATION_NOT_ALLOWED"));
    }
    let chain_ids = verify_chain(tx, &caller.profile_id, &parent, policy, now_ms)?;
    if chain_ids.grant_ids.len() >= MAX_CHAIN_DEPTH {
        return Err(deny("GRANT_CHAIN_TOO_DEEP"));
    }
    let checked_ids = chain_ids
        .grant_ids
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(request.requested_grant_id.as_str()))
        .collect::<Vec<_>>();
    ensure_not_revoked_in_policy_store(&policy_snapshot, checked_ids.iter().copied())?;
    ensure_trust_boundary_compatible(&parent.binding, &request.recipient)?;
    validate_constraints_attenuation(&parent.constraints, &request.constraints)?;

    let subgrant_request = SubgrantRequest {
        requested_grant_id: request.requested_grant_id.clone(),
        max_trust: request.max_trust,
        allowed_paths: request.allowed_paths.clone(),
        budget: request.budget,
        expires_at_ms: request.expires_at_ms,
    };
    let child_token = mint_subgrant(&parent.token, &subgrant_request)
        .map_err(|err| deny(policy_error_code(&err)))?;
    if child_token.parent_grant_id.as_deref() != Some(parent.token.grant_id.as_str()) {
        return Err(deny("GRANT_CHAIN_CORRUPT"));
    }

    ensure_grant_id_unused(tx, &caller.profile_id, &request.requested_grant_id)?;
    let root_pins = resolve_root_pins(&request.allowed_paths)?;
    let stored = StoredGrant {
        version: 1,
        binding: request.recipient.clone(),
        token: child_token,
        root_pins,
        constraints: request.constraints.clone(),
        policy: policy.clone(),
        issued_at_ms: now_ms,
        parent: Some((parent.token.grant_id.clone(), parent.version)),
    };
    validate_stored_grant(&stored)?;
    validate_parent_child(&stored, &parent)?;
    recheck_policy_before_mint(authorizer, policy, &policy_snapshot, &checked_ids, now_ms)?;
    insert_grant_row(tx, &stored)?;
    append_audit_event(
        tx,
        AuditInput {
            profile_id: &caller.profile_id,
            event_kind: "mint_subgrant",
            decision: "recorded",
            reason_code: "SUBGRANT_ISSUED",
            grant_id: &stored.token.grant_id,
            grant_version: stored.version,
            parent_grant_id: Some(&parent.token.grant_id),
            parent_version: Some(parent.version),
            actor_digest: binding_actor_digest(caller),
            recipient_digest: binding_recipient_digest(&stored.binding),
            action_digest: none_digest(),
            policy,
            occurred_at_ms: now_ms,
        },
    )
}

/// Revokes/cancels an exact grant version. Repeating revocation is a no-op that never revives or
/// deletes existing revocation state; revocation of one branch does not affect sibling branches.
/// Revocation never requires the active policy snapshot, so a stale policy binding cannot block
/// revoking a compromised or outdated grant.
pub fn revoke_grant(
    tx: &mut StorageTx<'_>,
    authority: &TrustedAuthority,
    request: &RevokeGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantRevocation, StorageError> {
    validate_authority(authority)?;
    validate_policy(policy)?;
    validate_now(now_ms)?;
    if !is_clean_identifier(&request.grant_id, MAX_GRANT_ID_LEN)
        || request.expected_version == 0
        || request.expected_version > MAX_SAFE_JS_INT
    {
        return Err(deny("GRANT_INVALID_REVOKE_REQUEST"));
    }
    validate_reason_code(&request.reason_code)?;
    require_current_profile(tx, &authority.profile_id)?;
    ensure_grant_schema(tx)?;

    let Some(grant) = load_grant_optional(
        tx,
        &authority.profile_id,
        &request.grant_id,
        request.expected_version,
    )?
    else {
        return Err(deny("GRANT_NOT_FOUND_OR_STALE_VERSION"));
    };
    if grant.binding.profile_id != authority.profile_id {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }

    if let Some(existing) = load_revocation(
        tx,
        &authority.profile_id,
        &grant.token.grant_id,
        grant.version,
    )? {
        return Ok(GrantRevocation {
            grant_id: grant.token.grant_id,
            version: grant.version,
            kind: existing.kind,
            revoked_at_ms: existing.revoked_at_ms,
            reason_code: existing.reason_code,
            already_revoked: true,
            audit_seq: None,
        });
    }

    tx.execute(
        &format!(
            "INSERT INTO {REVOCATIONS_TABLE}
             (profile_id, grant_id, version, kind, revoked_at_ms, reason_code,
              policy_generation, policy_bundle_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        ),
        &[
            SqlValue::Text(authority.profile_id.clone()),
            SqlValue::Text(grant.token.grant_id.clone()),
            SqlValue::Integer(i64_from_u64(grant.version)?),
            SqlValue::Text(request.kind.as_str().to_owned()),
            SqlValue::Integer(i64_from_u64(now_ms)?),
            SqlValue::Text(request.reason_code.clone()),
            SqlValue::Integer(i64_from_u64(policy.generation)?),
            SqlValue::Text(policy.bundle_sha256.clone()),
        ],
    )?;
    let audit = append_audit_event(
        tx,
        AuditInput {
            profile_id: &authority.profile_id,
            event_kind: request.kind.audit_event_kind(),
            decision: "recorded",
            reason_code: &request.reason_code,
            grant_id: &grant.token.grant_id,
            grant_version: grant.version,
            parent_grant_id: grant.parent.as_ref().map(|(id, _)| id.as_str()),
            parent_version: grant.parent.as_ref().map(|(_, version)| *version),
            actor_digest: field_digest("guanxi.grant.revoker.v1", &[&authority.profile_id]),
            recipient_digest: binding_recipient_digest(&grant.binding),
            action_digest: none_digest(),
            policy,
            occurred_at_ms: now_ms,
        },
    )?;
    Ok(GrantRevocation {
        grant_id: grant.token.grant_id,
        version: grant.version,
        kind: request.kind,
        revoked_at_ms: now_ms,
        reason_code: request.reason_code.clone(),
        already_revoked: false,
        audit_seq: Some(audit.seq),
    })
}

/// Admits one concrete action inside the caller's transaction.
///
/// Re-reads the full chain and registry from `tx` (never a cache), applies inherited taint via
/// [`PolicyRequestContext::effective_taint`], verifies the concrete path/descriptor with `#85`
/// Cedar and pinned root identity, and returns a non-reproducible [`AdmittedGrant`] carrying the
/// sealed target handle. No external effect is launched here; only read-only path metadata checks
/// run inside the caller's transaction.
///
/// This local path passes no domain pair and therefore rejects `ExternalWrite`; callers that
/// dispatch an external request must use the trusted-pair adapter
/// [`admit_grant_action_with_domain`] with `Some`.
pub fn admit_grant_action(
    tx: &mut StorageTx<'_>,
    authorizer: &Arc<CedarAuthorizer>,
    action: &TrustedActionRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<AdmittedGrant, StorageError> {
    admit_grant_action_with_domain(tx, authorizer, action, policy, now_ms, None)
}

/// Internal admission adapter adding the verified domain-binding/dispatch pair for `#85`.
///
/// `ExternalWrite` requires `Some((DomainBindingRecord, DomainDispatchFacts))`; the pair is
/// passed unchanged to `#85` (`DomainTrustProvider` and `TrustedActionFacts.domain_dispatch`)
/// and every mismatch with the current policy, owner/profile, origin, exact target, class,
/// peer scope, budget, or action facts is rejected before Cedar. All other actions reject a
/// supplied pair, so there is no fallback from `domain.send` to the weaker `external.write`
/// branch.
pub(crate) fn admit_grant_action_with_domain(
    tx: &mut StorageTx<'_>,
    authorizer: &Arc<CedarAuthorizer>,
    action: &TrustedActionRequest,
    policy: &PolicyBinding,
    now_ms: u64,
    domain: Option<(&DomainBindingRecord, &DomainDispatchFacts)>,
) -> Result<AdmittedGrant, StorageError> {
    validate_binding(&action.binding)?;
    validate_policy(policy)?;
    validate_now(now_ms)?;
    validate_action_request(action)?;
    require_current_profile(tx, &action.binding.profile_id)?;
    ensure_grant_schema(tx)?;
    let policy_snapshot = require_active_policy(authorizer, policy, now_ms)?;
    match domain {
        Some((binding_rec, dispatch)) => {
            validate_domain_dispatch_inputs(action, policy, binding_rec, dispatch)?;
        }
        None if action.action_class == ActionClass::ExternalWrite => {
            return Err(deny("GRANT_DOMAIN_BINDING_REQUIRED"));
        }
        None => {}
    }

    let Some(grant) = load_grant_optional(
        tx,
        &action.binding.profile_id,
        &action.grant_id,
        action.grant_version,
    )?
    else {
        return Err(deny("GRANT_NOT_FOUND_OR_STALE_VERSION"));
    };
    if grant.binding != action.binding {
        return Err(deny("GRANT_ACTOR_BINDING_MISMATCH"));
    }
    let VerifiedChain {
        grant_ids,
        limits: chain_limits,
        chain_sha256,
    } = verify_chain(tx, &action.binding.profile_id, &grant, policy, now_ms)?;
    for chain_grant_id in &grant_ids {
        if policy_snapshot.revocations.is_request_revoked(
            policy_snapshot.generation.bundle_version.as_str(),
            None,
            Some(chain_grant_id.as_str()),
            None,
            action.action_id.as_str(),
        ) {
            return Err(deny("GRANT_REVOKED"));
        }
    }

    if !grant
        .constraints
        .allowed_actions
        .contains(&action.action_class)
    {
        return Err(deny("GRANT_ACTION_NOT_ALLOWED"));
    }
    if !grant
        .constraints
        .allowed_egress
        .contains(&action.egress_zone)
    {
        return Err(deny("GRANT_EGRESS_NOT_ALLOWED"));
    }
    if grant.constraints.owner_local_only && (!action.is_owner_local || action.peer_id.is_some()) {
        return Err(deny("GRANT_OWNER_LOCAL_ONLY"));
    }
    if matches!(
        action.sensitivity_class,
        Some(DataSensitivityClass::BankCard | DataSensitivityClass::GovIdDocument)
    ) && !grant.constraints.allow_sensitive_transfer
    {
        return Err(deny("GRANT_SENSITIVE_TRANSFER_DENIED"));
    }
    if !grant.token.max_trust.can_delegate_to(action.required_trust) {
        return Err(deny("GRANT_TRUST_ESCALATION"));
    }
    if let Some(requested_budget) = action.requested_budget {
        if !requested_budget.is_js_safe()
            || !requested_budget.is_narrower_or_equal(&grant.token.budget)
        {
            return Err(deny("GRANT_BUDGET_ESCALATION"));
        }
    }

    let is_file_action = matches!(
        action.action_class,
        ActionClass::ReadOnly | ActionClass::DraftLocal | ActionClass::ReversibleWorktree
    );
    validate_action_target_shape(action, is_file_action)?;
    let pinned_roots = resolved_root_strings(&grant);
    if is_file_action && pinned_roots.is_empty() {
        return Err(deny("GRANT_ROOT_NOT_PINNED"));
    }

    let inherited_taint = strictest_taint(grant.constraints.inherited_taint, action.taint_level);
    let legacy_web_taint = if action.web_tainted {
        TaintLevel::UntrustedWeb
    } else {
        TaintLevel::CleanUserIntent
    };
    let combined_taint = strictest_taint(inherited_taint, legacy_web_taint);
    let context = PolicyRequestContext {
        grant_id: Some(grant.token.grant_id.clone()),
        web_tainted: action.web_tainted || combined_taint != TaintLevel::CleanUserIntent,
        taint_level: combined_taint,
        egress_zone: action.egress_zone,
        worktree_path: action
            .trusted_worktree_root
            .as_ref()
            .and_then(|p| p.to_str())
            .map(ToOwned::to_owned),
        canonical_target_path: action
            .trusted_target_path
            .as_ref()
            .and_then(|p| p.to_str())
            .map(ToOwned::to_owned),
        peer_id: action.peer_id.clone(),
        target_origin: action.target_origin.clone(),
        sensitivity_class: action.sensitivity_class,
        input_field_hint: None,
        input_text_preview: None,
    };
    let effective_taint = context.effective_taint();
    if effective_taint != combined_taint {
        return Err(deny("GRANT_TAINT_CONTEXT_INCONSISTENT"));
    }

    let task_id = TaskId::new(action.binding.task_id.clone())
        .map_err(|_| deny("GRANT_INVALID_TASK_BINDING"))?;
    let envelope = ActionEnvelope {
        action_id: action.action_id.clone(),
        task_id: task_id.clone(),
        action_class: action.action_class,
        required_trust: action.required_trust,
        target_resource: action.target_resource.clone(),
        vault_refs: action.vault_refs.clone(),
        context,
        action_sha256: action.action_sha256.clone(),
    };
    let owner = OwnerContext {
        user_id: grant.binding.owner_user_id.clone(),
        profile_id: grant.binding.profile_id.clone(),
        project_id: grant.binding.project_id.clone(),
        membership_revision: action.membership_revision,
        peer_id: action.peer_id.clone(),
        is_owner_local: action.is_owner_local,
    };
    let mut effective_token = grant.token.clone();
    effective_token.allowed_paths = pinned_roots.clone();
    let record = GrantRecord {
        grant: effective_token,
        owner_user_id: grant.binding.owner_user_id.clone(),
        profile_id: grant.binding.profile_id.clone(),
        project_id: grant.binding.project_id.clone(),
        revoked: false,
    };
    let facts = TrustedActionFacts {
        trusted_grant_id: Some(grant.token.grant_id.clone()),
        trusted_action_class: Some(action.action_class),
        trusted_required_trust: Some(action.required_trust),
        trusted_egress_zone: Some(action.egress_zone),
        trusted_taint_level: Some(effective_taint),
        taint_fact_present: true,
        trusted_sensitivity_class: action.sensitivity_class,
        trusted_target_path: action.trusted_target_path.clone(),
        trusted_worktree_root: action.trusted_worktree_root.clone(),
        trusted_target_origin: action.target_origin.clone(),
        file_intent: action.file_intent,
        domain_dispatch: domain.map(|(_, dispatch)| dispatch.clone()),
        expected_generation: Some(policy.generation),
        ..TrustedActionFacts::default()
    };

    let identity_provider: Arc<dyn IdentityProvider> =
        Arc::new(StaticIdentityProvider { task_id, owner });
    let grant_provider: Arc<dyn GrantProvider> = Arc::new(StaticGrantProvider { record });
    let domain_provider: Arc<dyn DomainTrustProvider> = Arc::new(StaticDomainProvider {
        record: domain.map(|(binding_rec, _)| binding_rec.clone()),
    });
    let secui_provider: Arc<dyn SecUiApprovalProvider> = Arc::new(NoSecUiProvider);
    let facts_provider: Arc<dyn ActionFactsProvider> = Arc::new(StaticFactsProvider {
        task_id: action.binding.task_id.clone(),
        facts,
    });
    let clock: Arc<dyn PolicyClock> = Arc::new(FixedClock { now_ms });
    let evaluator = DecisionPolicyEvaluator::with_clock(
        Arc::clone(authorizer),
        identity_provider,
        grant_provider,
        domain_provider,
        secui_provider,
        facts_provider,
        clock,
    );
    let eval = evaluator.evaluate_action(&envelope);
    if eval.outcome.code != PolicyOutcomeCode::Allow
        || eval.decision.effect != PolicyEffect::Allow
        || !eval.outcome.allow_execution
        || eval.outcome.generation != Some(policy.generation)
    {
        return Err(deny(&cedar_deny_code(&eval)));
    }
    let evaluator_target = eval.verified_target;
    if is_file_action && evaluator_target.is_none() {
        return Err(deny("VERIFIED_TARGET_MISSING"));
    }
    if !is_file_action && evaluator_target.is_some() {
        return Err(deny("UNEXPECTED_VERIFIED_TARGET"));
    }

    let post_snapshot = require_active_policy(authorizer, policy, now_ms)?;
    if post_snapshot.revocations.revocation_epoch != policy_snapshot.revocations.revocation_epoch
        || eval.outcome.revocation_epoch != policy_snapshot.revocations.revocation_epoch
    {
        return Err(deny("GRANT_REVOKED"));
    }
    if eval.outcome.bundle_version.as_deref()
        != Some(policy_snapshot.generation.bundle_version.as_str())
    {
        return Err(deny("GRANT_STALE_POLICY_OR_GENERATION"));
    }
    verify_root_pins_current(&grant)?;
    let verified_target = if is_file_action {
        let Some(target) = evaluator_target else {
            return Err(deny("VERIFIED_TARGET_MISSING"));
        };
        if !target.is_within_allowed_roots(&pinned_roots) {
            return Err(deny("GRANT_PATH_OUTSIDE_SCOPE"));
        }
        Some(target)
    } else {
        None
    };

    let admitted_domain_binding = match domain {
        Some((binding_rec, dispatch)) => {
            let max_budget = binding_rec
                .binding
                .max_budget
                .ok_or_else(|| deny("GRANT_DOMAIN_BUDGET_MISMATCH"))?;
            let expires_at_ms = binding_rec
                .binding
                .expires_at_ms
                .ok_or_else(|| deny("GRANT_DOMAIN_TTL_DENIED"))?;
            if !is_clean_identifier(&binding_rec.binding.binding_id, MAX_GRANT_ID_LEN)
                || binding_rec.binding.revoked
                || action.requested_budget != Some(dispatch.request_budget)
                || !max_budget.is_js_safe()
                || !dispatch.request_budget.is_js_safe()
                || !is_js_safe_u64(binding_rec.binding.verified_at_ms)
                || !is_js_safe_u64(expires_at_ms)
                || expires_at_ms <= binding_rec.binding.verified_at_ms
                || now_ms < binding_rec.binding.verified_at_ms
                || now_ms >= expires_at_ms
            {
                return Err(deny("GRANT_DOMAIN_BINDING_INCONSISTENT"));
            }
            Some(AdmittedDomainBinding {
                binding_id: binding_rec.binding.binding_id.clone(),
                max_budget,
                verified_at_ms: binding_rec.binding.verified_at_ms,
                expires_at_ms,
                request_budget: dispatch.request_budget,
            })
        }
        None if action.action_class == ActionClass::ExternalWrite => {
            return Err(deny("GRANT_DOMAIN_BINDING_REQUIRED"));
        }
        None => None,
    };

    let target_digest = field_digest("guanxi.grant.target.v1", &[&action.target_resource]);
    let action_digest = field_digest(
        "guanxi.grant.action.v1",
        &[&action.action_id, &action.action_sha256, &target_digest],
    );
    let audit = append_audit_event(
        tx,
        AuditInput {
            profile_id: &grant.binding.profile_id,
            event_kind: "admit",
            decision: "allow",
            reason_code: "CEDAR_ALLOW",
            grant_id: &grant.token.grant_id,
            grant_version: grant.version,
            parent_grant_id: grant.parent.as_ref().map(|(id, _)| id.as_str()),
            parent_version: grant.parent.as_ref().map(|(_, version)| *version),
            actor_digest: binding_actor_digest(&action.binding),
            recipient_digest: binding_recipient_digest(&grant.binding),
            action_digest,
            policy,
            occurred_at_ms: now_ms,
        },
    )?;

    let admitted = AdmittedGrant {
        binding: grant.binding.clone(),
        grant_id: grant.token.grant_id.clone(),
        grant_version: grant.version,
        action_id: action.action_id.clone(),
        action_sha256: action.action_sha256.clone(),
        target_digest,
        policy: policy.clone(),
        effective_taint,
        egress_zone: action.egress_zone,
        audit_seq: audit.seq,
        verified_target,
        chain_limits,
        chain_sha256,
        requested_budget: action.requested_budget,
        domain_binding: admitted_domain_binding,
    };
    validate_admitted_chain_facts(&admitted, chain_sha256, now_ms)?;
    Ok(admitted)
}

/// Loads one sanitized persisted audit event by sequence number (for restart/audit checks and
/// future `#102` shared-journal handoff).
pub fn load_grant_audit_event(
    tx: &mut StorageTx<'_>,
    authority: &TrustedAuthority,
    seq: u64,
) -> Result<GrantAuditEvent, StorageError> {
    validate_authority(authority)?;
    require_current_profile(tx, &authority.profile_id)?;
    ensure_grant_schema(tx)?;
    if seq == 0 || seq > MAX_SAFE_JS_INT {
        return Err(deny("GRANT_AUDIT_NOT_FOUND"));
    }
    let count = query_count(
        tx,
        &format!("SELECT COUNT(*) FROM {AUDIT_TABLE} WHERE profile_id = ?1 AND seq = ?2"),
        &[
            SqlValue::Text(authority.profile_id.clone()),
            SqlValue::Integer(i64_from_u64(seq)?),
        ],
    )?;
    if count != 1 {
        return Err(deny("GRANT_AUDIT_NOT_FOUND"));
    }
    let row = tx.query_row(
        &format!(
            "SELECT event_kind, decision, reason_code, grant_id, grant_version,
                    parent_grant_id, parent_version, actor_digest, recipient_digest,
                    action_digest, policy_generation, policy_bundle_sha256, occurred_at_ms
             FROM {AUDIT_TABLE} WHERE profile_id = ?1 AND seq = ?2"
        ),
        &[
            SqlValue::Text(authority.profile_id.clone()),
            SqlValue::Integer(i64_from_u64(seq)?),
        ],
    )?;
    let parent_grant_id = optional_text(&row, 5)?;
    let parent_version = optional_u64(&row, 6)?;
    if parent_grant_id.is_some() != parent_version.is_some() {
        return Err(corrupt());
    }
    let event = GrantAuditEvent {
        seq,
        event_kind: text(&row, 0)?,
        decision: text(&row, 1)?,
        reason_code: text(&row, 2)?,
        grant_id: text(&row, 3)?,
        grant_version: row_u64(&row, 4)?,
        parent_grant_id,
        parent_version,
        actor_digest: text(&row, 7)?,
        recipient_digest: text(&row, 8)?,
        action_digest: text(&row, 9)?,
        policy_generation: row_u64(&row, 10)?,
        policy_bundle_sha256: text(&row, 11)?,
        occurred_at_ms: row_u64(&row, 12)?,
    };
    validate_audit_event(&event)?;
    Ok(event)
}

pub(super) fn validate_audit_event(event: &GrantAuditEvent) -> Result<(), StorageError> {
    if !matches!(
        event.event_kind.as_str(),
        "mint_root" | "mint_subgrant" | "revoke" | "cancel" | "admit"
    ) || !matches!(event.decision.as_str(), "recorded" | "allow")
        || !is_reason_code(&event.reason_code)
        || !is_clean_identifier(&event.grant_id, MAX_GRANT_ID_LEN)
        || event.grant_version == 0
        || !is_lower_sha256_hex(&event.actor_digest)
        || !is_lower_sha256_hex(&event.recipient_digest)
        || !is_lower_sha256_hex(&event.action_digest)
        || event.policy_generation == 0
        || !is_lower_sha256_hex(&event.policy_bundle_sha256)
    {
        return Err(corrupt());
    }
    match (&event.parent_grant_id, event.parent_version) {
        (Some(id), Some(version)) if is_clean_identifier(id, MAX_GRANT_ID_LEN) && version > 0 => {}
        (None, None) => {}
        _ => return Err(corrupt()),
    }
    Ok(())
}

pub(super) fn validate_authority(authority: &TrustedAuthority) -> Result<(), StorageError> {
    if !is_clean_identifier(&authority.profile_id, MAX_ID_LEN) {
        return Err(deny("GRANT_INVALID_PROFILE_BINDING"));
    }
    Ok(())
}

pub(super) fn require_current_profile(
    tx: &mut StorageTx<'_>,
    expected_profile_id: &str,
) -> Result<(), StorageError> {
    let count = query_count(
        tx,
        &format!("SELECT COUNT(*) FROM {META_TABLE} WHERE singleton_id = 1"),
        &[],
    )?;
    if count != 1 {
        return Err(deny("GRANT_PROFILE_BINDING_UNAVAILABLE"));
    }
    let row = tx.query_row(
        &format!("SELECT profile_id FROM {META_TABLE} WHERE singleton_id = 1"),
        &[],
    )?;
    let actual = text(&row, 0)?;
    if !is_clean_identifier(&actual, MAX_ID_LEN) {
        return Err(corrupt());
    }
    if actual != expected_profile_id {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    Ok(())
}

pub(super) fn validate_policy(policy: &PolicyBinding) -> Result<(), StorageError> {
    if policy.generation == 0
        || !is_js_safe_u64(policy.generation)
        || !is_lower_sha256_hex(&policy.bundle_sha256)
    {
        return Err(deny("GRANT_INVALID_POLICY_BINDING"));
    }
    Ok(())
}

pub(super) fn validate_now(now_ms: u64) -> Result<(), StorageError> {
    if !is_js_safe_u64(now_ms) {
        return Err(deny("GRANT_INVALID_TIME"));
    }
    Ok(())
}

pub(super) fn validate_binding(binding: &TrustedActorBinding) -> Result<(), StorageError> {
    for value in [
        &binding.owner_user_id,
        &binding.profile_id,
        &binding.session_id,
        &binding.task_id,
        &binding.node_id,
        &binding.area_id,
        &binding.recipient_id,
        &binding.executor_id,
        &binding.executor_version,
    ] {
        if !is_clean_identifier(value, MAX_ID_LEN) {
            return Err(deny("GRANT_INVALID_ACTOR_BINDING"));
        }
    }
    if let Some(project) = &binding.project_id {
        if !is_clean_identifier(project, MAX_ID_LEN) {
            return Err(deny("GRANT_INVALID_ACTOR_BINDING"));
        }
    }
    if !is_lower_sha256_hex(&binding.artifact_sha256) {
        return Err(deny("GRANT_INVALID_ARTIFACT_BINDING"));
    }
    Ok(())
}

fn validate_constraints(constraints: &GrantConstraints) -> Result<(), StorageError> {
    if constraints.allowed_actions.len() > 6
        || constraints.allowed_egress.len() > 5
        || constraints
            .allowed_actions
            .iter()
            .enumerate()
            .any(|(i, a)| {
                constraints.allowed_actions[..i]
                    .iter()
                    .any(|prev| prev == a)
            })
        || constraints
            .allowed_egress
            .iter()
            .enumerate()
            .any(|(i, e)| constraints.allowed_egress[..i].iter().any(|prev| prev == e))
    {
        return Err(deny("GRANT_INVALID_CONSTRAINTS"));
    }
    Ok(())
}

fn validate_paths(paths: &[String]) -> Result<(), StorageError> {
    if paths.len() > MAX_PATH_LIST_LEN {
        return Err(deny("GRANT_TOO_MANY_PATHS"));
    }
    for path in paths {
        if path.len() > 4096 || !is_non_root_posix_path(path) {
            return Err(deny("GRANT_INVALID_PATH"));
        }
    }
    Ok(())
}

pub(super) fn resolve_root_pins(paths: &[String]) -> Result<Vec<RootPin>, StorageError> {
    paths.iter().map(|path| resolve_root_pin(path)).collect()
}

fn resolve_root_pin(path: &str) -> Result<RootPin, StorageError> {
    match fs::canonicalize(path) {
        Ok(canonical) => {
            let Some(canonical_str) = canonical.to_str() else {
                return Err(deny("GRANT_INVALID_PATH"));
            };
            if canonical_str.len() > 4096 || !is_non_root_posix_path(canonical_str) {
                return Err(deny("GRANT_INVALID_PATH"));
            }
            let (dev, ino) = open_canonical_identity(canonical_str)?;
            Ok(RootPin {
                canonical: Some(canonical_str.to_owned()),
                dev: Some(dev),
                ino: Some(ino),
            })
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => match fs::symlink_metadata(path) {
            Ok(_) => Err(deny("GRANT_INVALID_PATH")),
            Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => Ok(RootPin {
                canonical: None,
                dev: None,
                ino: None,
            }),
            Err(_) => Err(deny("GRANT_ROOT_UNVERIFIED")),
        },
        Err(_) => Err(deny("GRANT_ROOT_UNVERIFIED")),
    }
}

#[cfg(unix)]
fn open_canonical_identity(canonical: &str) -> Result<(u64, u64), StorageError> {
    let segments: Vec<&str> = canonical.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(deny("GRANT_INVALID_PATH"));
    }
    let root = CString::new("/").map_err(|_| deny("GRANT_INVALID_PATH"))?;
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(deny("GRANT_ROOT_UNVERIFIED"));
    }
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    for (index, segment) in segments.iter().enumerate() {
        let segment_c = CString::new(segment.as_bytes()).map_err(|_| deny("GRANT_INVALID_PATH"))?;
        let flags = if index + 1 == segments.len() {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        let fd = unsafe { libc::openat(current.as_raw_fd(), segment_c.as_ptr(), flags) };
        if fd < 0 {
            return Err(deny("GRANT_ROOT_UNVERIFIED"));
        }
        current = unsafe { File::from_raw_fd(fd) };
    }
    let meta = current
        .metadata()
        .map_err(|_| deny("GRANT_ROOT_UNVERIFIED"))?;
    if !meta.file_type().is_dir() && !meta.file_type().is_file() {
        return Err(deny("GRANT_ROOT_UNVERIFIED"));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn open_canonical_identity(_canonical: &str) -> Result<(u64, u64), StorageError> {
    Err(deny("GRANT_ROOT_UNVERIFIED"))
}

fn verify_root_pins_current(grant: &StoredGrant) -> Result<(), StorageError> {
    for pin in &grant.root_pins {
        let Some(canonical) = pin.canonical.as_deref() else {
            continue;
        };
        let (dev, ino) = open_canonical_identity(canonical)?;
        if pin.dev != Some(dev) || pin.ino != Some(ino) {
            return Err(deny("GRANT_ROOT_PIN_MISMATCH"));
        }
    }
    Ok(())
}

fn resolved_root_strings(grant: &StoredGrant) -> Vec<String> {
    grant
        .root_pins
        .iter()
        .filter_map(|pin| pin.canonical.clone())
        .collect()
}

fn validate_root_scope_attenuation(
    parent: &StoredGrant,
    child: &StoredGrant,
) -> Result<(), StorageError> {
    if child.token.allowed_paths.is_empty() {
        return Ok(());
    }
    for (child_index, child_path) in child.token.allowed_paths.iter().enumerate() {
        let child_pin = child.root_pins.get(child_index).ok_or_else(corrupt)?;
        let contained =
            parent
                .token
                .allowed_paths
                .iter()
                .enumerate()
                .any(|(parent_index, parent_path)| {
                    is_path_within_allowed(child_path, parent_path)
                        && parent
                            .root_pins
                            .get(parent_index)
                            .is_some_and(|parent_pin| pins_attenuated(parent_pin, child_pin))
                });
        if !contained {
            return Err(deny("GRANT_PATH_OUTSIDE_SCOPE"));
        }
    }
    Ok(())
}

fn pins_attenuated(parent: &RootPin, child: &RootPin) -> bool {
    match (&parent.canonical, &child.canonical) {
        (None, None) => true,
        // An unresolved child root (synthetic or not-yet-created path) has no pinned identity,
        // so file admission fails closed with `GRANT_ROOT_NOT_PINNED` even though lexical
        // attenuation from an existing parent was already verified by `mint_subgrant`.
        (Some(_), None) => true,
        (Some(parent_canonical), Some(child_canonical)) => {
            is_path_within_allowed(child_canonical, parent_canonical)
        }
        _ => false,
    }
}

pub(super) fn require_active_policy(
    authorizer: &CedarAuthorizer,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<PolicySnapshot, StorageError> {
    let snapshot = authorizer
        .active_snapshot(now_ms)
        .map_err(|_| deny("GRANT_STALE_POLICY_OR_GENERATION"))?;
    if snapshot.generation.generation != policy.generation
        || snapshot.generation.bundle_sha256 != policy.bundle_sha256
    {
        return Err(deny("GRANT_STALE_POLICY_OR_GENERATION"));
    }
    Ok(snapshot)
}

pub(super) fn recheck_policy_before_mint(
    authorizer: &CedarAuthorizer,
    policy: &PolicyBinding,
    initial: &PolicySnapshot,
    grant_ids: &[&str],
    now_ms: u64,
) -> Result<(), StorageError> {
    let current = require_active_policy(authorizer, policy, now_ms)?;
    if current.generation.bundle_version != initial.generation.bundle_version {
        return Err(deny("GRANT_STALE_POLICY_OR_GENERATION"));
    }
    if current.revocations.revocation_epoch != initial.revocations.revocation_epoch {
        return Err(deny("GRANT_REVOKED"));
    }
    ensure_not_revoked_in_policy_store(&current, grant_ids.iter().copied())
}

pub(super) fn ensure_not_revoked_in_policy_store<'a>(
    snapshot: &PolicySnapshot,
    grant_ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), StorageError> {
    for grant_id in grant_ids {
        if snapshot.revocations.is_request_revoked(
            snapshot.generation.bundle_version.as_str(),
            None,
            Some(grant_id),
            None,
            "",
        ) {
            return Err(deny("GRANT_REVOKED"));
        }
    }
    Ok(())
}

fn validate_budget(budget: &BudgetEnvelope) -> Result<(), StorageError> {
    if !budget.is_js_safe() {
        return Err(deny("GRANT_UNSAFE_INTEGER"));
    }
    Ok(())
}

fn validate_expiry(expires_at_ms: Option<u64>, now_ms: u64) -> Result<(), StorageError> {
    if let Some(exp) = expires_at_ms {
        if !is_js_safe_u64(exp) {
            return Err(deny("GRANT_UNSAFE_INTEGER"));
        }
        if now_ms >= exp {
            return Err(deny("GRANT_EXPIRED"));
        }
    }
    Ok(())
}

pub(super) fn validate_root_request(
    request: &RootGrantRequest,
    authority: &TrustedAuthority,
    now_ms: u64,
) -> Result<(), StorageError> {
    if !is_clean_identifier(&request.grant_id, MAX_GRANT_ID_LEN) {
        return Err(deny("GRANT_INVALID_ID"));
    }
    validate_binding(&request.binding)?;
    if request.binding.profile_id != authority.profile_id {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    validate_paths(&request.allowed_paths)?;
    validate_budget(&request.budget)?;
    validate_expiry(request.expires_at_ms, now_ms)?;
    validate_constraints(&request.constraints)
}

pub(super) fn validate_child_request_shape(
    request: &ChildGrantRequest,
    caller: &TrustedActorBinding,
    now_ms: u64,
) -> Result<(), StorageError> {
    if !is_clean_identifier(&request.parent_grant_id, MAX_GRANT_ID_LEN)
        || !is_clean_identifier(&request.requested_grant_id, MAX_GRANT_ID_LEN)
        || request.parent_version == 0
        || request.parent_version > MAX_SAFE_JS_INT
    {
        return Err(deny("GRANT_INVALID_CHILD_REQUEST"));
    }
    validate_binding(&request.recipient)?;
    if request.recipient.profile_id != caller.profile_id {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    validate_paths(&request.allowed_paths)?;
    validate_budget(&request.budget)?;
    validate_expiry(request.expires_at_ms, now_ms)?;
    validate_constraints(&request.constraints)
}

fn validate_action_request(action: &TrustedActionRequest) -> Result<(), StorageError> {
    if !is_clean_identifier(&action.grant_id, MAX_GRANT_ID_LEN)
        || action.grant_version == 0
        || action.grant_version > MAX_SAFE_JS_INT
        || !is_js_safe_u64(action.membership_revision)
        || !is_clean_identifier(&action.action_id, MAX_GRANT_ID_LEN)
        || !is_lower_sha256_hex(&action.action_sha256)
    {
        return Err(deny("GRANT_INVALID_ACTION_REQUEST"));
    }
    if let Some(peer) = &action.peer_id {
        if !is_clean_identifier(peer, MAX_ID_LEN) {
            return Err(deny("GRANT_INVALID_PEER_BINDING"));
        }
    }
    validate_target_descriptor(&action.target_resource)?;
    if let Some(budget) = action.requested_budget {
        validate_budget(&budget)?;
    }
    Ok(())
}

fn validate_domain_dispatch_inputs(
    action: &TrustedActionRequest,
    policy: &PolicyBinding,
    binding_rec: &DomainBindingRecord,
    dispatch: &DomainDispatchFacts,
) -> Result<(), StorageError> {
    if action.action_class != ActionClass::ExternalWrite {
        return Err(deny("GRANT_DOMAIN_ACTION_CLASS_MISMATCH"));
    }
    if action.egress_zone != EgressZone::AllowlistedExternal {
        return Err(deny("GRANT_DOMAIN_EGRESS_MISMATCH"));
    }
    if !action.is_owner_local || action.peer_id.is_some() {
        return Err(deny("GRANT_DOMAIN_PEER_SCOPE_MISMATCH"));
    }
    if binding_rec.binding.peer_scope != PeerTrustScope::OwnerLocalOnly
        || dispatch.peer_scope != PeerTrustScope::OwnerLocalOnly
    {
        return Err(deny("GRANT_DOMAIN_PEER_SCOPE_MISMATCH"));
    }
    if binding_rec.owner_user_id != action.binding.owner_user_id {
        return Err(deny("GRANT_DOMAIN_OWNER_MISMATCH"));
    }
    if binding_rec.profile_id != action.binding.profile_id {
        return Err(deny("GRANT_DOMAIN_PROFILE_MISMATCH"));
    }
    if binding_rec.binding.origin != dispatch.target_origin
        || action.target_origin.as_deref() != Some(dispatch.target_origin.as_str())
    {
        return Err(deny("GRANT_DOMAIN_ORIGIN_MISMATCH"));
    }
    let expected_target = format!("{}{}", dispatch.target_origin, dispatch.path);
    if action.target_resource != expected_target {
        return Err(deny("GRANT_DOMAIN_TARGET_MISMATCH"));
    }
    if action.sensitivity_class != Some(dispatch.sensitivity_class) {
        return Err(deny("GRANT_DOMAIN_CLASS_MISMATCH"));
    }
    if binding_rec.binding.policy_sha256.as_deref() != Some(policy.bundle_sha256.as_str())
        || dispatch.policy_sha256 != policy.bundle_sha256
    {
        return Err(deny("GRANT_STALE_POLICY_OR_GENERATION"));
    }
    if action.requested_budget != Some(dispatch.request_budget) {
        return Err(deny("GRANT_DOMAIN_BUDGET_MISMATCH"));
    }
    validate_budget(&dispatch.request_budget)?;
    Ok(())
}

fn validate_action_target_shape(
    action: &TrustedActionRequest,
    is_file_action: bool,
) -> Result<(), StorageError> {
    if is_file_action {
        let Some(path) = &action.trusted_target_path else {
            return Err(deny("GRANT_TRUSTED_PATH_MISSING"));
        };
        let Some(path_str) = path.to_str() else {
            return Err(deny("GRANT_INVALID_PATH"));
        };
        if path_str != action.target_resource
            || path_str.len() > 4096
            || !is_safe_posix_path(path_str)
            || !is_non_root_posix_path(path_str)
        {
            return Err(deny("GRANT_DESCRIPTOR_MISMATCH"));
        }
        if let Some(root) = &action.trusted_worktree_root {
            let Some(root_str) = root.to_str() else {
                return Err(deny("GRANT_INVALID_WORKTREE"));
            };
            if !is_non_root_posix_path(root_str) {
                return Err(deny("GRANT_INVALID_WORKTREE"));
            }
        }
        match action.action_class {
            ActionClass::ReadOnly => {
                if matches!(
                    action.file_intent,
                    Some(FileAccessIntent::WriteExisting | FileAccessIntent::CreateNew)
                ) {
                    return Err(deny("GRANT_WRONG_FILE_INTENT"));
                }
            }
            ActionClass::DraftLocal | ActionClass::ReversibleWorktree => {
                if !matches!(action.file_intent, Some(FileAccessIntent::WriteExisting)) {
                    return Err(deny("GRANT_WRONG_FILE_INTENT"));
                }
                if action.trusted_worktree_root.is_none() {
                    return Err(deny("GRANT_WORKTREE_MISSING"));
                }
            }
            _ => return Err(deny("GRANT_INVALID_ACTION_CLASS")),
        }
    } else if action.trusted_target_path.is_some()
        || action.trusted_worktree_root.is_some()
        || action.file_intent.is_some()
    {
        return Err(deny("GRANT_UNEXPECTED_FILE_TARGET"));
    }
    Ok(())
}

fn validate_target_descriptor(value: &str) -> Result<(), StorageError> {
    if value.is_empty()
        || value.len() > 4096
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(deny("GRANT_INVALID_TARGET_DESCRIPTOR"));
    }
    Ok(())
}

fn ensure_trust_boundary_compatible(
    parent: &TrustedActorBinding,
    child: &TrustedActorBinding,
) -> Result<(), StorageError> {
    if parent.owner_user_id != child.owner_user_id
        || parent.profile_id != child.profile_id
        || parent.project_id != child.project_id
        || parent.session_id != child.session_id
        || parent.task_id != child.task_id
        || parent.node_id != child.node_id
        || parent.area_id != child.area_id
    {
        return Err(deny("GRANT_TRUST_BOUNDARY_MISMATCH"));
    }
    Ok(())
}

fn validate_constraints_attenuation(
    parent: &GrantConstraints,
    child: &GrantConstraints,
) -> Result<(), StorageError> {
    validate_constraints(child)?;
    if taint_rank(child.inherited_taint) < taint_rank(parent.inherited_taint) {
        return Err(deny("GRANT_TAINT_ESCALATION"));
    }
    if parent.owner_local_only && !child.owner_local_only {
        return Err(deny("GRANT_OWNER_LOCAL_ESCALATION"));
    }
    if !parent.allow_sensitive_transfer && child.allow_sensitive_transfer {
        return Err(deny("GRANT_SENSITIVE_TRANSFER_ESCALATION"));
    }
    if !parent.can_delegate && child.can_delegate {
        return Err(deny("GRANT_DELEGATION_ESCALATION"));
    }
    if !child
        .allowed_actions
        .iter()
        .all(|action| parent.allowed_actions.contains(action))
    {
        return Err(deny("GRANT_ACTION_ESCALATION"));
    }
    if !child
        .allowed_egress
        .iter()
        .all(|egress| parent.allowed_egress.contains(egress))
    {
        return Err(deny("GRANT_EGRESS_ESCALATION"));
    }
    Ok(())
}

fn validate_stored_grant(grant: &StoredGrant) -> Result<(), StorageError> {
    validate_binding(&grant.binding)?;
    validate_policy(&grant.policy)?;
    validate_now(grant.issued_at_ms)?;
    validate_budget(&grant.token.budget)?;
    validate_paths(&grant.token.allowed_paths)?;
    validate_constraints(&grant.constraints)?;
    if grant.root_pins.len() != grant.token.allowed_paths.len() {
        return Err(corrupt());
    }
    for pin in &grant.root_pins {
        match (&pin.canonical, pin.dev, pin.ino) {
            (None, None, None) => {}
            (Some(canonical), Some(_), Some(_))
                if canonical.len() <= 4096 && is_non_root_posix_path(canonical) => {}
            _ => return Err(corrupt()),
        }
    }
    if !is_clean_identifier(&grant.token.grant_id, MAX_GRANT_ID_LEN)
        || grant.version == 0
        || grant.version > MAX_SAFE_JS_INT
    {
        return Err(corrupt());
    }
    if grant
        .token
        .expires_at_ms
        .is_some_and(|exp| !is_js_safe_u64(exp) || exp <= grant.issued_at_ms)
    {
        return Err(corrupt());
    }
    match (&grant.parent, &grant.token.parent_grant_id) {
        (None, None) => {}
        (Some((parent_id, parent_version)), Some(token_parent))
            if is_clean_identifier(parent_id, MAX_GRANT_ID_LEN)
                && *parent_version > 0
                && *parent_version <= MAX_SAFE_JS_INT
                && token_parent == parent_id =>
        {
            if parent_id == &grant.token.grant_id {
                return Err(deny("GRANT_CHAIN_CYCLE"));
            }
        }
        _ => return Err(corrupt()),
    }
    Ok(())
}

fn validate_parent_child(child: &StoredGrant, parent: &StoredGrant) -> Result<(), StorageError> {
    match child.parent.as_ref() {
        Some((parent_id, parent_version))
            if parent_id == &parent.token.grant_id && *parent_version == parent.version => {}
        _ => return Err(deny("GRANT_CHAIN_CORRUPT")),
    }
    if child.token.parent_grant_id.as_deref() != Some(parent.token.grant_id.as_str()) {
        return Err(deny("GRANT_CHAIN_CORRUPT"));
    }
    if !parent.constraints.can_delegate {
        return Err(deny("GRANT_DELEGATION_NOT_ALLOWED"));
    }
    if child.issued_at_ms < parent.issued_at_ms {
        return Err(deny("GRANT_CHAIN_CORRUPT"));
    }
    ensure_trust_boundary_compatible(&parent.binding, &child.binding)?;
    validate_constraints_attenuation(&parent.constraints, &child.constraints)?;
    validate_root_scope_attenuation(parent, child)?;

    let reconstructed = SubgrantRequest {
        requested_grant_id: child.token.grant_id.clone(),
        max_trust: child.token.max_trust,
        allowed_paths: child.token.allowed_paths.clone(),
        budget: child.token.budget,
        expires_at_ms: child.token.expires_at_ms,
    };
    let expected = mint_subgrant(&parent.token, &reconstructed)
        .map_err(|_| deny("GRANT_CHAIN_ATTENUATION_CORRUPT"))?;
    if expected != child.token {
        return Err(deny("GRANT_CHAIN_ATTENUATION_CORRUPT"));
    }
    Ok(())
}

pub(super) fn verify_chain(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    leaf: &StoredGrant,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<VerifiedChain, StorageError> {
    let mut visited: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut chain = Vec::new();
    let mut nodes = Vec::new();
    let mut current = leaf.clone();
    let mut depth = 0usize;
    loop {
        if depth >= MAX_CHAIN_DEPTH {
            return Err(deny("GRANT_CHAIN_TOO_DEEP"));
        }
        depth += 1;
        if current.binding.profile_id != profile_id {
            return Err(deny("GRANT_PROFILE_MISMATCH"));
        }
        let key = (current.token.grant_id.clone(), current.version);
        if !visited.insert(key) {
            return Err(deny("GRANT_CHAIN_CYCLE"));
        }
        chain.push(current.token.grant_id.clone());
        if current.policy != *policy {
            return Err(deny("GRANT_STALE_POLICY_OR_GENERATION"));
        }
        if now_ms < current.issued_at_ms {
            return Err(deny("GRANT_NOT_YET_VALID"));
        }
        if current.token.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
            return Err(deny("GRANT_EXPIRED"));
        }
        if load_revocation(tx, profile_id, &current.token.grant_id, current.version)?.is_some() {
            return Err(deny("GRANT_REVOKED"));
        }
        verify_root_pins_current(&current)?;
        nodes.push(VerifiedChainNode {
            grant_id: current.token.grant_id.clone(),
            version: current.version,
            record_sha256: compute_grant_row_digest(&current)?,
            limit: current.token.budget,
            started_at_ms: current.issued_at_ms,
            expires_at_ms: current.token.expires_at_ms,
        });

        let Some((parent_id, parent_version)) = current.parent.clone() else {
            if current.token.parent_grant_id.is_some() {
                return Err(corrupt());
            }
            nodes.reverse();
            let limits = nodes.iter().map(chain_limit_from_node).collect();
            let chain_sha256 = compute_chain_sha256(profile_id, &nodes);
            return Ok(VerifiedChain {
                grant_ids: chain,
                limits,
                chain_sha256,
            });
        };
        if visited.contains(&(parent_id.clone(), parent_version)) {
            return Err(deny("GRANT_CHAIN_CYCLE"));
        }
        let Some(parent) = load_grant_optional(tx, profile_id, &parent_id, parent_version)? else {
            return Err(deny("GRANT_ANCESTOR_MISSING"));
        };
        validate_parent_child(&current, &parent)?;
        current = parent;
    }
}

#[derive(Debug)]
pub(super) struct VerifiedChain {
    pub(super) grant_ids: Vec<String>,
    limits: Vec<GrantChainLimit>,
    chain_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct VerifiedChainNode {
    grant_id: String,
    version: u64,
    record_sha256: String,
    limit: BudgetEnvelope,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
}

fn chain_limit_from_node(node: &VerifiedChainNode) -> GrantChainLimit {
    GrantChainLimit {
        grant_id: node.grant_id.clone(),
        grant_version: node.version,
        limit: node.limit,
        started_at_ms: node.started_at_ms,
        expires_at_ms: node.expires_at_ms,
    }
}

fn compute_chain_sha256(profile_id: &str, nodes_root_to_leaf: &[VerifiedChainNode]) -> [u8; 32] {
    let mut writer = CanonicalWriter::new(b"guanxi.grant.chain.v1\0");
    writer.write_str(profile_id);
    writer.write_u64(nodes_root_to_leaf.len() as u64);
    for node in nodes_root_to_leaf {
        writer.write_str(&node.grant_id);
        writer.write_u64(node.version);
        writer.write_str(&node.record_sha256);
    }
    writer.finish_sha256()
}

fn validate_admitted_chain_facts(
    admitted: &AdmittedGrant,
    expected_chain_sha256: [u8; 32],
    now_ms: u64,
) -> Result<(), StorageError> {
    let limits = admitted.chain_limits();
    if limits.is_empty() {
        return Err(corrupt());
    }
    let mut prev_started_at_ms = 0u64;
    for limit in limits {
        if !is_clean_identifier(&limit.grant_id, MAX_GRANT_ID_LEN)
            || limit.grant_version == 0
            || !is_js_safe_u64(limit.grant_version)
            || !is_js_safe_u64(limit.started_at_ms)
            || limit.started_at_ms < prev_started_at_ms
            || now_ms < limit.started_at_ms
            || limit.expires_at_ms.is_some_and(|exp| {
                !is_js_safe_u64(exp) || exp <= limit.started_at_ms || now_ms >= exp
            })
        {
            return Err(corrupt());
        }
        prev_started_at_ms = limit.started_at_ms;
        validate_budget(&limit.limit)?;
    }
    let leaf = limits.last().ok_or_else(corrupt)?;
    if leaf.grant_id != admitted.grant_id()
        || leaf.grant_version != admitted.grant_version()
        || admitted.chain_sha256() != expected_chain_sha256
    {
        return Err(corrupt());
    }
    if let Some(requested_budget) = admitted.requested_budget() {
        validate_budget(&requested_budget)?;
        if !requested_budget.is_narrower_or_equal(&leaf.limit) {
            return Err(corrupt());
        }
    }
    if let Some(domain) = admitted.domain_binding() {
        if !is_clean_identifier(&domain.binding_id, MAX_GRANT_ID_LEN)
            || !is_js_safe_u64(domain.verified_at_ms)
            || !is_js_safe_u64(domain.expires_at_ms)
            || domain.expires_at_ms <= domain.verified_at_ms
            || now_ms < domain.verified_at_ms
            || now_ms >= domain.expires_at_ms
            || admitted.requested_budget() != Some(domain.request_budget)
        {
            return Err(corrupt());
        }
        validate_budget(&domain.max_budget)?;
        validate_budget(&domain.request_budget)?;
        if !domain
            .request_budget
            .is_narrower_or_equal(&domain.max_budget)
        {
            return Err(corrupt());
        }
    }
    Ok(())
}

fn ensure_grant_id_unused(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    grant_id: &str,
) -> Result<(), StorageError> {
    let count = query_count(
        tx,
        &format!("SELECT COUNT(*) FROM {GRANTS_TABLE} WHERE profile_id = ?1 AND grant_id = ?2"),
        &[
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(grant_id.to_owned()),
        ],
    )?;
    if count != 0 {
        return Err(deny("GRANT_ID_ALREADY_EXISTS"));
    }
    Ok(())
}

fn insert_grant_row(tx: &mut StorageTx<'_>, grant: &StoredGrant) -> Result<(), StorageError> {
    let allowed_paths_json = serde_json::to_string(&grant.token.allowed_paths)
        .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let allowed_actions_json = serde_json::to_string(&grant.constraints.allowed_actions)
        .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let allowed_egress_json = serde_json::to_string(&grant.constraints.allowed_egress)
        .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let allowed_root_pins_json =
        serde_json::to_string(&grant.root_pins).map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let digest = compute_grant_row_digest(grant)?;
    let parent_grant_param = match grant.parent.as_ref() {
        Some((id, _)) => SqlValue::Text(id.clone()),
        None => SqlValue::Null,
    };
    let parent_version_param = match grant.parent.as_ref() {
        Some((_, version)) => SqlValue::Integer(i64_from_u64(*version)?),
        None => SqlValue::Null,
    };
    let expires_param = match grant.token.expires_at_ms {
        Some(value) => SqlValue::Integer(i64_from_u64(value)?),
        None => SqlValue::Null,
    };
    let params = [
        SqlValue::Text(grant.binding.profile_id.clone()),
        SqlValue::Text(grant.token.grant_id.clone()),
        SqlValue::Integer(i64_from_u64(grant.version)?),
        parent_grant_param,
        parent_version_param,
        SqlValue::Text(grant.binding.owner_user_id.clone()),
        grant
            .binding
            .project_id
            .clone()
            .map_or(SqlValue::Null, SqlValue::Text),
        SqlValue::Text(grant.binding.session_id.clone()),
        SqlValue::Text(grant.binding.task_id.clone()),
        SqlValue::Text(grant.binding.node_id.clone()),
        SqlValue::Text(grant.binding.area_id.clone()),
        SqlValue::Text(grant.binding.recipient_id.clone()),
        SqlValue::Text(grant.binding.executor_id.clone()),
        SqlValue::Text(grant.binding.executor_version.clone()),
        SqlValue::Text(grant.binding.artifact_sha256.clone()),
        SqlValue::Integer(i64::from(grant.token.max_trust as u8)),
        SqlValue::Text(allowed_paths_json),
        SqlValue::Integer(i64_from_u64(grant.token.budget.max_usd_micros)?),
        SqlValue::Integer(i64_from_u64(grant.token.budget.max_tokens)?),
        SqlValue::Integer(i64_from_u64(grant.token.budget.max_wall_time_ms)?),
        SqlValue::Integer(i64::from(grant.token.budget.max_steps)),
        expires_param,
        SqlValue::Text(allowed_actions_json),
        SqlValue::Text(allowed_egress_json),
        SqlValue::Integer(i64::from(taint_rank(grant.constraints.inherited_taint))),
        SqlValue::Integer(bool_i64(grant.constraints.owner_local_only)),
        SqlValue::Integer(bool_i64(grant.constraints.allow_sensitive_transfer)),
        SqlValue::Integer(bool_i64(grant.constraints.can_delegate)),
        SqlValue::Integer(i64_from_u64(grant.policy.generation)?),
        SqlValue::Text(grant.policy.bundle_sha256.clone()),
        SqlValue::Integer(i64_from_u64(grant.issued_at_ms)?),
        SqlValue::Text(digest),
        SqlValue::Text(allowed_root_pins_json),
    ];
    tx.execute(
        &format!(
            "INSERT INTO {GRANTS_TABLE} (
                profile_id, grant_id, version, parent_grant_id, parent_version,
                owner_user_id, project_id, session_id, task_id, node_id, area_id,
                recipient_id, executor_id, executor_version, artifact_sha256,
                max_trust, allowed_paths_json, max_usd_micros, max_tokens,
                max_wall_time_ms, max_steps, expires_at_ms, allowed_actions_json,
                allowed_egress_json, inherited_taint, owner_local_only,
                allow_sensitive_transfer, can_delegate, policy_generation,
                policy_bundle_sha256, issued_at_ms, record_sha256, allowed_root_pins_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26,
                ?27, ?28, ?29, ?30, ?31, ?32, ?33
             )"
        ),
        &params,
    )?;
    Ok(())
}

pub(super) fn load_grant_optional(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    grant_id: &str,
    version: u64,
) -> Result<Option<StoredGrant>, StorageError> {
    let count = query_count(
        tx,
        &format!(
            "SELECT COUNT(*) FROM {GRANTS_TABLE}
             WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3"
        ),
        &[
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(grant_id.to_owned()),
            SqlValue::Integer(i64_from_u64(version)?),
        ],
    )?;
    if count == 0 {
        return Ok(None);
    }
    if count != 1 {
        return Err(corrupt());
    }
    let row = tx.query_row(
        &format!(
            "SELECT version, parent_grant_id, parent_version, owner_user_id, project_id,
                    session_id, task_id, node_id, area_id, recipient_id, executor_id,
                    executor_version, artifact_sha256, max_trust, allowed_paths_json,
                    max_usd_micros, max_tokens, max_wall_time_ms, max_steps, expires_at_ms,
                    allowed_actions_json, allowed_egress_json, inherited_taint,
                    owner_local_only, allow_sensitive_transfer, can_delegate,
                    policy_generation, policy_bundle_sha256, issued_at_ms, record_sha256,
                    allowed_root_pins_json
             FROM {GRANTS_TABLE}
             WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3"
        ),
        &[
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(grant_id.to_owned()),
            SqlValue::Integer(i64_from_u64(version)?),
        ],
    )?;
    let stored = parse_grant_row(&row, profile_id, grant_id)?;
    let row_digest = text(&row, 29)?;
    if compute_grant_row_digest(&stored)? != row_digest {
        return Err(corrupt());
    }
    Ok(Some(stored))
}

fn parse_grant_row(
    row: &SqlRow,
    profile_id: &str,
    grant_id: &str,
) -> Result<StoredGrant, StorageError> {
    let stored_version = row_u64(row, 0)?;
    let parent_grant_id = optional_text(row, 1)?;
    let parent_version = optional_u64(row, 2)?;
    if parent_grant_id.is_some() != parent_version.is_some() {
        return Err(corrupt());
    }
    let parent = match (parent_grant_id, parent_version) {
        (Some(id), Some(version)) => Some((id, version)),
        (None, None) => None,
        _ => return Err(corrupt()),
    };
    let binding = TrustedActorBinding {
        owner_user_id: text(row, 3)?,
        profile_id: profile_id.to_owned(),
        project_id: optional_text(row, 4)?,
        session_id: text(row, 5)?,
        task_id: text(row, 6)?,
        node_id: text(row, 7)?,
        area_id: text(row, 8)?,
        recipient_id: text(row, 9)?,
        executor_id: text(row, 10)?,
        executor_version: text(row, 11)?,
        artifact_sha256: text(row, 12)?,
    };
    let max_trust = parse_trust(row, 13)?;
    let allowed_paths_json = text(row, 14)?;
    let allowed_paths: Vec<String> = parse_json(&allowed_paths_json)?;
    let budget = BudgetEnvelope {
        max_usd_micros: row_u64(row, 15)?,
        max_tokens: row_u64(row, 16)?,
        max_wall_time_ms: row_u64(row, 17)?,
        max_steps: u32::try_from(row_u64(row, 18)?).map_err(|_| corrupt())?,
    };
    let expires_at_ms = optional_u64(row, 19)?;
    let allowed_actions_json = text(row, 20)?;
    let allowed_actions: Vec<ActionClass> = parse_json(&allowed_actions_json)?;
    let allowed_egress_json = text(row, 21)?;
    let allowed_egress: Vec<EgressZone> = parse_json(&allowed_egress_json)?;
    let inherited_taint = parse_taint(row, 22)?;
    let owner_local_only = parse_bool(row, 23)?;
    let allow_sensitive_transfer = parse_bool(row, 24)?;
    let can_delegate = parse_bool(row, 25)?;
    let policy = PolicyBinding {
        generation: row_u64(row, 26)?,
        bundle_sha256: text(row, 27)?,
    };
    let issued_at_ms = row_u64(row, 28)?;
    let root_pins: Vec<RootPin> = parse_json(&text(row, 30)?)?;
    let token_parent = parent.as_ref().map(|(id, _)| id.clone());
    let stored = StoredGrant {
        version: stored_version,
        binding,
        token: GrantToken {
            grant_id: grant_id.to_owned(),
            parent_grant_id: token_parent,
            max_trust,
            allowed_paths,
            budget,
            expires_at_ms,
        },
        root_pins,
        constraints: GrantConstraints {
            allowed_actions,
            allowed_egress,
            inherited_taint,
            owner_local_only,
            allow_sensitive_transfer,
            can_delegate,
        },
        policy,
        issued_at_ms,
        parent,
    };
    validate_stored_grant(&stored)?;
    Ok(stored)
}

pub(super) fn load_revocation(
    tx: &mut StorageTx<'_>,
    profile_id: &str,
    grant_id: &str,
    version: u64,
) -> Result<Option<LoadedRevocation>, StorageError> {
    let count = query_count(
        tx,
        &format!(
            "SELECT COUNT(*) FROM {REVOCATIONS_TABLE}
             WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3"
        ),
        &[
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(grant_id.to_owned()),
            SqlValue::Integer(i64_from_u64(version)?),
        ],
    )?;
    if count == 0 {
        return Ok(None);
    }
    if count != 1 {
        return Err(corrupt());
    }
    let row = tx.query_row(
        &format!(
            "SELECT kind, revoked_at_ms, reason_code, policy_generation, policy_bundle_sha256
             FROM {REVOCATIONS_TABLE}
             WHERE profile_id = ?1 AND grant_id = ?2 AND version = ?3"
        ),
        &[
            SqlValue::Text(profile_id.to_owned()),
            SqlValue::Text(grant_id.to_owned()),
            SqlValue::Integer(i64_from_u64(version)?),
        ],
    )?;
    let kind_raw = text(&row, 0)?;
    let kind = RevocationKind::parse(&kind_raw).ok_or_else(corrupt)?;
    let revoked_at_ms = row_u64(&row, 1)?;
    let reason_code = text(&row, 2)?;
    let policy_generation = row_u64(&row, 3)?;
    let policy_bundle_sha256 = text(&row, 4)?;
    if !is_reason_code(&reason_code)
        || policy_generation == 0
        || !is_lower_sha256_hex(&policy_bundle_sha256)
    {
        return Err(corrupt());
    }
    Ok(Some(LoadedRevocation {
        kind,
        revoked_at_ms,
        reason_code,
    }))
}

fn append_audit_event(
    tx: &mut StorageTx<'_>,
    input: AuditInput<'_>,
) -> Result<GrantAuditEvent, StorageError> {
    let next_row = tx.query_row(
        &format!("SELECT COALESCE(MAX(seq), 0) + 1 FROM {AUDIT_TABLE} WHERE profile_id = ?1"),
        &[SqlValue::Text(input.profile_id.to_owned())],
    )?;
    let seq_i64 = next_row.get_i64(0)?;
    let seq = u64::try_from(seq_i64).map_err(|_| corrupt())?;
    if seq == 0 || !is_js_safe_u64(seq) {
        return Err(deny("GRANT_AUDIT_SEQUENCE_EXHAUSTED"));
    }
    let event = GrantAuditEvent {
        seq,
        event_kind: input.event_kind.to_owned(),
        decision: input.decision.to_owned(),
        reason_code: input.reason_code.to_owned(),
        grant_id: input.grant_id.to_owned(),
        grant_version: input.grant_version,
        parent_grant_id: input.parent_grant_id.map(ToOwned::to_owned),
        parent_version: input.parent_version,
        actor_digest: input.actor_digest,
        recipient_digest: input.recipient_digest,
        action_digest: input.action_digest,
        policy_generation: input.policy.generation,
        policy_bundle_sha256: input.policy.bundle_sha256.clone(),
        occurred_at_ms: input.occurred_at_ms,
    };
    validate_audit_event(&event)?;
    let parent_grant_param = match event.parent_grant_id {
        Some(ref value) => SqlValue::Text(value.clone()),
        None => SqlValue::Null,
    };
    let parent_version_param = match event.parent_version {
        Some(value) => SqlValue::Integer(i64_from_u64(value)?),
        None => SqlValue::Null,
    };
    tx.execute(
        &format!(
            "INSERT INTO {AUDIT_TABLE} (
                profile_id, seq, event_kind, decision, reason_code, grant_id,
                grant_version, parent_grant_id, parent_version, actor_digest,
                recipient_digest, action_digest, policy_generation,
                policy_bundle_sha256, occurred_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"
        ),
        &[
            SqlValue::Text(input.profile_id.to_owned()),
            SqlValue::Integer(i64_from_u64(seq)?),
            SqlValue::Text(event.event_kind.clone()),
            SqlValue::Text(event.decision.clone()),
            SqlValue::Text(event.reason_code.clone()),
            SqlValue::Text(event.grant_id.clone()),
            SqlValue::Integer(i64_from_u64(event.grant_version)?),
            parent_grant_param,
            parent_version_param,
            SqlValue::Text(event.actor_digest.clone()),
            SqlValue::Text(event.recipient_digest.clone()),
            SqlValue::Text(event.action_digest.clone()),
            SqlValue::Integer(i64_from_u64(event.policy_generation)?),
            SqlValue::Text(event.policy_bundle_sha256.clone()),
            SqlValue::Integer(i64_from_u64(event.occurred_at_ms)?),
        ],
    )?;
    Ok(event)
}

struct AuditInput<'a> {
    profile_id: &'a str,
    event_kind: &'a str,
    decision: &'a str,
    reason_code: &'a str,
    grant_id: &'a str,
    grant_version: u64,
    parent_grant_id: Option<&'a str>,
    parent_version: Option<u64>,
    actor_digest: String,
    recipient_digest: String,
    action_digest: String,
    policy: &'a PolicyBinding,
    occurred_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StoredGrant {
    pub(super) version: u64,
    pub(super) binding: TrustedActorBinding,
    pub(super) token: GrantToken,
    pub(super) root_pins: Vec<RootPin>,
    pub(super) constraints: GrantConstraints,
    pub(super) policy: PolicyBinding,
    pub(super) issued_at_ms: u64,
    pub(super) parent: Option<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct RootPin {
    canonical: Option<String>,
    dev: Option<u64>,
    ino: Option<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct LoadedRevocation {
    pub(super) kind: RevocationKind,
    pub(super) revoked_at_ms: u64,
    pub(super) reason_code: String,
}

fn compute_grant_row_digest(grant: &StoredGrant) -> Result<String, StorageError> {
    let paths = serde_json::to_string(&grant.token.allowed_paths)
        .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let actions = serde_json::to_string(&grant.constraints.allowed_actions)
        .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let egress = serde_json::to_string(&grant.constraints.allowed_egress)
        .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let root_pins =
        serde_json::to_string(&grant.root_pins).map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let max_trust = i64::from(grant.token.max_trust as u8).to_string();
    let version = grant.version.to_string();
    let max_usd = grant.token.budget.max_usd_micros.to_string();
    let max_tokens = grant.token.budget.max_tokens.to_string();
    let max_wall = grant.token.budget.max_wall_time_ms.to_string();
    let max_steps = grant.token.budget.max_steps.to_string();
    let expires = grant
        .token
        .expires_at_ms
        .map_or_else(|| "none".to_owned(), |v| format!("some:{v}"));
    let taint = taint_rank(grant.constraints.inherited_taint).to_string();
    let policy_generation = grant.policy.generation.to_string();
    let issued_at_ms = grant.issued_at_ms.to_string();
    let parent_present = if grant.parent.is_some() {
        "some"
    } else {
        "none"
    };
    let parent_id = grant.parent.as_ref().map_or("", |(id, _)| id.as_str());
    let parent_version = grant
        .parent
        .as_ref()
        .map_or_else(|| "none".to_owned(), |(_, version)| version.to_string());
    let token_parent = grant.token.parent_grant_id.as_deref().unwrap_or("");
    let fields = [
        grant.binding.owner_user_id.as_str(),
        grant.binding.profile_id.as_str(),
        grant.binding.project_id.as_deref().unwrap_or(""),
        grant.binding.session_id.as_str(),
        grant.binding.task_id.as_str(),
        grant.binding.node_id.as_str(),
        grant.binding.area_id.as_str(),
        grant.binding.recipient_id.as_str(),
        grant.binding.executor_id.as_str(),
        grant.binding.executor_version.as_str(),
        grant.binding.artifact_sha256.as_str(),
        grant.token.grant_id.as_str(),
        max_trust.as_str(),
        version.as_str(),
        paths.as_str(),
        max_usd.as_str(),
        max_tokens.as_str(),
        max_wall.as_str(),
        max_steps.as_str(),
        expires.as_str(),
        actions.as_str(),
        egress.as_str(),
        taint.as_str(),
        bool_str(grant.constraints.owner_local_only),
        bool_str(grant.constraints.allow_sensitive_transfer),
        bool_str(grant.constraints.can_delegate),
        policy_generation.as_str(),
        grant.policy.bundle_sha256.as_str(),
        issued_at_ms.as_str(),
        parent_present,
        parent_id,
        parent_version.as_str(),
        token_parent,
        root_pins.as_str(),
    ];
    Ok(field_digest("guanxi.grant.row.v2", &fields))
}

pub(super) fn binding_actor_digest(binding: &TrustedActorBinding) -> String {
    field_digest(
        "guanxi.grant.actor.v1",
        &[
            &binding.owner_user_id,
            &binding.profile_id,
            binding.project_id.as_deref().unwrap_or(""),
            &binding.session_id,
            &binding.task_id,
            &binding.node_id,
            &binding.area_id,
            &binding.recipient_id,
            &binding.executor_id,
            &binding.executor_version,
            &binding.artifact_sha256,
        ],
    )
}

pub(super) fn binding_recipient_digest(binding: &TrustedActorBinding) -> String {
    field_digest(
        "guanxi.grant.recipient.v1",
        &[
            &binding.owner_user_id,
            &binding.profile_id,
            &binding.recipient_id,
            &binding.executor_id,
            &binding.executor_version,
            &binding.artifact_sha256,
            &binding.session_id,
            &binding.node_id,
            &binding.area_id,
        ],
    )
}

pub(super) fn none_digest() -> String {
    field_digest("guanxi.grant.none.v1", &["none"])
}

pub(super) fn field_digest(domain: &str, fields: &[&str]) -> String {
    let mut buf = Vec::new();
    append_field(&mut buf, domain);
    for field in fields {
        append_field(&mut buf, field);
    }
    to_lower_hex(&sha256_bytes(&buf))
}

fn append_field(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn bool_i64(value: bool) -> i64 {
    if value {
        1
    } else {
        0
    }
}

fn bool_str(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

fn query_count(
    tx: &mut StorageTx<'_>,
    sql: &str,
    params: &[SqlValue],
) -> Result<i64, StorageError> {
    let row = tx.query_row(sql, params)?;
    row.get_i64(0)
}

fn text(row: &SqlRow, idx: usize) -> Result<String, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Text(value)) => Ok(value.clone()),
        _ => Err(corrupt()),
    }
}

fn optional_text(row: &SqlRow, idx: usize) -> Result<Option<String>, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Text(value)) => Ok(Some(value.clone())),
        _ => Err(corrupt()),
    }
}

fn row_u64(row: &SqlRow, idx: usize) -> Result<u64, StorageError> {
    let raw = match row.get(idx) {
        Some(SqlValue::Integer(value)) => *value,
        _ => return Err(corrupt()),
    };
    let value = u64::try_from(raw).map_err(|_| corrupt())?;
    if !is_js_safe_u64(value) {
        return Err(corrupt());
    }
    Ok(value)
}

fn optional_u64(row: &SqlRow, idx: usize) -> Result<Option<u64>, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Integer(raw)) => {
            let value = u64::try_from(*raw).map_err(|_| corrupt())?;
            if !is_js_safe_u64(value) {
                return Err(corrupt());
            }
            Ok(Some(value))
        }
        _ => Err(corrupt()),
    }
}

fn parse_bool(row: &SqlRow, idx: usize) -> Result<bool, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Integer(0)) => Ok(false),
        Some(SqlValue::Integer(1)) => Ok(true),
        _ => Err(corrupt()),
    }
}

fn parse_trust(row: &SqlRow, idx: usize) -> Result<TrustLevel, StorageError> {
    match row.get_i64(idx)? {
        0 => Ok(TrustLevel::L0),
        1 => Ok(TrustLevel::L1),
        2 => Ok(TrustLevel::L2),
        3 => Ok(TrustLevel::L3),
        4 => Ok(TrustLevel::L4),
        _ => Err(corrupt()),
    }
}

fn parse_taint(row: &SqlRow, idx: usize) -> Result<TaintLevel, StorageError> {
    match row.get_i64(idx)? {
        0 => Ok(TaintLevel::CleanUserIntent),
        1 => Ok(TaintLevel::UntrustedWeb),
        2 => Ok(TaintLevel::UntrustedExternal),
        _ => Err(corrupt()),
    }
}

fn parse_json<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, StorageError> {
    serde_json::from_str(raw).map_err(|_| corrupt())
}

fn i64_from_u64(value: u64) -> Result<i64, StorageError> {
    if !is_js_safe_u64(value) {
        return Err(deny("GRANT_UNSAFE_INTEGER"));
    }
    i64::try_from(value).map_err(|_| deny("GRANT_UNSAFE_INTEGER"))
}

fn is_reason_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REASON_CODE_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub(super) fn validate_reason_code(value: &str) -> Result<(), StorageError> {
    if !is_reason_code(value) {
        return Err(deny("GRANT_INVALID_REASON_CODE"));
    }
    Ok(())
}

fn policy_error_code(err: &PolicyError) -> &'static str {
    match err {
        PolicyError::InvalidGrantId(_) => "GRANT_INVALID_ID",
        PolicyError::TrustEscalation { .. } => "GRANT_TRUST_ESCALATION",
        PolicyError::BudgetExceeded => "GRANT_BUDGET_ESCALATION",
        PolicyError::UnsafeJsInteger(_) => "GRANT_UNSAFE_INTEGER",
        PolicyError::TtlExceeded { .. } => "GRANT_TTL_ESCALATION",
        PolicyError::InvalidPath { .. } => "GRANT_INVALID_PATH",
        PolicyError::PathOutsideParentScope { .. } => "GRANT_PATH_OUTSIDE_SCOPE",
    }
}

fn cedar_deny_code(eval: &crate::authorization::DecisionEvaluation) -> String {
    let decision_code = eval.decision.reason_code.as_str();
    if decision_code
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !decision_code.is_empty()
        && decision_code.len() <= MAX_REASON_CODE_LEN
    {
        return decision_code.to_owned();
    }
    match eval.outcome.code {
        PolicyOutcomeCode::ImplicitDeny => "CEDAR_IMPLICIT_DENY".to_owned(),
        PolicyOutcomeCode::ExplicitForbid => "CEDAR_EXPLICIT_FORBID".to_owned(),
        PolicyOutcomeCode::EvaluationFault => "CEDAR_EVALUATION_FAULT".to_owned(),
        PolicyOutcomeCode::Allow => "CEDAR_DENY_MISMATCH".to_owned(),
    }
}

pub(super) fn deny(code: &str) -> StorageError {
    StorageError::TransactionFailed(format!("grant denied: {code}"))
}

pub(super) fn corrupt() -> StorageError {
    deny("GRANT_REGISTRY_CORRUPT")
}

struct StaticIdentityProvider {
    task_id: TaskId,
    owner: OwnerContext,
}

impl IdentityProvider for StaticIdentityProvider {
    fn resolve_identity(&self, task_id: &TaskId) -> Option<OwnerContext> {
        if task_id == &self.task_id {
            Some(self.owner.clone())
        } else {
            None
        }
    }
}

struct StaticGrantProvider {
    record: GrantRecord,
}

impl GrantProvider for StaticGrantProvider {
    fn get_grant(&self, grant_id: &str) -> Option<GrantRecord> {
        if grant_id == self.record.grant.grant_id {
            Some(self.record.clone())
        } else {
            None
        }
    }
}

struct StaticFactsProvider {
    task_id: String,
    facts: TrustedActionFacts,
}

impl ActionFactsProvider for StaticFactsProvider {
    fn resolve_facts(&self, envelope: &ActionEnvelope) -> Option<TrustedActionFacts> {
        if envelope.task_id.as_str() == self.task_id {
            Some(self.facts.clone())
        } else {
            None
        }
    }
}

struct StaticDomainProvider {
    record: Option<DomainBindingRecord>,
}

impl DomainTrustProvider for StaticDomainProvider {
    fn find_binding(
        &self,
        origin: &str,
        owner_user_id: &str,
        profile_id: &str,
    ) -> Option<DomainBindingRecord> {
        let record = self.record.as_ref()?;
        if record.binding.origin == origin
            && record.owner_user_id == owner_user_id
            && record.profile_id == profile_id
        {
            Some(record.clone())
        } else {
            None
        }
    }
}

struct NoSecUiProvider;

impl SecUiApprovalProvider for NoSecUiProvider {
    fn get_approval(&self, _approval_id: &str) -> Option<SecUiApprovalRecord> {
        None
    }
}

struct FixedClock {
    now_ms: u64,
}

impl PolicyClock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};

    use guanxi_contract::vault_ipc::DomainTrustBinding;

    use crate::authorization::{
        stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
        InMemoryAuditSink, PolicyStore, SecretKey,
    };
    use crate::storage::{
        OpenMode, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile, StorageConfig,
        StorageKey,
    };

    const UNIT_NOW_MS: u64 = 1_766_500_000_000;
    const UNIT_HOUR_MS: u64 = 3_600_000;
    const UNIT_ISSUER: &str = "grants-unit-issuer";
    const UNIT_KEY_ID: &str = "grants-unit-key";
    const UNIT_PROFILE_ID: &str = "profile-grants-unit";

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(1);
    static UNIT_LOCK: Mutex<()> = Mutex::new(());

    fn serialize_unit_test() -> MutexGuard<'static, ()> {
        UNIT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir();
            for _ in 0..64 {
                let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("gx-grants-unit-{}-{seq}-{tag}", std::process::id()));
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&path) {
                    Ok(()) => return Self { path },
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("create unit temp dir: {err}"),
                }
            }
            panic!("exhausted unit temp directory attempts");
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn db_path(&self) -> PathBuf {
            self.path.join("profile.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct StaticResolver {
        path: PathBuf,
        key: [u8; 31],
    }

    impl ProfileResolver for StaticResolver {
        fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            let mut raw = [0u8; 32];
            raw[..31].copy_from_slice(&self.key);
            raw[31] = 0x29;
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key: StorageKey::from_raw_bytes(raw)?,
            })
        }
    }

    fn open_storage(dir: &TempDir, mode: OpenMode) -> ProfileStorage {
        let resolver = StaticResolver {
            path: dir.db_path(),
            key: [0x5b; 31],
        };
        ProfileStorage::open(
            &resolver,
            ProfileId::new(UNIT_PROFILE_ID).unwrap(),
            mode,
            StorageConfig::default(),
        )
        .expect("open synthetic unit SQLCipher profile")
    }

    struct PolicyFixture {
        authorizer: Arc<CedarAuthorizer>,
        binding: PolicyBinding,
    }

    impl PolicyFixture {
        fn new() -> Self {
            let secret = SecretKey::new(b"synthetic-grants-unit-key-32-bytes".to_vec()).unwrap();
            let store = Arc::new(PolicyStore::new_in_memory());
            let candidate = standard_policy_bundle_candidate(
                "grants-unit-v1",
                1,
                UNIT_ISSUER,
                UNIT_KEY_ID,
                &secret,
                UNIT_NOW_MS - 1_000,
                UNIT_NOW_MS + UNIT_HOUR_MS,
            );
            let config = standard_trusted_policy_config(
                UNIT_ISSUER,
                UNIT_KEY_ID,
                secret,
                UNIT_NOW_MS,
                24 * UNIT_HOUR_MS,
            );
            let validated = stage_and_validate(&config, candidate).expect("valid unit bundle");
            let generation = store.publish(validated, UNIT_NOW_MS).expect("publish unit");
            let binding = PolicyBinding {
                generation: generation.generation,
                bundle_sha256: generation.bundle_sha256.clone(),
            };
            let authorizer = Arc::new(CedarAuthorizer::new(
                Arc::clone(&store),
                Arc::new(InMemoryAuditSink::new(64)),
            ));
            Self {
                authorizer,
                binding,
            }
        }
    }

    fn artifact_hex(byte: u8) -> String {
        let ch = char::from(b'a' + (byte % 6));
        std::iter::repeat_n(ch, 64).collect()
    }

    fn actor(recipient: &str, artifact_byte: u8) -> TrustedActorBinding {
        TrustedActorBinding {
            owner_user_id: "user-synthetic".to_owned(),
            profile_id: UNIT_PROFILE_ID.to_owned(),
            project_id: Some("project-synthetic".to_owned()),
            session_id: "session-main".to_owned(),
            task_id: "task-main".to_owned(),
            node_id: "node-local".to_owned(),
            area_id: "area-workspace".to_owned(),
            recipient_id: recipient.to_owned(),
            executor_id: format!("executor-{recipient}"),
            executor_version: "1.0.0".to_owned(),
            artifact_sha256: artifact_hex(artifact_byte),
        }
    }

    fn authority() -> TrustedAuthority {
        TrustedAuthority::bind(UNIT_PROFILE_ID).unwrap()
    }

    fn budget(usd: u64, tokens: u64, wall: u64, steps: u32) -> BudgetEnvelope {
        BudgetEnvelope {
            max_usd_micros: usd,
            max_tokens: tokens,
            max_wall_time_ms: wall,
            max_steps: steps,
        }
    }

    fn root_budget() -> BudgetEnvelope {
        budget(1_000_000, 200_000, 600_000, 100)
    }

    fn b_budget() -> BudgetEnvelope {
        budget(500_000, 100_000, 300_000, 60)
    }

    fn c_budget() -> BudgetEnvelope {
        budget(250_000, 50_000, 150_000, 30)
    }

    fn file_constraints(can_delegate: bool) -> GrantConstraints {
        GrantConstraints {
            allowed_actions: vec![ActionClass::ReadOnly],
            allowed_egress: vec![EgressZone::ZeroEgress],
            inherited_taint: TaintLevel::CleanUserIntent,
            owner_local_only: true,
            allow_sensitive_transfer: false,
            can_delegate,
        }
    }

    fn external_constraints() -> GrantConstraints {
        GrantConstraints {
            allowed_actions: vec![ActionClass::ExternalWrite],
            allowed_egress: vec![EgressZone::AllowlistedExternal],
            inherited_taint: TaintLevel::CleanUserIntent,
            owner_local_only: true,
            allow_sensitive_transfer: false,
            can_delegate: true,
        }
    }

    fn path_string(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn file_action(
        who: &TrustedActorBinding,
        grant_id: &str,
        target: &Path,
    ) -> TrustedActionRequest {
        TrustedActionRequest {
            binding: who.clone(),
            membership_revision: 1,
            grant_id: grant_id.to_owned(),
            grant_version: 1,
            action_id: "unit-read".to_owned(),
            action_class: ActionClass::ReadOnly,
            required_trust: TrustLevel::L0,
            target_resource: path_string(target),
            trusted_target_path: Some(target.to_path_buf()),
            trusted_worktree_root: None,
            file_intent: Some(FileAccessIntent::ReadOnly),
            egress_zone: EgressZone::ZeroEgress,
            taint_level: TaintLevel::CleanUserIntent,
            web_tainted: false,
            sensitivity_class: None,
            target_origin: None,
            vault_refs: vec![],
            is_owner_local: true,
            peer_id: None,
            requested_budget: Some(c_budget()),
            action_sha256: "a".repeat(64),
        }
    }

    #[derive(Clone)]
    struct ChainSpec {
        b_budget: BudgetEnvelope,
        b_expiry: Option<u64>,
        b_issued_offset: u64,
    }

    fn build_chain(tag: &str, spec: &ChainSpec) -> (Vec<GrantChainLimit>, [u8; 32]) {
        let tmp = TempDir::new(tag);
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let target = work.join("target.txt");
        fs::write(&target, b"synthetic-chain-data").unwrap();
        let work = fs::canonicalize(&work).unwrap();
        let target = fs::canonicalize(&target).unwrap();
        let path = path_string(&work);
        let policy = PolicyFixture::new();
        let a = actor("agent-a", 1);
        let b = actor("agent-b", 2);
        let c = actor("agent-c", 3);
        let mut store = open_storage(&tmp, OpenMode::CreateNew);
        let first = store
            .with_transaction(|tx| {
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &authority(),
                    &RootGrantRequest {
                        grant_id: "grant-a".to_owned(),
                        binding: a.clone(),
                        max_trust: TrustLevel::L3,
                        allowed_paths: vec![path.clone()],
                        budget: root_budget(),
                        expires_at_ms: Some(UNIT_NOW_MS + 30 * 60_000),
                        constraints: file_constraints(true),
                    },
                    &policy.binding,
                    UNIT_NOW_MS,
                )?;
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &ChildGrantRequest {
                        parent_grant_id: "grant-a".to_owned(),
                        parent_version: 1,
                        requested_grant_id: "grant-b".to_owned(),
                        recipient: b.clone(),
                        max_trust: TrustLevel::L2,
                        allowed_paths: vec![path.clone()],
                        budget: spec.b_budget,
                        expires_at_ms: spec.b_expiry,
                        constraints: file_constraints(true),
                    },
                    &policy.binding,
                    UNIT_NOW_MS + 1_000 + spec.b_issued_offset,
                )?;
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &b,
                    &ChildGrantRequest {
                        parent_grant_id: "grant-b".to_owned(),
                        parent_version: 1,
                        requested_grant_id: "grant-c".to_owned(),
                        recipient: c.clone(),
                        max_trust: TrustLevel::L1,
                        allowed_paths: vec![path],
                        budget: c_budget(),
                        expires_at_ms: Some(UNIT_NOW_MS + 10 * 60_000),
                        constraints: file_constraints(false),
                    },
                    &policy.binding,
                    UNIT_NOW_MS + 3_000,
                )?;
                let action = file_action(&c, "grant-c", &target);
                let admitted = admit_grant_action(
                    tx,
                    &policy.authorizer,
                    &action,
                    &policy.binding,
                    UNIT_NOW_MS + 4_000,
                )?;
                Ok((admitted.chain_limits().to_vec(), admitted.chain_sha256()))
            })
            .expect("mint/admit unit chain");
        store.close().unwrap();

        let restarted_policy = PolicyFixture::new();
        let mut reopened = open_storage(&tmp, OpenMode::OpenExisting);
        let second = reopened
            .with_transaction(|tx| {
                let action = file_action(&c, "grant-c", &target);
                let admitted = admit_grant_action(
                    tx,
                    &restarted_policy.authorizer,
                    &action,
                    &restarted_policy.binding,
                    UNIT_NOW_MS + 5_000,
                )?;
                Ok((admitted.chain_limits().to_vec(), admitted.chain_sha256()))
            })
            .expect("restart chain admission");
        reopened.close().unwrap();
        assert_eq!(first, second, "chain facts must survive restart");
        first
    }

    #[test]
    fn chain_limits_and_digest_are_stable_and_track_segment_data() {
        let _guard = serialize_unit_test();
        let base_spec = ChainSpec {
            b_budget: b_budget(),
            b_expiry: Some(UNIT_NOW_MS + 20 * 60_000),
            b_issued_offset: 0,
        };
        let (limits, digest) = build_chain("chain-base", &base_spec);
        assert_eq!(limits.len(), 3);
        assert_eq!(limits[0].grant_id, "grant-a");
        assert_eq!(limits[0].grant_version, 1);
        assert_eq!(limits[0].limit, root_budget());
        assert_eq!(limits[0].started_at_ms, UNIT_NOW_MS);
        assert_eq!(limits[0].expires_at_ms, Some(UNIT_NOW_MS + 30 * 60_000));
        assert_eq!(limits[1].grant_id, "grant-b");
        assert_eq!(limits[1].limit, b_budget());
        assert_eq!(limits[1].started_at_ms, UNIT_NOW_MS + 1_000);
        assert_eq!(limits[1].expires_at_ms, Some(UNIT_NOW_MS + 20 * 60_000));
        assert_eq!(limits[2].grant_id, "grant-c");
        assert_eq!(limits[2].limit, c_budget());
        assert_eq!(limits[2].started_at_ms, UNIT_NOW_MS + 3_000);
        assert_eq!(limits[2].expires_at_ms, Some(UNIT_NOW_MS + 10 * 60_000));
        assert_ne!(digest, [0u8; 32]);

        let (_, changed_budget) = build_chain(
            "chain-budget",
            &ChainSpec {
                b_budget: budget(450_000, 90_000, 280_000, 55),
                ..base_spec.clone()
            },
        );
        assert_ne!(digest, changed_budget, "budget change must change digest");
        let (_, changed_expiry) = build_chain(
            "chain-expiry",
            &ChainSpec {
                b_expiry: Some(UNIT_NOW_MS + 15 * 60_000),
                ..base_spec.clone()
            },
        );
        assert_ne!(digest, changed_expiry, "TTL change must change digest");
        let (_, changed_time) = build_chain(
            "chain-time",
            &ChainSpec {
                b_issued_offset: 500,
                ..base_spec
            },
        );
        assert_ne!(digest, changed_time, "issue time change must change digest");
    }

    #[test]
    fn chain_digest_binds_length_order_and_record_digests() {
        let node = |grant_id: &str, version: u64, record_sha256: &str| VerifiedChainNode {
            grant_id: grant_id.to_owned(),
            version,
            record_sha256: record_sha256.to_owned(),
            limit: root_budget(),
            started_at_ms: UNIT_NOW_MS,
            expires_at_ms: None,
        };
        let a = node("grant-a", 1, &"a".repeat(64));
        let b = node("grant-b", 1, &"b".repeat(64));
        let c = node("grant-c", 1, &"c".repeat(64));
        let forward = compute_chain_sha256(UNIT_PROFILE_ID, &[a.clone(), b.clone()]);
        let reversed = compute_chain_sha256(UNIT_PROFILE_ID, &[b.clone(), a.clone()]);
        let longer = compute_chain_sha256(UNIT_PROFILE_ID, &[a.clone(), b, c.clone()]);
        let shorter = compute_chain_sha256(UNIT_PROFILE_ID, std::slice::from_ref(&a));
        let changed_record = node("grant-a", 1, &"d".repeat(64));
        let mutated = compute_chain_sha256(UNIT_PROFILE_ID, &[changed_record, c]);
        assert_ne!(forward, reversed, "root-to-leaf order must be bound");
        assert_ne!(forward, longer, "chain length must be bound");
        assert_ne!(forward, shorter, "chain length must be bound");
        assert_ne!(forward, mutated, "node record digest must be bound");
    }

    fn domain_binding(policy_sha256: &str) -> DomainBindingRecord {
        DomainBindingRecord {
            binding: DomainTrustBinding {
                binding_id: "unit-binding-1".to_owned(),
                origin: "https://shop.example.com".to_owned(),
                peer_scope: PeerTrustScope::OwnerLocalOnly,
                allowed_classes: vec![DataSensitivityClass::SecretCredential],
                allowed_methods: vec!["POST".to_owned()],
                path_prefixes: vec!["/checkout".to_owned()],
                max_budget: Some(budget(1_000_000, 50_000, 60_000, 5)),
                approved_by: "owner-secui".to_owned(),
                verified_at_ms: UNIT_NOW_MS - 10_000,
                expires_at_ms: Some(UNIT_NOW_MS + UNIT_HOUR_MS),
                policy_sha256: Some(policy_sha256.to_owned()),
                revoked: false,
            },
            cumulative_spent: budget(400_000, 10_000, 5_000, 1),
            owner_user_id: "user-synthetic".to_owned(),
            profile_id: UNIT_PROFILE_ID.to_owned(),
        }
    }

    fn domain_dispatch(policy_sha256: &str) -> DomainDispatchFacts {
        DomainDispatchFacts {
            target_origin: "https://shop.example.com".to_owned(),
            method: "POST".to_owned(),
            path: "/checkout/pay".to_owned(),
            sensitivity_class: DataSensitivityClass::SecretCredential,
            policy_sha256: policy_sha256.to_owned(),
            request_budget: budget(500_000, 20_000, 10_000, 2),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
        }
    }

    fn domain_action(
        who: &TrustedActorBinding,
        requested_budget: BudgetEnvelope,
    ) -> TrustedActionRequest {
        TrustedActionRequest {
            binding: who.clone(),
            membership_revision: 1,
            grant_id: "grant-domain".to_owned(),
            grant_version: 1,
            action_id: "unit-send".to_owned(),
            action_class: ActionClass::ExternalWrite,
            required_trust: TrustLevel::L3,
            target_resource: "https://shop.example.com/checkout/pay".to_owned(),
            trusted_target_path: None,
            trusted_worktree_root: None,
            file_intent: None,
            egress_zone: EgressZone::AllowlistedExternal,
            taint_level: TaintLevel::CleanUserIntent,
            web_tainted: false,
            sensitivity_class: Some(DataSensitivityClass::SecretCredential),
            target_origin: Some("https://shop.example.com".to_owned()),
            vault_refs: vec![],
            is_owner_local: true,
            peer_id: None,
            requested_budget: Some(requested_budget),
            action_sha256: "b".repeat(64),
        }
    }

    fn expect_denied<T>(result: Result<T, StorageError>, needle: &str) {
        match result {
            Ok(_) => panic!("expected error containing {needle}, got Ok"),
            Err(err) => {
                let text = err.to_string();
                assert!(text.contains(needle), "expected {needle}, got {text}");
            }
        }
    }

    fn try_domain(
        store: &mut ProfileStorage,
        policy: &PolicyFixture,
        action: &TrustedActionRequest,
        binding: &DomainBindingRecord,
        dispatch: &DomainDispatchFacts,
        now_ms: u64,
    ) -> Result<AdmittedGrant, StorageError> {
        store.with_transaction(|tx| {
            admit_grant_action_with_domain(
                tx,
                &policy.authorizer,
                action,
                &policy.binding,
                now_ms,
                Some((binding, dispatch)),
            )
        })
    }

    fn assert_domain_denied(
        store: &mut ProfileStorage,
        policy: &PolicyFixture,
        action: &TrustedActionRequest,
        binding: &DomainBindingRecord,
        dispatch: &DomainDispatchFacts,
        needle: &str,
    ) {
        expect_denied(
            try_domain(
                store,
                policy,
                action,
                binding,
                dispatch,
                UNIT_NOW_MS + 1_000,
            ),
            needle,
        );
    }

    #[test]
    fn domain_adapter_accepts_exact_pair_and_rejects_every_mismatch() {
        let _guard = serialize_unit_test();
        let tmp = TempDir::new("domain-adapter");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let work = fs::canonicalize(&work).unwrap();
        let policy = PolicyFixture::new();
        let a = actor("agent-a", 1);
        let mut store = open_storage(&tmp, OpenMode::CreateNew);
        store
            .with_transaction(|tx| {
                mint_root_grant(
                    tx,
                    &policy.authorizer,
                    &authority(),
                    &RootGrantRequest {
                        grant_id: "grant-domain".to_owned(),
                        binding: a.clone(),
                        max_trust: TrustLevel::L3,
                        allowed_paths: vec![path_string(&work)],
                        budget: budget(2_000_000, 200_000, 600_000, 100),
                        expires_at_ms: Some(UNIT_NOW_MS + UNIT_HOUR_MS),
                        constraints: external_constraints(),
                    },
                    &policy.binding,
                    UNIT_NOW_MS,
                )?;
                Ok(())
            })
            .unwrap();
        let binding = domain_binding(&policy.binding.bundle_sha256);
        let dispatch = domain_dispatch(&policy.binding.bundle_sha256);
        let action = domain_action(&a, dispatch.request_budget);

        let local = store.with_transaction(|tx| {
            admit_grant_action(
                tx,
                &policy.authorizer,
                &action,
                &policy.binding,
                UNIT_NOW_MS + 1_000,
            )
        });
        expect_denied(local, "GRANT_DOMAIN_BINDING_REQUIRED");

        let admitted = try_domain(
            &mut store,
            &policy,
            &action,
            &binding,
            &dispatch,
            UNIT_NOW_MS + 1_000,
        )
        .expect("exact synthetic domain pair must admit");
        assert_eq!(admitted.grant_id(), "grant-domain");
        assert_eq!(admitted.effective_taint(), TaintLevel::CleanUserIntent);
        assert_eq!(admitted.egress_zone(), EgressZone::AllowlistedExternal);
        assert_eq!(admitted.chain_limits().len(), 1);
        assert_eq!(admitted.chain_limits()[0].grant_id, "grant-domain");
        assert_eq!(
            admitted.chain_limits()[0].limit,
            budget(2_000_000, 200_000, 600_000, 100)
        );
        assert_ne!(admitted.chain_sha256(), [0u8; 32]);
        assert_eq!(admitted.requested_budget(), Some(dispatch.request_budget));
        let admitted_binding = admitted
            .domain_binding()
            .expect("domain admission must retain verified binding snapshot");
        assert_eq!(admitted_binding.binding_id, binding.binding.binding_id);
        assert_eq!(
            Some(admitted_binding.max_budget),
            binding.binding.max_budget
        );
        assert_eq!(
            admitted_binding.verified_at_ms,
            binding.binding.verified_at_ms
        );
        assert_eq!(
            Some(admitted_binding.expires_at_ms),
            binding.binding.expires_at_ms
        );
        assert_eq!(admitted_binding.request_budget, dispatch.request_budget);

        let mut bad_binding = binding.clone();
        bad_binding.owner_user_id = "user-other".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "GRANT_DOMAIN_OWNER_MISMATCH",
        );
        let mut bad_binding = binding.clone();
        bad_binding.profile_id = "profile-other".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "GRANT_DOMAIN_PROFILE_MISMATCH",
        );
        let mut bad_binding = binding.clone();
        bad_binding.binding.origin = "https://evil.example.com".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "GRANT_DOMAIN_ORIGIN_MISMATCH",
        );
        let mut bad_binding = binding.clone();
        bad_binding.binding.policy_sha256 = Some("f".repeat(64));
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "GRANT_STALE_POLICY_OR_GENERATION",
        );
        let mut bad_dispatch = dispatch.clone();
        bad_dispatch.policy_sha256 = "f".repeat(64);
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &binding,
            &bad_dispatch,
            "GRANT_STALE_POLICY_OR_GENERATION",
        );
        let mut bad_dispatch = dispatch.clone();
        bad_dispatch.target_origin = "https://evil.example.com".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &binding,
            &bad_dispatch,
            "GRANT_DOMAIN_ORIGIN_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.target_origin = Some("https://evil.example.com".to_owned());
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_ORIGIN_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.target_resource = "https://shop.example.com/checkout/other".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_TARGET_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.sensitivity_class = None;
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_CLASS_MISMATCH",
        );
        let mut bad_dispatch = dispatch.clone();
        bad_dispatch.sensitivity_class = DataSensitivityClass::GovIdDocument;
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &binding,
            &bad_dispatch,
            "GRANT_DOMAIN_CLASS_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.peer_id = Some("guest-peer".to_owned());
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_PEER_SCOPE_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.is_owner_local = false;
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_PEER_SCOPE_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.egress_zone = EgressZone::PublicWeb;
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_EGRESS_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.requested_budget = Some(budget(400_000, 20_000, 10_000, 2));
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_BUDGET_MISMATCH",
        );
        let mut bad_action = action.clone();
        bad_action.action_class = ActionClass::ReadOnly;
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &dispatch,
            "GRANT_DOMAIN_ACTION_CLASS_MISMATCH",
        );

        let mut bad_dispatch = dispatch.clone();
        bad_dispatch.method = "GET".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &binding,
            &bad_dispatch,
            "DOMAIN_METHOD_DENIED",
        );
        let mut bad_dispatch = dispatch.clone();
        bad_dispatch.path = "/checkout/../admin".to_owned();
        let mut bad_action = action.clone();
        bad_action.target_resource = "https://shop.example.com/checkout/../admin".to_owned();
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &bad_dispatch,
            "DOMAIN_PATH_DENIED",
        );
        let bad_request_budget = budget(1_000_001, 20_000, 10_000, 2);
        let mut bad_dispatch = dispatch.clone();
        bad_dispatch.request_budget = bad_request_budget;
        let mut bad_action = action.clone();
        bad_action.requested_budget = Some(bad_request_budget);
        assert_domain_denied(
            &mut store,
            &policy,
            &bad_action,
            &binding,
            &bad_dispatch,
            "DOMAIN_SINGLE_BUDGET_EXCEEDED",
        );
        let mut bad_binding = binding.clone();
        bad_binding.cumulative_spent.max_usd_micros = 600_000;
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "DOMAIN_CUMULATIVE_BUDGET_EXCEEDED",
        );
        let mut bad_binding = binding.clone();
        bad_binding.binding.revoked = true;
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "DOMAIN_BINDING_REVOKED",
        );
        let mut bad_binding = binding.clone();
        bad_binding.binding.expires_at_ms = Some(UNIT_NOW_MS + 1_000);
        assert_domain_denied(
            &mut store,
            &policy,
            &action,
            &bad_binding,
            &dispatch,
            "DOMAIN_TTL_DENIED",
        );
        let mut tainted_action = action.clone();
        tainted_action.taint_level = TaintLevel::UntrustedWeb;
        assert_domain_denied(
            &mut store,
            &policy,
            &tainted_action,
            &binding,
            &dispatch,
            "CEDAR_EXPLICIT_FORBID",
        );
        let mut legacy_web_action = action.clone();
        legacy_web_action.web_tainted = true;
        legacy_web_action.taint_level = TaintLevel::CleanUserIntent;
        assert_domain_denied(
            &mut store,
            &policy,
            &legacy_web_action,
            &binding,
            &dispatch,
            "CEDAR_EXPLICIT_FORBID",
        );
        store
            .with_transaction(|tx| {
                mint_child_grant(
                    tx,
                    &policy.authorizer,
                    &a,
                    &ChildGrantRequest {
                        parent_grant_id: "grant-domain".to_owned(),
                        parent_version: 1,
                        requested_grant_id: "grant-domain-tainted".to_owned(),
                        recipient: a.clone(),
                        max_trust: TrustLevel::L3,
                        allowed_paths: vec![path_string(&work)],
                        budget: dispatch.request_budget,
                        expires_at_ms: Some(UNIT_NOW_MS + 30 * 60_000),
                        constraints: GrantConstraints {
                            inherited_taint: TaintLevel::UntrustedWeb,
                            can_delegate: false,
                            ..external_constraints()
                        },
                    },
                    &policy.binding,
                    UNIT_NOW_MS,
                )?;
                Ok(())
            })
            .unwrap();
        let mut inherited_tainted_action = action;
        inherited_tainted_action.grant_id = "grant-domain-tainted".to_owned();
        inherited_tainted_action.taint_level = TaintLevel::CleanUserIntent;
        inherited_tainted_action.web_tainted = false;
        assert_domain_denied(
            &mut store,
            &policy,
            &inherited_tainted_action,
            &binding,
            &dispatch,
            "CEDAR_EXPLICIT_FORBID",
        );
        store.close().unwrap();
    }
}
