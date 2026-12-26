//! Versioned HMAC-protected `domain_trust_bindings` store for `DestinationTrustStore` (`#103`).
//!
//! # Scope of stage 2
//! - Public write paths [`grant_domain_binding`] and [`revoke_domain_binding`] operate in the
//!   caller-owned [`StorageTx`] through the shared `#102` command primitives with pinned methods
//!   `vault.grant_domain_binding` and `vault.revoke_domain_binding`. There is no second writer and
//!   no internal `COMMIT`; the external `ProfileWriter` commits or rolls the whole group back.
//! - One fresh action writes one domain mutation, one cleaned `domain_trust_journal` audit row,
//!   one shared receipt, and one outbox event with a unique `#102` sequence-derived id. Errors
//!   return `Err` so the enclosing transaction rolls back fully (including after mutation).
//! - [`list_domain_bindings`], [`get_domain_binding`], and [`verify_domain_binding_record`] require
//!   pinned `verify_command_access` authorization after owner/profile/trusted-context checks.
//!   Legacy stage-1 low-level helpers are private test-only compatibility wrappers in this module.
//! - [`migrate_domain_trust_bindings`] creates only `domain_trust_bindings`,
//!   `domain_trust_journal`, and `domain_trust_consumed_consents` with
//!   `CREATE TABLE IF NOT EXISTS ... STRICT` inside the passed transaction; no indexes, `ALTER`,
//!   or `_guanxi_storage_meta` changes.
//! - Every row is authenticated with HMAC-SHA256 using a separate host key resolved outside the
//!   write transaction by a [`DestinationTrustHmacKeyResolver`] (never the SQLCipher key). No OS
//!   Keychain adapter is implemented here; an unavailable key stays closed and fails before tx.
//!   Verification uses `hmac::Mac::verify_slice`.
//! - [`verify_domain_binding_record`] is the transactional `#106` adapter returning a checked
//!   [`DomainBindingRecord`] inside the same transaction (not a bearer permit). Final `#33`/`#104`
//!   reservation, cancel/revoke last-point race, and delivery remain outside `#103`.
//! - Restored database copies keep a valid HMAC; issuance therefore also requires per-binding
//!   freshness evidence from an independent source outside this DB copy, or an L4 recovery
//!   confirmation bound to that specific recovery attempt ([`TrustFreshness`]). Used
//!   `recovery_id` and `approval_id` values from `TrustFreshness::NewConsent` are recorded
//!   uniquely and atomically per `(owner_id, profile_id)` in `domain_trust_consumed_consents`
//!   only after every check passes; this local table protects one live DB file across restarts,
//!   not against full-DB rollback.

use std::fmt;

use guanxi_contract::is_clean_identifier;
use guanxi_contract::is_js_safe_u64;
use guanxi_contract::is_lower_sha256_hex;
use guanxi_contract::policy::{BudgetEnvelope, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::authorization::{
    constant_time_eq, is_canonical_rfc3986_path, to_lower_hex, verify_domain_dispatch,
    DomainBindingRecord, DomainDenyCode, DomainDispatchFacts, OwnerContext,
};

use super::atomic::{
    begin_command, commit_command_usage, plan_command_usage, plan_outbox_event,
    plan_revocation_usage, verify_command_access, write_command_receipt, write_outbox_event,
    CommandRequest, CommandStart, TrustedContext,
};
use super::{OperationKey, ProfileId, SqlRow, SqlValue, StorageError, StorageTx};

#[cfg(target_os = "macos")]
pub mod macos;
mod recovery;

type HmacSha256 = Hmac<Sha256>;

const REDACTED: &str = "[REDACTED]";
const PEER_SCOPE_OWNER_LOCAL_ONLY: &str = "owner_local_only";
const HMAC_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.row.v1";
const CONSENT_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.consent.v1";
const RECOVERY_CONSENT_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.recovery_consent.v1";
const HMAC_FAILURE_DETAIL: &str = "domain trust binding hmac verification failed";
const ROW_MALFORMED_DETAIL: &str = "domain trust binding row is malformed";
const STORED_RESULT_INVALID_DETAIL: &str = "domain trust stored command result is malformed";
const MAX_LISTED_BINDINGS: usize = 1024;

/// Fixed `#35` method whose authority gates grant/extension transactions.
pub const TRUST_METHOD_GRANT: &str = "vault.grant_domain_binding";
/// Fixed `#35` method whose authority gates revocation transactions.
pub const TRUST_METHOD_REVOKE: &str = "vault.revoke_domain_binding";
/// Fixed `#35` method whose authority gates owner listing/reading of bindings.
pub const TRUST_METHOD_LIST: &str = "vault.list_domain_bindings";
/// Pinned internal authority scope for transactional binding usage (`#106` adapter; not an RPC).
pub const TRUST_METHOD_USE: &str = "vault.use_domain_binding";
const TRUST_OUTBOX_TOPIC: &str = "domain_trust.binding_changed";
const ACTION_GRANT: &str = "grant";
const ACTION_REVOKE: &str = "revoke";
const COMMAND_GRANT_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.command.grant.v1";
const COMMAND_REVOKE_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.command.revoke.v1";

const MIGRATION_SQL: &str = concat!(
    "CREATE TABLE IF NOT EXISTS domain_trust_bindings (",
    "owner_id TEXT NOT NULL, ",
    "profile_id TEXT NOT NULL, ",
    "binding_id TEXT NOT NULL, ",
    "version INTEGER NOT NULL CHECK (version >= 1), ",
    "row_sequence INTEGER NOT NULL CHECK (row_sequence >= 1), ",
    "approval_id TEXT NOT NULL, ",
    "origin TEXT NOT NULL, ",
    "peer_scope TEXT NOT NULL, ",
    "allowed_classes TEXT NOT NULL, ",
    "allowed_methods TEXT NOT NULL, ",
    "path_prefixes TEXT NOT NULL, ",
    "max_budget_usd_micros INTEGER, ",
    "max_budget_tokens INTEGER, ",
    "max_budget_wall_time_ms INTEGER, ",
    "max_budget_steps INTEGER, ",
    "approved_by TEXT NOT NULL, ",
    "verified_at_ms INTEGER NOT NULL, ",
    "expires_at_ms INTEGER, ",
    "policy_sha256 TEXT, ",
    "revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)), ",
    "revoked_at_ms INTEGER, ",
    "row_hmac BLOB NOT NULL, ",
    "PRIMARY KEY (owner_id, profile_id, binding_id)",
    ") STRICT;"
);
const JOURNAL_MIGRATION_SQL: &str = concat!(
    "CREATE TABLE IF NOT EXISTS domain_trust_journal (",
    "owner_id TEXT NOT NULL, ",
    "profile_id TEXT NOT NULL, ",
    "journal_seq INTEGER NOT NULL CHECK (journal_seq >= 1), ",
    "action TEXT NOT NULL CHECK (action IN ('grant', 'revoke')), ",
    "binding_id TEXT NOT NULL, ",
    "binding_version INTEGER NOT NULL CHECK (binding_version >= 1), ",
    "row_sequence INTEGER NOT NULL CHECK (row_sequence >= 1), ",
    "approval_id TEXT NOT NULL, ",
    "recorded_at_ms INTEGER NOT NULL CHECK (recorded_at_ms >= 1), ",
    "PRIMARY KEY (owner_id, profile_id, journal_seq)",
    ") STRICT;"
);
#[cfg(test)]
const SELECT_META_PROFILE_SQL: &str = concat!(
    "SELECT profile_id FROM _guanxi_storage_meta ",
    "WHERE singleton_id = 1 LIMIT 1;"
);
const EXISTS_BINDING_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM domain_trust_bindings ",
    "WHERE owner_id = ?1 AND profile_id = ?2 AND binding_id = ?3);"
);
const SELECT_BINDING_SQL: &str = concat!(
    "SELECT owner_id, profile_id, binding_id, version, row_sequence, approval_id, ",
    "origin, peer_scope, allowed_classes, allowed_methods, path_prefixes, ",
    "max_budget_usd_micros, max_budget_tokens, max_budget_wall_time_ms, max_budget_steps, ",
    "approved_by, verified_at_ms, expires_at_ms, policy_sha256, revoked, revoked_at_ms, ",
    "row_hmac FROM domain_trust_bindings ",
    "WHERE owner_id = ?1 AND profile_id = ?2 AND binding_id = ?3 LIMIT 1;"
);
const COUNT_BINDINGS_SQL: &str = concat!(
    "SELECT COUNT(*) FROM domain_trust_bindings ",
    "WHERE owner_id = ?1 AND profile_id = ?2;"
);
const SELECT_BINDING_PAGE_SQL: &str = concat!(
    "SELECT owner_id, profile_id, binding_id, version, row_sequence, approval_id, ",
    "origin, peer_scope, allowed_classes, allowed_methods, path_prefixes, ",
    "max_budget_usd_micros, max_budget_tokens, max_budget_wall_time_ms, max_budget_steps, ",
    "approved_by, verified_at_ms, expires_at_ms, policy_sha256, revoked, revoked_at_ms, ",
    "row_hmac FROM domain_trust_bindings WHERE owner_id = ?1 AND profile_id = ?2 ",
    "ORDER BY binding_id ASC LIMIT 1 OFFSET ?3;"
);
const SELECT_MAX_SEQUENCE_SQL: &str = concat!(
    "SELECT COALESCE(MAX(row_sequence), 0) FROM domain_trust_bindings ",
    "WHERE profile_id = ?1 LIMIT 1;"
);
const SELECT_MAX_JOURNAL_SEQ_SQL: &str = concat!(
    "SELECT COALESCE(MAX(journal_seq), 0) FROM domain_trust_journal ",
    "WHERE owner_id = ?1 AND profile_id = ?2 LIMIT 1;"
);
const INSERT_JOURNAL_SQL: &str = concat!(
    "INSERT INTO domain_trust_journal (owner_id, profile_id, journal_seq, action, ",
    "binding_id, binding_version, row_sequence, approval_id, recorded_at_ms) ",
    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);"
);
const INSERT_BINDING_SQL: &str = concat!(
    "INSERT INTO domain_trust_bindings (owner_id, profile_id, binding_id, version, ",
    "row_sequence, approval_id, origin, peer_scope, allowed_classes, allowed_methods, ",
    "path_prefixes, max_budget_usd_micros, max_budget_tokens, max_budget_wall_time_ms, ",
    "max_budget_steps, approved_by, verified_at_ms, expires_at_ms, policy_sha256, revoked, ",
    "revoked_at_ms, row_hmac) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ",
    "?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22);"
);
const UPDATE_BINDING_SQL: &str = concat!(
    "UPDATE domain_trust_bindings SET version = ?1, row_sequence = ?2, approval_id = ?3, ",
    "origin = ?4, peer_scope = ?5, allowed_classes = ?6, allowed_methods = ?7, ",
    "path_prefixes = ?8, max_budget_usd_micros = ?9, max_budget_tokens = ?10, ",
    "max_budget_wall_time_ms = ?11, max_budget_steps = ?12, approved_by = ?13, ",
    "verified_at_ms = ?14, expires_at_ms = ?15, policy_sha256 = ?16, revoked = ?17, ",
    "revoked_at_ms = ?18, row_hmac = ?19 WHERE owner_id = ?20 AND profile_id = ?21 ",
    "AND binding_id = ?22 AND version = ?23 AND revoked = 0;"
);

/// Separate HMAC key for `domain_trust_bindings` (never the SQLCipher keying material).
pub struct DestinationTrustHmacKey(Zeroizing<[u8; 32]>);

impl DestinationTrustHmacKey {
    /// Wraps a synthetic or OS-provided 256-bit HMAC key, rejecting an all-zero value.
    pub fn from_raw_bytes(mut bytes: [u8; 32]) -> Result<Self, StorageError> {
        if bytes.iter().all(|&b| b == 0) {
            bytes.zeroize();
            return Err(StorageError::EmptyKey);
        }
        let owned = Zeroizing::new(bytes);
        bytes.zeroize();
        Ok(Self(owned))
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl fmt::Debug for DestinationTrustHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DestinationTrustHmacKey([REDACTED])")
    }
}

/// Resolves the separate HMAC key from trusted local storage (Keychain adapter in a later task).
///
/// Callers MUST resolve the key before opening a write transaction: domain functions never
/// perform OS/keychain calls inside `StorageTx`.
pub trait DestinationTrustHmacKeyResolver {
    fn resolve_hmac_key(
        &self,
        profile_id: &ProfileId,
    ) -> Result<DestinationTrustHmacKey, StorageError>;
}

/// Sealed L4 consent bound to exact owner, profile, binding, version, and parameters.
///
/// Production construction is supplied by the native `#37` verifier only; no public constructor
/// exists in non-test builds, so `#103` adds no L4 bypass.
pub struct L4GrantConsent {
    approval_id: String,
    action_sha256: String,
    recovery_id: Option<String>,
    trust_level: TrustLevel,
    approved: bool,
    decided_at_ms: u64,
}

impl L4GrantConsent {
    fn validate_common(&self, now_ms: u64) -> Result<(), StorageError> {
        if self.trust_level != TrustLevel::L4 || !self.approved {
            return Err(trust_err("domain trust requires approved l4 consent"));
        }
        if !is_clean_identifier(&self.approval_id, 256) {
            return Err(trust_err("invalid l4 approval identifier"));
        }
        if !is_js_safe_u64(self.decided_at_ms)
            || self.decided_at_ms == 0
            || self.decided_at_ms > now_ms
        {
            return Err(trust_err("invalid l4 approval timestamp"));
        }
        if !is_lower_sha256_hex(&self.action_sha256) {
            return Err(trust_err("invalid l4 approval digest"));
        }
        Ok(())
    }

    fn validate_for(
        &self,
        owner_id: &str,
        profile_id: &str,
        version: u64,
        binding: &DomainTrustBinding,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.validate_common(now_ms)?;
        if self.recovery_id.is_some() {
            return Err(trust_err("recovery consent cannot grant a binding"));
        }
        let expected = grant_consent_action_sha256(owner_id, profile_id, version, binding)?;
        if !constant_time_eq(self.action_sha256.as_bytes(), expected.as_bytes()) {
            return Err(trust_err("l4 approval does not match binding parameters"));
        }
        Ok(())
    }

    fn validate_recovery_for(
        &self,
        owner_id: &str,
        profile_id: &str,
        version: u64,
        binding: &DomainTrustBinding,
        recovery_id: &str,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.validate_common(now_ms)?;
        if !is_clean_identifier(recovery_id, 256) {
            return Err(trust_err("invalid recovery context identifier"));
        }
        if self.recovery_id.as_deref() != Some(recovery_id) {
            return Err(trust_err("l4 consent does not match recovery context"));
        }
        let expected =
            recovery_consent_action_sha256(owner_id, profile_id, version, binding, recovery_id)?;
        if !constant_time_eq(self.action_sha256.as_bytes(), expected.as_bytes()) {
            return Err(trust_err("l4 approval does not match binding parameters"));
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn for_local_test_profile(
        proof: &crate::local_profile::LocalTestConsentProof,
        binding: &DomainTrustBinding,
        approval_id: &str,
        decided_at_ms: u64,
    ) -> Result<Self, StorageError> {
        let (owner_id, profile_id, version) = proof.verified_scope(binding)?;
        let action_sha256 = grant_consent_action_sha256(owner_id, profile_id, version, binding)?;
        Ok(Self {
            approval_id: approval_id.to_owned(),
            action_sha256,
            recovery_id: None,
            trust_level: TrustLevel::L4,
            approved: true,
            decided_at_ms,
        })
    }

    #[cfg(test)]
    pub(crate) fn synthetic_for_test(
        owner_id: &str,
        profile_id: &str,
        version: u64,
        binding: &DomainTrustBinding,
        approval_id: &str,
        decided_at_ms: u64,
    ) -> Result<Self, StorageError> {
        let action_sha256 = grant_consent_action_sha256(owner_id, profile_id, version, binding)?;
        Ok(Self {
            approval_id: approval_id.to_owned(),
            action_sha256,
            recovery_id: None,
            trust_level: TrustLevel::L4,
            approved: true,
            decided_at_ms,
        })
    }

    #[cfg(test)]
    pub(crate) fn synthetic_recovery_for_test(
        owner_id: &str,
        profile_id: &str,
        version: u64,
        binding: &DomainTrustBinding,
        recovery_id: &str,
        approval_id: &str,
        decided_at_ms: u64,
    ) -> Result<Self, StorageError> {
        let action_sha256 =
            recovery_consent_action_sha256(owner_id, profile_id, version, binding, recovery_id)?;
        Ok(Self {
            approval_id: approval_id.to_owned(),
            action_sha256,
            recovery_id: Some(recovery_id.to_owned()),
            trust_level: TrustLevel::L4,
            approved: true,
            decided_at_ms,
        })
    }
}

impl fmt::Debug for L4GrantConsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("L4GrantConsent")
            .field("approval_id", &REDACTED)
            .field("action_sha256", &REDACTED)
            .field("recovery_id", &REDACTED)
            .field("trust_level", &self.trust_level)
            .field("approved", &self.approved)
            .field("decided_at_ms", &self.decided_at_ms)
            .finish()
    }
}

/// Request to create or extend one owner/profile trust binding with exact version CAS.
pub struct GrantDomainTrustBindingRequest {
    /// `0` for a new binding (`new_version == 1`); current version for an extension.
    pub expected_version: u64,
    /// Strictly `expected_version + 1`.
    pub new_version: u64,
    pub binding: DomainTrustBinding,
}

impl fmt::Debug for GrantDomainTrustBindingRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantDomainTrustBindingRequest")
            .field("expected_version", &self.expected_version)
            .field("new_version", &self.new_version)
            .field("binding", &REDACTED)
            .finish()
    }
}

/// Stored binding row including owner/profile isolation, version, sequence, and provenance.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredDomainTrustBinding {
    pub owner_id: String,
    pub profile_id: String,
    pub version: u64,
    pub row_sequence: u64,
    pub approval_id: String,
    pub binding: DomainTrustBinding,
    pub revoked_at_ms: Option<u64>,
}

impl fmt::Debug for StoredDomainTrustBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDomainTrustBinding")
            .field("owner_id", &REDACTED)
            .field("profile_id", &REDACTED)
            .field("binding_id", &REDACTED)
            .field("version", &self.version)
            .field("row_sequence", &self.row_sequence)
            .field("approval_id", &REDACTED)
            .field("revoked", &self.binding.revoked)
            .finish()
    }
}

/// Per-binding freshness evidence obtained from a trusted source outside this DB copy.
///
/// Adapter boundary: this value MUST be resolved before the transaction by an adapter reading
/// independent state (for example an OS-level anchor or verified external journal), never by
/// querying the profile DB copy under verification. This module never derives it from `StorageTx`.
#[derive(Clone, PartialEq, Eq)]
pub struct IndependentTrustFreshness {
    owner_id: String,
    profile_id: String,
    binding_id: String,
    version: u64,
    row_sequence: u64,
    revoked: bool,
    revoked_at_ms: Option<u64>,
}

impl IndependentTrustFreshness {
    /// Wraps evidence that an independent trusted adapter observed for one exact binding row.
    ///
    /// Must not be synthesized from a read of the profile database being verified; doing so
    /// defeats rollback protection. The caller/adapter owns that provenance boundary.
    pub fn from_independent_source(
        owner_id: &str,
        profile_id: &str,
        binding_id: &str,
        version: u64,
        row_sequence: u64,
        revoked: bool,
        revoked_at_ms: Option<u64>,
    ) -> Result<Self, StorageError> {
        if !is_clean_identifier(owner_id, 256)
            || !is_clean_identifier(profile_id, 256)
            || !is_clean_identifier(binding_id, 256)
            || version == 0
            || row_sequence == 0
            || !is_js_safe_u64(version)
            || !is_js_safe_u64(row_sequence)
            || revoked != revoked_at_ms.is_some()
            || revoked_at_ms.is_some_and(|ts| ts == 0 || !is_js_safe_u64(ts))
        {
            return Err(trust_err("invalid domain trust freshness evidence"));
        }
        Ok(Self {
            owner_id: owner_id.to_owned(),
            profile_id: profile_id.to_owned(),
            binding_id: binding_id.to_owned(),
            version,
            row_sequence,
            revoked,
            revoked_at_ms,
        })
    }
}

impl fmt::Debug for IndependentTrustFreshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndependentTrustFreshness")
            .field("owner_id", &REDACTED)
            .field("profile_id", &REDACTED)
            .field("binding_id", &REDACTED)
            .field("version", &self.version)
            .field("row_sequence", &self.row_sequence)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Freshness evidence distinct from HMAC integrity; a valid HMAC alone never authorizes issuance.
pub enum TrustFreshness {
    /// Integrity was checked, but currentness is unproven (restored copy): issuance denied.
    Unverified,
    /// Independent state outside this DB copy observed the exact binding row/version/status.
    Independent(IndependentTrustFreshness),
    /// Fresh L4 re-confirmation bound to one specific recovery context (`recovery_id`) and a new
    /// `approval_id`; a consent from any earlier check does not match a later recovery context.
    ///
    /// Both identifiers are recorded uniquely and atomically per `(owner_id, profile_id)` in
    /// `domain_trust_consumed_consents` after all checks pass (never on rejection or rollback).
    /// This protects one live DB file across restarts; on full-DB rollback both tables revert.
    NewConsent {
        consent: L4GrantConsent,
        recovery_id: String,
    },
}

impl fmt::Debug for TrustFreshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified => f.write_str("TrustFreshness::Unverified"),
            Self::Independent(evidence) => write!(f, "TrustFreshness::Independent({evidence:?})"),
            Self::NewConsent { .. } => f.write_str("TrustFreshness::NewConsent([REDACTED])"),
        }
    }
}

/// Inputs for one destination authorization pre-check (not a final `#33` send permit).
pub struct DestinationTrustAccessRequest {
    pub binding_id: String,
    pub expected_version: u64,
    pub dispatch: DomainDispatchFacts,
    /// Effective taint from trusted operation context; passed to `verify_domain_dispatch`.
    pub effective_taint: TaintLevel,
    pub cumulative_spent: BudgetEnvelope,
    pub active_policy_sha256: String,
    pub now_ms: u64,
}

impl fmt::Debug for DestinationTrustAccessRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DestinationTrustAccessRequest")
            .field("binding_id", &REDACTED)
            .field("expected_version", &self.expected_version)
            .field("dispatch", &REDACTED)
            .field("effective_taint", &self.effective_taint)
            .field("cumulative_spent", &REDACTED)
            .field("active_policy_sha256", &REDACTED)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Result of the local trust pre-check; final `#33` admission and reservation remain separate.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustAuthorizationDecision {
    pub binding_id: String,
    pub version: u64,
    pub row_sequence: u64,
}

impl fmt::Debug for TrustAuthorizationDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAuthorizationDecision")
            .field("binding_id", &REDACTED)
            .field("version", &self.version)
            .field("row_sequence", &self.row_sequence)
            .finish()
    }
}

/// Trusted owner/profile scope for verified read/list/use entry points.
#[derive(Clone, Copy)]
pub struct TrustAccessContext<'a> {
    pub ctx: &'a TrustedContext,
    pub owner: &'a OwnerContext,
    pub profile_id: &'a ProfileId,
}

/// Trusted command envelope for verified grant/revoke transactions.
///
/// The command method is pinned by the called function, never supplied by a DTO.
#[derive(Clone, Copy)]
pub struct TrustCommandEnvelope<'a> {
    pub ctx: &'a TrustedContext,
    pub owner: &'a OwnerContext,
    pub profile_id: &'a ProfileId,
    pub operation_key: &'a OperationKey,
    pub params_schema_version: u32,
}

/// Historical domain action recorded in a shared command receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainTrustCommandAction {
    Grant,
    Revoke,
}

/// Cleaned command outcome: historical operation status only, never a bearer permit.
#[derive(Clone, PartialEq, Eq)]
pub struct DomainTrustCommandOutcome {
    pub action: DomainTrustCommandAction,
    pub binding_id: String,
    pub version: u64,
    pub row_sequence: u64,
    pub replayed: bool,
}

impl fmt::Debug for DomainTrustCommandOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainTrustCommandOutcome")
            .field("action", &self.action)
            .field("binding_id", &REDACTED)
            .field("version", &self.version)
            .field("row_sequence", &self.row_sequence)
            .field("replayed", &self.replayed)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTrustCommandResult {
    action: String,
    binding_id: String,
    version: u64,
    row_sequence: u64,
}

struct CanonicalBytes {
    bytes: Vec<u8>,
}

impl CanonicalBytes {
    fn new(domain: &[u8]) -> Self {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(domain.len() as u64).to_be_bytes());
        bytes.extend_from_slice(domain);
        Self { bytes }
    }

    fn write_bytes(&mut self, value: &[u8]) {
        self.bytes
            .extend_from_slice(&(value.len() as u64).to_be_bytes());
        self.bytes.extend_from_slice(value);
    }

    fn write_str(&mut self, value: &str) {
        self.write_bytes(value.as_bytes());
    }

    fn write_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn write_bool(&mut self, value: bool) {
        self.bytes.push(u8::from(value));
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => {
                self.write_bool(true);
                self.write_u64(v);
            }
            None => self.write_bool(false),
        }
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => {
                self.write_bool(true);
                self.write_str(v);
            }
            None => self.write_bool(false),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

fn trust_err(reason: &'static str) -> StorageError {
    StorageError::TransactionFailed(reason.to_owned())
}

fn integrity_err(detail: &'static str) -> StorageError {
    StorageError::IntegrityCheckFailed {
        detail: detail.to_owned(),
    }
}

fn row_malformed_err() -> StorageError {
    integrity_err(ROW_MALFORMED_DETAIL)
}

fn to_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| trust_err("domain trust binding integer out of range"))
}

fn to_u64(value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| row_malformed_err())
}

fn peer_scope_tag(scope: PeerTrustScope) -> Option<&'static str> {
    matches!(scope, PeerTrustScope::OwnerLocalOnly).then_some(PEER_SCOPE_OWNER_LOCAL_ONLY)
}

fn class_tag(class: DataSensitivityClass) -> Option<&'static str> {
    match class {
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

fn encode_binding_core(
    enc: &mut CanonicalBytes,
    binding: &DomainTrustBinding,
) -> Result<(), StorageError> {
    enc.write_str(&binding.origin);
    let scope =
        peer_scope_tag(binding.peer_scope).ok_or_else(|| trust_err("unsupported peer scope"))?;
    enc.write_str(scope);
    enc.write_u64(binding.allowed_classes.len() as u64);
    for class in &binding.allowed_classes {
        let tag = class_tag(*class).ok_or_else(|| trust_err("unsupported sensitivity class"))?;
        enc.write_str(tag);
    }
    enc.write_u64(binding.allowed_methods.len() as u64);
    for method in &binding.allowed_methods {
        enc.write_str(method);
    }
    enc.write_u64(binding.path_prefixes.len() as u64);
    for prefix in &binding.path_prefixes {
        enc.write_str(prefix);
    }
    match binding.max_budget {
        Some(budget) => {
            enc.write_bool(true);
            enc.write_u64(budget.max_usd_micros);
            enc.write_u64(budget.max_tokens);
            enc.write_u64(budget.max_wall_time_ms);
            enc.write_u64(u64::from(budget.max_steps));
        }
        None => enc.write_bool(false),
    }
    enc.write_str(&binding.approved_by);
    enc.write_u64(binding.verified_at_ms);
    enc.write_opt_u64(binding.expires_at_ms);
    enc.write_opt_str(binding.policy_sha256.as_deref());
    enc.write_bool(binding.revoked);
    Ok(())
}

fn encode_binding_row(record: &StoredDomainTrustBinding) -> Result<Vec<u8>, StorageError> {
    let mut enc = CanonicalBytes::new(HMAC_DOMAIN);
    enc.write_str(&record.owner_id);
    enc.write_str(&record.profile_id);
    enc.write_str(&record.binding.binding_id);
    enc.write_u64(record.version);
    enc.write_u64(record.row_sequence);
    enc.write_str(&record.approval_id);
    encode_binding_core(&mut enc, &record.binding)?;
    enc.write_opt_u64(record.revoked_at_ms);
    Ok(enc.into_bytes())
}

fn compute_row_mac(
    key: &DestinationTrustHmacKey,
    record: &StoredDomainTrustBinding,
) -> Result<[u8; 32], StorageError> {
    let payload = encode_binding_row(record)?;
    let mut mac = HmacSha256::new_from_slice(key.as_bytes())
        .map_err(|_| StorageError::InvalidKey("invalid domain trust hmac key"))?;
    mac.update(&payload);
    Ok(mac.finalize().into_bytes().into())
}

fn verify_row_mac(
    key: &DestinationTrustHmacKey,
    record: &StoredDomainTrustBinding,
    expected_tag: &[u8],
) -> Result<(), StorageError> {
    let payload = encode_binding_row(record)?;
    let mut mac = HmacSha256::new_from_slice(key.as_bytes())
        .map_err(|_| StorageError::InvalidKey("invalid domain trust hmac key"))?;
    mac.update(&payload);
    mac.verify_slice(expected_tag)
        .map_err(|_| integrity_err(HMAC_FAILURE_DETAIL))
}

/// Computes the deterministic SHA-256 digest shown to a human L4 prompt for a grant/extension.
pub fn grant_consent_action_sha256(
    owner_id: &str,
    profile_id: &str,
    version: u64,
    binding: &DomainTrustBinding,
) -> Result<String, StorageError> {
    if !is_clean_identifier(owner_id, 256)
        || !is_clean_identifier(profile_id, 256)
        || version == 0
        || !is_js_safe_u64(version)
    {
        return Err(trust_err("invalid domain trust consent parameters"));
    }
    let mut enc = CanonicalBytes::new(CONSENT_DOMAIN);
    enc.write_str(owner_id);
    enc.write_str(profile_id);
    enc.write_str(&binding.binding_id);
    enc.write_u64(version);
    encode_binding_core(&mut enc, binding)?;
    let bytes = enc.into_bytes();
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(to_lower_hex(&digest))
}

fn recovery_consent_action_sha256(
    owner_id: &str,
    profile_id: &str,
    version: u64,
    binding: &DomainTrustBinding,
    recovery_id: &str,
) -> Result<String, StorageError> {
    if !is_clean_identifier(owner_id, 256)
        || !is_clean_identifier(profile_id, 256)
        || !is_clean_identifier(recovery_id, 256)
        || version == 0
        || !is_js_safe_u64(version)
    {
        return Err(trust_err(
            "invalid domain trust recovery consent parameters",
        ));
    }
    let mut enc = CanonicalBytes::new(RECOVERY_CONSENT_DOMAIN);
    enc.write_str(owner_id);
    enc.write_str(profile_id);
    enc.write_str(&binding.binding_id);
    enc.write_u64(version);
    enc.write_str(recovery_id);
    encode_binding_core(&mut enc, binding)?;
    let bytes = enc.into_bytes();
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(to_lower_hex(&digest))
}

fn validate_strict_binding(binding: &DomainTrustBinding) -> Result<(), StorageError> {
    binding
        .validate()
        .map_err(|_| trust_err("invalid domain trust binding"))?;
    if !matches!(binding.peer_scope, PeerTrustScope::OwnerLocalOnly) {
        return Err(trust_err("domain trust scope must be owner local only"));
    }
    if binding.revoked {
        return Err(trust_err("revoked domain trust binding cannot be granted"));
    }
    if binding.allowed_methods.is_empty() {
        return Err(trust_err("domain trust binding methods must not be empty"));
    }
    if binding.path_prefixes.is_empty()
        || !binding
            .path_prefixes
            .iter()
            .all(|prefix| is_canonical_rfc3986_path(prefix))
    {
        return Err(trust_err("domain trust paths must be canonical"));
    }
    if binding.max_budget.is_none() {
        return Err(trust_err("domain trust binding requires a budget"));
    }
    if binding.expires_at_ms.is_none() {
        return Err(trust_err("domain trust binding requires an expiry"));
    }
    if binding.policy_sha256.is_none() {
        return Err(trust_err("domain trust binding requires a policy digest"));
    }
    Ok(())
}

fn validate_grant_request(
    request: &GrantDomainTrustBindingRequest,
    owner_id: &str,
    profile_id: &str,
    consent: &L4GrantConsent,
    now_ms: u64,
) -> Result<(), StorageError> {
    if !is_js_safe_u64(now_ms) || now_ms == 0 {
        return Err(trust_err("invalid trust timestamp"));
    }
    if !is_js_safe_u64(request.expected_version) || !is_js_safe_u64(request.new_version) {
        return Err(trust_err("invalid domain trust binding version"));
    }
    if request.expected_version == 0 {
        if request.new_version != 1 {
            return Err(trust_err("invalid domain trust binding version transition"));
        }
    } else {
        let next = request
            .expected_version
            .checked_add(1)
            .ok_or_else(|| trust_err("domain trust binding version overflow"))?;
        if request.new_version != next {
            return Err(trust_err("invalid domain trust binding version transition"));
        }
    }
    validate_strict_binding(&request.binding)?;
    let Some(expires_at_ms) = request.binding.expires_at_ms else {
        return Err(trust_err("domain trust binding requires an expiry"));
    };
    if now_ms < request.binding.verified_at_ms || now_ms >= expires_at_ms {
        return Err(trust_err("domain trust binding outside validity window"));
    }
    consent.validate_for(
        owner_id,
        profile_id,
        request.new_version,
        &request.binding,
        now_ms,
    )?;
    if consent.decided_at_ms > request.binding.verified_at_ms {
        return Err(trust_err("l4 approval after binding verification"));
    }
    Ok(())
}

struct VerifiedOwner<'a> {
    owner_id: &'a str,
    profile_id: &'a str,
}

/// Checks trusted local owner context before any metadata or binding read.
fn verify_local_owner<'a>(
    owner: &'a OwnerContext,
    profile_id: &ProfileId,
) -> Result<VerifiedOwner<'a>, StorageError> {
    if !owner.is_owner_local || owner.peer_id.is_some() {
        return Err(trust_err("domain trust owner access denied"));
    }
    if owner.profile_id != profile_id.as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    if !is_clean_identifier(&owner.user_id, 256) || !is_clean_identifier(&owner.profile_id, 256) {
        return Err(trust_err("invalid domain trust owner context"));
    }
    Ok(VerifiedOwner {
        owner_id: owner.user_id.as_str(),
        profile_id: owner.profile_id.as_str(),
    })
}

/// Binds the passed transaction to the profile recorded in existing `#79` metadata.
#[cfg(test)]
fn verify_profile_binding(tx: &StorageTx<'_>, profile_id: &ProfileId) -> Result<(), StorageError> {
    let row = tx.query_row(SELECT_META_PROFILE_SQL, &[])?;
    if row.get_text(0)? != profile_id.as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    Ok(())
}

fn parse_opt_i64(row: &SqlRow, idx: usize) -> Result<Option<i64>, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Integer(v)) => Ok(Some(*v)),
        _ => Err(row_malformed_err()),
    }
}

fn parse_opt_u64(row: &SqlRow, idx: usize) -> Result<Option<u64>, StorageError> {
    match parse_opt_i64(row, idx)? {
        Some(v) => Ok(Some(to_u64(v)?)),
        None => Ok(None),
    }
}

fn parse_opt_text(row: &SqlRow, idx: usize) -> Result<Option<String>, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Text(v)) => Ok(Some(v.clone())),
        _ => Err(row_malformed_err()),
    }
}

fn parse_blob(row: &SqlRow, idx: usize) -> Result<Vec<u8>, StorageError> {
    match row.get(idx) {
        Some(SqlValue::Blob(v)) => Ok(v.clone()),
        _ => Err(row_malformed_err()),
    }
}

fn parse_budget_columns(row: &SqlRow) -> Result<Option<BudgetEnvelope>, StorageError> {
    let usd = parse_opt_i64(row, 11)?;
    let tokens = parse_opt_i64(row, 12)?;
    let wall = parse_opt_i64(row, 13)?;
    let steps = parse_opt_i64(row, 14)?;
    match (usd, tokens, wall, steps) {
        (None, None, None, None) => Ok(None),
        (Some(usd), Some(tokens), Some(wall), Some(steps)) => {
            let max_steps = u32::try_from(to_u64(steps)?).map_err(|_| row_malformed_err())?;
            Ok(Some(BudgetEnvelope {
                max_usd_micros: to_u64(usd)?,
                max_tokens: to_u64(tokens)?,
                max_wall_time_ms: to_u64(wall)?,
                max_steps,
            }))
        }
        _ => Err(row_malformed_err()),
    }
}

fn parse_binding_row(
    row: &SqlRow,
    key: &DestinationTrustHmacKey,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let owner_id = row.get_text(0)?.to_owned();
    let profile_id = row.get_text(1)?.to_owned();
    let binding_id = row.get_text(2)?.to_owned();
    let version = to_u64(row.get_i64(3)?)?;
    let row_sequence = to_u64(row.get_i64(4)?)?;
    let approval_id = row.get_text(5)?.to_owned();
    let origin = row.get_text(6)?.to_owned();
    if row.get_text(7)? != PEER_SCOPE_OWNER_LOCAL_ONLY {
        return Err(row_malformed_err());
    }
    let allowed_classes = serde_json::from_str::<Vec<DataSensitivityClass>>(row.get_text(8)?)
        .map_err(|_| row_malformed_err())?;
    let allowed_methods =
        serde_json::from_str::<Vec<String>>(row.get_text(9)?).map_err(|_| row_malformed_err())?;
    let path_prefixes =
        serde_json::from_str::<Vec<String>>(row.get_text(10)?).map_err(|_| row_malformed_err())?;
    let max_budget = parse_budget_columns(row)?;
    let approved_by = row.get_text(15)?.to_owned();
    let verified_at_ms = to_u64(row.get_i64(16)?)?;
    let expires_at_ms = parse_opt_u64(row, 17)?;
    let policy_sha256 = parse_opt_text(row, 18)?;
    let revoked = match row.get_i64(19)? {
        0 => false,
        1 => true,
        _ => return Err(row_malformed_err()),
    };
    let revoked_at_ms = parse_opt_u64(row, 20)?;
    let row_hmac = parse_blob(row, 21)?;
    let record = StoredDomainTrustBinding {
        owner_id,
        profile_id,
        version,
        row_sequence,
        approval_id,
        binding: DomainTrustBinding {
            binding_id,
            origin,
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            allowed_classes,
            allowed_methods,
            path_prefixes,
            max_budget,
            approved_by,
            verified_at_ms,
            expires_at_ms,
            policy_sha256,
            revoked,
        },
        revoked_at_ms,
    };
    let tombstone_time_valid = match record.revoked_at_ms {
        Some(revoked_at_ms) => {
            record.binding.revoked && revoked_at_ms >= record.binding.verified_at_ms
        }
        None => !record.binding.revoked,
    };
    if record.version == 0 || record.row_sequence == 0 || !tombstone_time_valid {
        return Err(row_malformed_err());
    }
    verify_row_mac(key, &record, &row_hmac)?;
    Ok(record)
}

fn row_sql_values(
    record: &StoredDomainTrustBinding,
    row_hmac: &[u8; 32],
) -> Result<Vec<SqlValue>, StorageError> {
    let scope = peer_scope_tag(record.binding.peer_scope)
        .ok_or_else(|| trust_err("unsupported peer scope"))?;
    let classes = serde_json::to_string(&record.binding.allowed_classes)
        .map_err(|_| trust_err("domain trust binding serialization failed"))?;
    let methods = serde_json::to_string(&record.binding.allowed_methods)
        .map_err(|_| trust_err("domain trust binding serialization failed"))?;
    let paths = serde_json::to_string(&record.binding.path_prefixes)
        .map_err(|_| trust_err("domain trust binding serialization failed"))?;
    let mut values = vec![
        SqlValue::Text(record.owner_id.clone()),
        SqlValue::Text(record.profile_id.clone()),
        SqlValue::Text(record.binding.binding_id.clone()),
        SqlValue::Integer(to_i64(record.version)?),
        SqlValue::Integer(to_i64(record.row_sequence)?),
        SqlValue::Text(record.approval_id.clone()),
        SqlValue::Text(record.binding.origin.clone()),
        SqlValue::Text(scope.to_owned()),
        SqlValue::Text(classes),
        SqlValue::Text(methods),
        SqlValue::Text(paths),
    ];
    match record.binding.max_budget {
        Some(budget) => {
            values.push(SqlValue::Integer(to_i64(budget.max_usd_micros)?));
            values.push(SqlValue::Integer(to_i64(budget.max_tokens)?));
            values.push(SqlValue::Integer(to_i64(budget.max_wall_time_ms)?));
            values.push(SqlValue::Integer(i64::from(budget.max_steps)));
        }
        None => {
            values.push(SqlValue::Null);
            values.push(SqlValue::Null);
            values.push(SqlValue::Null);
            values.push(SqlValue::Null);
        }
    }
    values.push(SqlValue::Text(record.binding.approved_by.clone()));
    values.push(SqlValue::Integer(to_i64(record.binding.verified_at_ms)?));
    values.push(match record.binding.expires_at_ms {
        Some(v) => SqlValue::Integer(to_i64(v)?),
        None => SqlValue::Null,
    });
    values.push(match &record.binding.policy_sha256 {
        Some(v) => SqlValue::Text(v.clone()),
        None => SqlValue::Null,
    });
    let revoked_flag: i64 = if record.binding.revoked { 1 } else { 0 };
    values.push(SqlValue::Integer(revoked_flag));
    values.push(match record.revoked_at_ms {
        Some(v) => SqlValue::Integer(to_i64(v)?),
        None => SqlValue::Null,
    });
    values.push(SqlValue::Blob(row_hmac.to_vec()));
    Ok(values)
}

fn insert_binding_row(
    tx: &mut StorageTx<'_>,
    key: &DestinationTrustHmacKey,
    record: &StoredDomainTrustBinding,
) -> Result<(), StorageError> {
    let row_hmac = compute_row_mac(key, record)?;
    let values = row_sql_values(record, &row_hmac)?;
    match tx.execute(INSERT_BINDING_SQL, &values) {
        Ok(1) => Ok(()),
        Ok(_) => Err(trust_err("domain trust binding insert failed")),
        Err(StorageError::Database {
            message: "constraint violation",
            ..
        }) => Err(trust_err("domain trust binding version conflict")),
        Err(err) => Err(err),
    }
}

fn update_binding_row(
    tx: &mut StorageTx<'_>,
    key: &DestinationTrustHmacKey,
    record: &StoredDomainTrustBinding,
    expected_version: u64,
) -> Result<(), StorageError> {
    let row_hmac = compute_row_mac(key, record)?;
    let values = row_sql_values(record, &row_hmac)?;
    let mut params = Vec::with_capacity(23);
    params.extend_from_slice(&values[3..22]);
    params.push(values[0].clone());
    params.push(values[1].clone());
    params.push(values[2].clone());
    params.push(SqlValue::Integer(to_i64(expected_version)?));
    match tx.execute(UPDATE_BINDING_SQL, &params)? {
        1 => Ok(()),
        _ => Err(trust_err("domain trust binding version conflict")),
    }
}

fn next_row_sequence(tx: &StorageTx<'_>, profile_id: &str) -> Result<u64, StorageError> {
    let row = tx.query_row(
        SELECT_MAX_SEQUENCE_SQL,
        &[SqlValue::Text(profile_id.to_owned())],
    )?;
    let current = to_u64(row.get_i64(0)?)?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| trust_err("domain trust sequence overflow"))?;
    if !is_js_safe_u64(next) {
        return Err(trust_err("domain trust sequence overflow"));
    }
    Ok(next)
}

fn fetch_existing_binding(
    tx: &StorageTx<'_>,
    owner: &VerifiedOwner<'_>,
    binding_id: &str,
    key: &DestinationTrustHmacKey,
) -> Result<Option<StoredDomainTrustBinding>, StorageError> {
    let params = [
        SqlValue::Text(owner.owner_id.to_owned()),
        SqlValue::Text(owner.profile_id.to_owned()),
        SqlValue::Text(binding_id.to_owned()),
    ];
    let exists = tx.query_row(EXISTS_BINDING_SQL, &params)?;
    if exists.get_i64(0)? == 0 {
        return Ok(None);
    }
    let row = tx.query_row(SELECT_BINDING_SQL, &params)?;
    let record = parse_binding_row(&row, key)?;
    if record.owner_id != owner.owner_id
        || record.profile_id != owner.profile_id
        || record.binding.binding_id != binding_id
    {
        return Err(row_malformed_err());
    }
    Ok(Some(record))
}

fn deny_to_storage_error(code: DomainDenyCode) -> StorageError {
    let reason = match code {
        DomainDenyCode::BindingMissing => "domain trust binding missing",
        DomainDenyCode::BindingRevoked => "domain trust binding revoked",
        DomainDenyCode::OwnerMismatch => "domain trust owner mismatch",
        DomainDenyCode::TaintDenied => "domain trust taint denied",
        DomainDenyCode::OriginDenied => "domain trust origin denied",
        DomainDenyCode::ClassDenied => "domain trust class denied",
        DomainDenyCode::TtlDenied => "domain trust ttl denied",
        DomainDenyCode::PolicyShaMismatch => "domain trust policy mismatch",
        DomainDenyCode::MethodDenied => "domain trust method denied",
        DomainDenyCode::PathDenied => "domain trust path denied",
        DomainDenyCode::SingleBudgetExceeded => "domain trust single budget denied",
        DomainDenyCode::CumulativeBudgetExceeded => "domain trust cumulative budget denied",
    };
    trust_err(reason)
}

fn trust_level_tag(level: TrustLevel) -> &'static str {
    match level {
        TrustLevel::L0 => "L0",
        TrustLevel::L1 => "L1",
        TrustLevel::L2 => "L2",
        TrustLevel::L3 => "L3",
        TrustLevel::L4 => "L4",
    }
}

fn sha256_fingerprint(bytes: Vec<u8>) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    digest.to_vec()
}

fn grant_command_canonical_payload(
    owner_id: &str,
    profile_id: &str,
    request: &GrantDomainTrustBindingRequest,
    consent: &L4GrantConsent,
) -> Result<Vec<u8>, StorageError> {
    if !is_clean_identifier(owner_id, 256)
        || !is_clean_identifier(profile_id, 256)
        || !is_clean_identifier(&request.binding.binding_id, 256)
        || !is_js_safe_u64(request.expected_version)
        || !is_js_safe_u64(request.new_version)
        || !is_clean_identifier(&consent.approval_id, 256)
        || !is_lower_sha256_hex(&consent.action_sha256)
        || consent.recovery_id.is_some()
        || !is_js_safe_u64(consent.decided_at_ms)
    {
        return Err(trust_err("invalid domain trust command parameters"));
    }
    let mut enc = CanonicalBytes::new(COMMAND_GRANT_DOMAIN);
    enc.write_str(owner_id);
    enc.write_str(profile_id);
    enc.write_str(&request.binding.binding_id);
    enc.write_u64(request.expected_version);
    enc.write_u64(request.new_version);
    encode_binding_core(&mut enc, &request.binding)?;
    enc.write_str(&consent.approval_id);
    enc.write_str(&consent.action_sha256);
    enc.write_str(trust_level_tag(consent.trust_level));
    enc.write_bool(consent.approved);
    enc.write_u64(consent.decided_at_ms);
    Ok(sha256_fingerprint(enc.into_bytes()))
}

fn revoke_command_canonical_payload(
    owner_id: &str,
    profile_id: &str,
    binding_id: &str,
    expected_version: u64,
) -> Result<Vec<u8>, StorageError> {
    if !is_clean_identifier(owner_id, 256)
        || !is_clean_identifier(profile_id, 256)
        || !is_clean_identifier(binding_id, 256)
        || expected_version == 0
        || !is_js_safe_u64(expected_version)
    {
        return Err(trust_err("invalid domain trust command parameters"));
    }
    let mut enc = CanonicalBytes::new(COMMAND_REVOKE_DOMAIN);
    enc.write_str(owner_id);
    enc.write_str(profile_id);
    enc.write_str(binding_id);
    enc.write_u64(expected_version);
    Ok(sha256_fingerprint(enc.into_bytes()))
}

/// Verifies trusted owner context before any metadata or binding read.
fn verify_trusted_identity<'a>(
    owner: &'a OwnerContext,
    ctx: &TrustedContext,
    profile_id: &ProfileId,
) -> Result<VerifiedOwner<'a>, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    if ctx.profile_id() != profile_id {
        return Err(StorageError::ProfileMismatch);
    }
    if ctx.owner_id() != verified.owner_id {
        return Err(trust_err("domain trust owner mismatch"));
    }
    Ok(verified)
}

fn build_trust_result_json(
    action: &str,
    record: &StoredDomainTrustBinding,
) -> Result<String, StorageError> {
    let stored = StoredTrustCommandResult {
        action: action.to_owned(),
        binding_id: record.binding.binding_id.clone(),
        version: record.version,
        row_sequence: record.row_sequence,
    };
    serde_json::to_string(&stored)
        .map_err(|_| trust_err("domain trust result serialization failed"))
}

fn parse_stored_trust_result(
    result_json: &str,
    replayed: bool,
) -> Result<DomainTrustCommandOutcome, StorageError> {
    let stored: StoredTrustCommandResult = serde_json::from_str(result_json)
        .map_err(|_| integrity_err(STORED_RESULT_INVALID_DETAIL))?;
    let action = match stored.action.as_str() {
        ACTION_GRANT => DomainTrustCommandAction::Grant,
        ACTION_REVOKE => DomainTrustCommandAction::Revoke,
        _ => return Err(integrity_err(STORED_RESULT_INVALID_DETAIL)),
    };
    if !is_clean_identifier(&stored.binding_id, 256)
        || stored.version == 0
        || !is_js_safe_u64(stored.version)
        || stored.row_sequence == 0
        || !is_js_safe_u64(stored.row_sequence)
    {
        return Err(integrity_err(STORED_RESULT_INVALID_DETAIL));
    }
    Ok(DomainTrustCommandOutcome {
        action,
        binding_id: stored.binding_id,
        version: stored.version,
        row_sequence: stored.row_sequence,
        replayed,
    })
}

fn trust_outbox_payload(
    action: &str,
    record: &StoredDomainTrustBinding,
) -> Result<String, StorageError> {
    if action != ACTION_GRANT && action != ACTION_REVOKE {
        return Err(trust_err("invalid domain trust audit action"));
    }
    let payload = serde_json::json!({
        "action": action,
        "binding_id": record.binding.binding_id.as_str(),
        "binding_version": record.version,
        "row_sequence": record.row_sequence,
    });
    serde_json::to_string(&payload)
        .map_err(|_| trust_err("domain trust outbox serialization failed"))
}

fn add_cost(total: &mut usize, value: usize) -> Result<(), StorageError> {
    *total = total
        .checked_add(value)
        .ok_or_else(|| trust_err("domain trust command size overflow"))?;
    Ok(())
}

fn sql_values_cost(values: &[SqlValue]) -> Result<usize, StorageError> {
    let mut total = 0usize;
    for value in values {
        let size = match value {
            SqlValue::Null => 0,
            SqlValue::Integer(_) | SqlValue::Real(_) => 8,
            SqlValue::Text(text) => text.len(),
            SqlValue::Blob(bytes) => bytes.len(),
        };
        add_cost(&mut total, size)?;
    }
    Ok(total)
}

fn journal_entry_cost(
    record: &StoredDomainTrustBinding,
    action: &str,
) -> Result<usize, StorageError> {
    let mut total = 0usize;
    add_cost(&mut total, record.owner_id.len())?;
    add_cost(&mut total, record.profile_id.len())?;
    add_cost(&mut total, action.len())?;
    add_cost(&mut total, record.binding.binding_id.len())?;
    add_cost(&mut total, record.approval_id.len())?;
    add_cost(&mut total, 32)?; // four i64 columns: journal_seq, version, row_sequence, time
    Ok(total)
}

fn command_cost(
    record: &StoredDomainTrustBinding,
    action: &str,
    canonical_len: usize,
    result_len: usize,
    event_payload_len: usize,
    command: &CommandRequest<'_>,
) -> Result<usize, StorageError> {
    let row_values = row_sql_values(record, &[0u8; 32])?;
    let mut total = sql_values_cost(&row_values)?;
    add_cost(&mut total, journal_entry_cost(record, action)?)?;
    add_cost(&mut total, canonical_len)?;
    add_cost(&mut total, result_len)?;
    add_cost(&mut total, event_payload_len)?;
    add_cost(&mut total, command.ctx.owner_id().len())?;
    add_cost(&mut total, command.ctx.profile_id().as_str().len())?;
    add_cost(&mut total, command.method.len())?;
    add_cost(&mut total, command.operation_key.as_str().len())?;
    add_cost(&mut total, TRUST_OUTBOX_TOPIC.len())?;
    add_cost(&mut total, 64)?;
    Ok(total)
}

fn append_domain_trust_journal(
    tx: &mut StorageTx<'_>,
    record: &StoredDomainTrustBinding,
    action: &str,
    recorded_at_ms: u64,
) -> Result<u64, StorageError> {
    if action != ACTION_GRANT && action != ACTION_REVOKE {
        return Err(trust_err("invalid domain trust audit action"));
    }
    if !is_js_safe_u64(recorded_at_ms) || recorded_at_ms == 0 {
        return Err(trust_err("invalid trust timestamp"));
    }
    let scope = [
        SqlValue::Text(record.owner_id.clone()),
        SqlValue::Text(record.profile_id.clone()),
    ];
    let row = tx.query_row(SELECT_MAX_JOURNAL_SEQ_SQL, &scope)?;
    let current = to_u64(row.get_i64(0)?)?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| trust_err("domain trust journal sequence overflow"))?;
    if !is_js_safe_u64(next) {
        return Err(trust_err("domain trust journal sequence overflow"));
    }
    let inserted = tx.execute(
        INSERT_JOURNAL_SQL,
        &[
            SqlValue::Text(record.owner_id.clone()),
            SqlValue::Text(record.profile_id.clone()),
            SqlValue::Integer(to_i64(next)?),
            SqlValue::Text(action.to_owned()),
            SqlValue::Text(record.binding.binding_id.clone()),
            SqlValue::Integer(to_i64(record.version)?),
            SqlValue::Integer(to_i64(record.row_sequence)?),
            SqlValue::Text(record.approval_id.clone()),
            SqlValue::Integer(to_i64(recorded_at_ms)?),
        ],
    )?;
    if inserted != 1 {
        return Err(trust_err("domain trust journal insert failed"));
    }
    Ok(next)
}

enum GrantPlacement {
    Insert,
    Update { expected_version: u64 },
}

fn plan_grant_record(
    tx: &mut StorageTx<'_>,
    verified: &VerifiedOwner<'_>,
    key: &DestinationTrustHmacKey,
    request: &GrantDomainTrustBindingRequest,
    approval_id: &str,
) -> Result<(StoredDomainTrustBinding, GrantPlacement), StorageError> {
    let binding_id = request.binding.binding_id.as_str();
    let existing = fetch_existing_binding(tx, verified, binding_id, key)?;
    let placement = match &existing {
        Some(current) => {
            if current.binding.revoked {
                return Err(trust_err("domain trust binding is revoked"));
            }
            if request.expected_version != current.version {
                return Err(trust_err("domain trust binding version conflict"));
            }
            GrantPlacement::Update {
                expected_version: current.version,
            }
        }
        None => {
            if request.expected_version != 0 {
                return Err(trust_err("domain trust binding not found"));
            }
            GrantPlacement::Insert
        }
    };
    let row_sequence = next_row_sequence(tx, verified.profile_id)?;
    let record = StoredDomainTrustBinding {
        owner_id: verified.owner_id.to_owned(),
        profile_id: verified.profile_id.to_owned(),
        version: request.new_version,
        row_sequence,
        approval_id: approval_id.to_owned(),
        binding: request.binding.clone(),
        revoked_at_ms: None,
    };
    Ok((record, placement))
}

fn apply_grant_mutation(
    tx: &mut StorageTx<'_>,
    key: &DestinationTrustHmacKey,
    record: &StoredDomainTrustBinding,
    placement: GrantPlacement,
) -> Result<(), StorageError> {
    match placement {
        GrantPlacement::Insert => insert_binding_row(tx, key, record),
        GrantPlacement::Update { expected_version } => {
            update_binding_row(tx, key, record, expected_version)
        }
    }
}

enum RevokePlan {
    AlreadyRevoked,
    Update {
        record: Box<StoredDomainTrustBinding>,
        expected_version: u64,
    },
}

fn plan_revoke_record(
    tx: &mut StorageTx<'_>,
    verified: &VerifiedOwner<'_>,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
    expected_version: u64,
    now_ms: u64,
    allow_repeat: bool,
) -> Result<RevokePlan, StorageError> {
    if !is_clean_identifier(binding_id, 256) {
        return Err(trust_err("invalid domain trust binding identifier"));
    }
    if !is_js_safe_u64(expected_version) || expected_version == 0 {
        return Err(trust_err("invalid domain trust binding version"));
    }
    if !is_js_safe_u64(now_ms) || now_ms == 0 {
        return Err(trust_err("invalid trust timestamp"));
    }
    let Some(mut current) = fetch_existing_binding(tx, verified, binding_id, key)? else {
        return Err(trust_err("domain trust binding not found"));
    };
    if current.version != expected_version {
        return Err(trust_err("domain trust binding version conflict"));
    }
    if current.binding.revoked {
        if allow_repeat {
            return Ok(RevokePlan::AlreadyRevoked);
        }
        return Err(trust_err("domain trust binding is revoked"));
    }
    let tombstone_revoked_at_ms = now_ms.max(current.binding.verified_at_ms);
    let next_version = expected_version
        .checked_add(1)
        .ok_or_else(|| trust_err("domain trust binding version overflow"))?;
    if !is_js_safe_u64(next_version) {
        return Err(trust_err("domain trust binding version overflow"));
    }
    let row_sequence = next_row_sequence(tx, verified.profile_id)?;
    let old_version = current.version;
    current.version = next_version;
    current.row_sequence = row_sequence;
    current.binding.revoked = true;
    current.revoked_at_ms = Some(tombstone_revoked_at_ms);
    Ok(RevokePlan::Update {
        record: Box::new(current),
        expected_version: old_version,
    })
}

fn list_verified_bindings(
    tx: &StorageTx<'_>,
    verified: &VerifiedOwner<'_>,
    key: &DestinationTrustHmacKey,
) -> Result<Vec<StoredDomainTrustBinding>, StorageError> {
    let owner_profile = [
        SqlValue::Text(verified.owner_id.to_owned()),
        SqlValue::Text(verified.profile_id.to_owned()),
    ];
    let count_row = tx.query_row(COUNT_BINDINGS_SQL, &owner_profile)?;
    let count = usize::try_from(count_row.get_i64(0)?)
        .map_err(|_| trust_err("invalid domain trust binding count"))?;
    if count > MAX_LISTED_BINDINGS {
        return Err(trust_err("too many domain trust bindings"));
    }
    let mut records = Vec::with_capacity(count);
    for offset in 0..count {
        let offset_i64 =
            to_i64(u64::try_from(offset).map_err(|_| trust_err("invalid domain trust offset"))?)?;
        let params = [
            SqlValue::Text(verified.owner_id.to_owned()),
            SqlValue::Text(verified.profile_id.to_owned()),
            SqlValue::Integer(offset_i64),
        ];
        let row = tx.query_row(SELECT_BINDING_PAGE_SQL, &params)?;
        let record = parse_binding_row(&row, key)?;
        if record.owner_id != verified.owner_id || record.profile_id != verified.profile_id {
            return Err(row_malformed_err());
        }
        records.push(record);
    }
    Ok(records)
}

fn get_verified_binding(
    tx: &mut StorageTx<'_>,
    verified: &VerifiedOwner<'_>,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
) -> Result<StoredDomainTrustBinding, StorageError> {
    if !is_clean_identifier(binding_id, 256) {
        return Err(trust_err("invalid domain trust binding identifier"));
    }
    fetch_existing_binding(tx, verified, binding_id, key)?
        .ok_or_else(|| trust_err("domain trust binding not found"))
}

/// Fresh L4 re-confirmation pair checked against `domain_trust_consumed_consents` and deferred
/// until the enclosing transaction confirms an admission (`AttemptDecision::Marked`).
///
/// Non-cloneable and redacted in `Debug` so identifiers never leak or get consumed twice.
pub(crate) struct PendingRecoveryConsent {
    owner_id: String,
    profile_id: String,
    binding_id: String,
    binding_version: u64,
    recovery_id: String,
    approval_id: String,
    consumed_at_ms: u64,
}

impl PendingRecoveryConsent {
    fn as_entry(&self) -> recovery::RecoveryConsumption<'_> {
        recovery::RecoveryConsumption {
            owner_id: &self.owner_id,
            profile_id: &self.profile_id,
            binding_id: &self.binding_id,
            binding_version: self.binding_version,
            recovery_id: &self.recovery_id,
            approval_id: &self.approval_id,
            consumed_at_ms: self.consumed_at_ms,
        }
    }
}

impl fmt::Debug for PendingRecoveryConsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRecoveryConsent")
            .field("owner_id", &REDACTED)
            .field("profile_id", &REDACTED)
            .field("binding_id", &REDACTED)
            .field("binding_version", &self.binding_version)
            .field("recovery_id", &REDACTED)
            .field("approval_id", &REDACTED)
            .field("consumed_at_ms", &self.consumed_at_ms)
            .finish()
    }
}

fn authorize_binding_record_deferred(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    verified: &VerifiedOwner<'_>,
    key: &DestinationTrustHmacKey,
    request: &DestinationTrustAccessRequest,
    freshness: TrustFreshness,
) -> Result<(StoredDomainTrustBinding, Option<PendingRecoveryConsent>), StorageError> {
    if !is_clean_identifier(&request.binding_id, 256) {
        return Err(trust_err("invalid domain trust binding identifier"));
    }
    if !is_js_safe_u64(request.expected_version) || request.expected_version == 0 {
        return Err(trust_err("invalid domain trust binding version"));
    }
    if !is_js_safe_u64(request.now_ms) || request.now_ms == 0 {
        return Err(trust_err("invalid trust timestamp"));
    }
    let Some(record) = fetch_existing_binding(tx, verified, &request.binding_id, key)? else {
        return Err(trust_err("domain trust binding not found"));
    };
    let pending_consumption = match freshness {
        TrustFreshness::Unverified => {
            return Err(trust_err("domain trust binding freshness unverified"));
        }
        TrustFreshness::Independent(evidence) => {
            if evidence.owner_id != record.owner_id
                || evidence.profile_id != record.profile_id
                || evidence.binding_id != record.binding.binding_id
                || evidence.version != record.version
                || evidence.row_sequence != record.row_sequence
                || evidence.revoked != record.binding.revoked
                || evidence.revoked_at_ms != record.revoked_at_ms
            {
                return Err(trust_err("domain trust binding freshness mismatch"));
            }
            None
        }
        TrustFreshness::NewConsent {
            consent,
            recovery_id,
        } => {
            if record.binding.revoked {
                return Err(deny_to_storage_error(DomainDenyCode::BindingRevoked));
            }
            consent.validate_recovery_for(
                &record.owner_id,
                &record.profile_id,
                record.version,
                &record.binding,
                &recovery_id,
                request.now_ms,
            )?;
            if consent.approval_id == record.approval_id {
                return Err(trust_err("domain trust freshness consent must be new"));
            }
            if consent.decided_at_ms < record.binding.verified_at_ms {
                return Err(trust_err("domain trust freshness consent predates binding"));
            }
            Some((recovery_id, consent.approval_id))
        }
    };
    if record.version != request.expected_version {
        return Err(trust_err("domain trust binding version conflict"));
    }
    let binding_record = DomainBindingRecord {
        binding: record.binding.clone(),
        cumulative_spent: request.cumulative_spent,
        owner_user_id: record.owner_id.clone(),
        profile_id: record.profile_id.clone(),
    };
    verify_domain_dispatch(
        &request.dispatch,
        Some(&binding_record),
        owner,
        request.effective_taint,
        &request.active_policy_sha256,
        request.now_ms,
    )
    .map_err(deny_to_storage_error)?;
    let pending = if let Some((recovery_id, approval_id)) = pending_consumption {
        let pending = PendingRecoveryConsent {
            owner_id: record.owner_id.clone(),
            profile_id: record.profile_id.clone(),
            binding_id: record.binding.binding_id.clone(),
            binding_version: record.version,
            recovery_id,
            approval_id,
            consumed_at_ms: request.now_ms,
        };
        recovery::ensure_recovery_consent_consumable(tx, &pending.as_entry())?;
        Some(pending)
    } else {
        None
    };
    Ok((record, pending))
}

fn authorize_binding_record(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    verified: &VerifiedOwner<'_>,
    key: &DestinationTrustHmacKey,
    request: &DestinationTrustAccessRequest,
    freshness: TrustFreshness,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let (record, pending) =
        authorize_binding_record_deferred(tx, owner, verified, key, request, freshness)?;
    if let Some(pending) = pending {
        consume_pending_recovery_consent(tx, pending)?;
    }
    Ok(record)
}

/// Atomically records a previously verified [`PendingRecoveryConsent`] pair inside `tx`.
///
/// Re-checks uniqueness and historical `approval_id`s before inserting both rows.
pub(crate) fn consume_pending_recovery_consent(
    tx: &mut StorageTx<'_>,
    pending: PendingRecoveryConsent,
) -> Result<(), StorageError> {
    recovery::consume_recovery_consent(tx, &pending.as_entry())
}

/// Creates `domain_trust_bindings`, `domain_trust_journal`, and `domain_trust_consumed_consents`
/// inside the caller-owned transaction.
///
/// Uses only `CREATE TABLE IF NOT EXISTS ... STRICT`; no indexes, `ALTER`, or metadata changes.
pub fn migrate_domain_trust_bindings(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    tx.execute(MIGRATION_SQL, &[])?;
    tx.execute(JOURNAL_MIGRATION_SQL, &[])?;
    recovery::migrate_consumed_consents(tx)?;
    Ok(())
}

/// Stage-1 low-level grant helper retained for stage-1 regression tests only.
#[cfg(test)]
fn grant_domain_trust_binding(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
    request: &GrantDomainTrustBindingRequest,
    consent: &L4GrantConsent,
    now_ms: u64,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    validate_grant_request(
        request,
        verified.owner_id,
        verified.profile_id,
        consent,
        now_ms,
    )?;
    migrate_domain_trust_bindings(tx)?;
    recovery::ensure_approval_not_consumed(
        tx,
        verified.owner_id,
        verified.profile_id,
        consent.approval_id.as_str(),
    )?;
    let (record, placement) =
        plan_grant_record(tx, &verified, key, request, consent.approval_id.as_str())?;
    apply_grant_mutation(tx, key, &record, placement)?;
    Ok(record)
}

/// Stage-1 low-level revoke helper retained for stage-1 regression tests only.
#[cfg(test)]
fn revoke_domain_trust_binding(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
    expected_version: u64,
    now_ms: u64,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    migrate_domain_trust_bindings(tx)?;
    match plan_revoke_record(
        tx,
        &verified,
        key,
        binding_id,
        expected_version,
        now_ms,
        true,
    )? {
        RevokePlan::AlreadyRevoked => {
            let current = fetch_existing_binding(tx, &verified, binding_id, key)?;
            current.ok_or_else(|| trust_err("domain trust binding not found"))
        }
        RevokePlan::Update {
            record,
            expected_version: old_version,
        } => {
            update_binding_row(tx, key, &record, old_version)?;
            Ok(*record)
        }
    }
}

/// Stage-1 low-level list helper retained for stage-1 regression tests only.
#[cfg(test)]
fn list_domain_trust_bindings(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
) -> Result<Vec<StoredDomainTrustBinding>, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    list_verified_bindings(tx, &verified, key)
}

/// Stage-1 low-level get helper retained for stage-1 regression tests only.
#[cfg(test)]
fn get_domain_trust_binding(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    get_verified_binding(tx, &verified, key, binding_id)
}

/// Stage-1 low-level authorization helper retained for stage-1 regression tests only.
#[cfg(test)]
fn authorize_destination_trust(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
    request: &DestinationTrustAccessRequest,
    freshness: TrustFreshness,
) -> Result<TrustAuthorizationDecision, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    migrate_domain_trust_bindings(tx)?;
    let record = authorize_binding_record(tx, owner, &verified, key, request, freshness)?;
    Ok(TrustAuthorizationDecision {
        binding_id: record.binding.binding_id.clone(),
        version: record.version,
        row_sequence: record.row_sequence,
    })
}

/// Grants a new binding or extends an active one through the shared `#102` command transaction.
///
/// The method is pinned to `vault.grant_domain_binding`. A fresh transaction validates active L4
/// consent, HMAC, and exact version CAS, then writes one binding change, one cleaned audit journal
/// row, one shared receipt, and one outbox event before returning. A known operation key returns
/// only the stored cleaned historical status (including after the binding is revoked) and writes
/// nothing. Any error returns `Err` so the external `ProfileWriter` transaction rolls back fully.
pub fn grant_domain_binding(
    tx: &mut StorageTx<'_>,
    envelope: &TrustCommandEnvelope<'_>,
    key: &DestinationTrustHmacKey,
    request: &GrantDomainTrustBindingRequest,
    consent: &L4GrantConsent,
    now_ms: u64,
) -> Result<DomainTrustCommandOutcome, StorageError> {
    let verified = verify_trusted_identity(envelope.owner, envelope.ctx, envelope.profile_id)?;
    let canonical =
        grant_command_canonical_payload(verified.owner_id, verified.profile_id, request, consent)?;
    let command = CommandRequest {
        ctx: envelope.ctx,
        method: TRUST_METHOD_GRANT,
        operation_key: envelope.operation_key,
        params_schema_version: envelope.params_schema_version,
        canonical_payload: &canonical,
    };
    let meta = match begin_command(tx, &command)? {
        CommandStart::Replay(stored) => {
            return parse_stored_trust_result(&stored.result_json, true);
        }
        CommandStart::Fresh(meta) => meta,
    };
    validate_grant_request(
        request,
        verified.owner_id,
        verified.profile_id,
        consent,
        now_ms,
    )?;
    migrate_domain_trust_bindings(tx)?;
    recovery::ensure_approval_not_consumed(
        tx,
        verified.owner_id,
        verified.profile_id,
        consent.approval_id.as_str(),
    )?;
    let (record, placement) =
        plan_grant_record(tx, &verified, key, request, consent.approval_id.as_str())?;
    let result_json = build_trust_result_json(ACTION_GRANT, &record)?;
    let event_payload = trust_outbox_payload(ACTION_GRANT, &record)?;
    let event = plan_outbox_event(&meta, TRUST_OUTBOX_TOPIC, &event_payload)?;
    let cost = command_cost(
        &record,
        ACTION_GRANT,
        canonical.len(),
        result_json.len(),
        event_payload.len(),
        &command,
    )?;
    let usage = plan_command_usage(&meta, cost)?;
    apply_grant_mutation(tx, key, &record, placement)?;
    let _journal_seq = append_domain_trust_journal(tx, &record, ACTION_GRANT, now_ms)?;
    write_command_receipt(tx, &command, &result_json, Some(event.event_id.as_str()))?;
    write_outbox_event(tx, envelope.ctx, &event)?;
    commit_command_usage(tx, &meta, &usage, Some(&event))?;
    Ok(DomainTrustCommandOutcome {
        action: DomainTrustCommandAction::Grant,
        binding_id: record.binding.binding_id,
        version: record.version,
        row_sequence: record.row_sequence,
        replayed: false,
    })
}

/// Revokes a binding through the shared `#102` command transaction.
///
/// The method is pinned to `vault.revoke_domain_binding`. Repeating a revocation of an already
/// revoked version under a new operation key is rejected without writing a second event. Replay
/// of the original operation key returns the stored cleaned historical status only. Any error
/// returns `Err` so the external `ProfileWriter` transaction rolls back fully. Fresh revocation
/// requires current HMAC and exact version CAS; L4 consent is required for new/extended trust
/// grants, not for the safety revocation path (`#103` / `ADR-0009`).
pub fn revoke_domain_binding(
    tx: &mut StorageTx<'_>,
    envelope: &TrustCommandEnvelope<'_>,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
    expected_version: u64,
    now_ms: u64,
) -> Result<DomainTrustCommandOutcome, StorageError> {
    let verified = verify_trusted_identity(envelope.owner, envelope.ctx, envelope.profile_id)?;
    let canonical = revoke_command_canonical_payload(
        verified.owner_id,
        verified.profile_id,
        binding_id,
        expected_version,
    )?;
    let command = CommandRequest {
        ctx: envelope.ctx,
        method: TRUST_METHOD_REVOKE,
        operation_key: envelope.operation_key,
        params_schema_version: envelope.params_schema_version,
        canonical_payload: &canonical,
    };
    let meta = match begin_command(tx, &command)? {
        CommandStart::Replay(stored) => {
            return parse_stored_trust_result(&stored.result_json, true);
        }
        CommandStart::Fresh(meta) => meta,
    };
    migrate_domain_trust_bindings(tx)?;
    let (record, old_version) = match plan_revoke_record(
        tx,
        &verified,
        key,
        binding_id,
        expected_version,
        now_ms,
        false,
    )? {
        RevokePlan::Update {
            record,
            expected_version: old_version,
        } => (record, old_version),
        RevokePlan::AlreadyRevoked => {
            return Err(trust_err("domain trust binding is revoked"));
        }
    };
    let result_json = build_trust_result_json(ACTION_REVOKE, &record)?;
    let event_payload = trust_outbox_payload(ACTION_REVOKE, &record)?;
    let event = plan_outbox_event(&meta, TRUST_OUTBOX_TOPIC, &event_payload)?;
    let cost = command_cost(
        &record,
        ACTION_REVOKE,
        canonical.len(),
        result_json.len(),
        event_payload.len(),
        &command,
    )?;
    let usage = plan_revocation_usage(&meta, &command, cost)?;
    update_binding_row(tx, key, &record, old_version)?;
    let _journal_seq = append_domain_trust_journal(tx, &record, ACTION_REVOKE, now_ms)?;
    write_command_receipt(tx, &command, &result_json, Some(event.event_id.as_str()))?;
    write_outbox_event(tx, envelope.ctx, &event)?;
    commit_command_usage(tx, &meta, &usage, Some(&event))?;
    Ok(DomainTrustCommandOutcome {
        action: DomainTrustCommandAction::Revoke,
        binding_id: record.binding.binding_id,
        version: record.version,
        row_sequence: record.row_sequence,
        replayed: false,
    })
}

/// Lists owner/profile bindings after identity, authority, and HMAC verification.
pub fn list_domain_bindings(
    tx: &mut StorageTx<'_>,
    access: &TrustAccessContext<'_>,
    key: &DestinationTrustHmacKey,
) -> Result<Vec<StoredDomainTrustBinding>, StorageError> {
    let verified = verify_trusted_identity(access.owner, access.ctx, access.profile_id)?;
    let _meta = verify_command_access(tx, access.ctx, TRUST_METHOD_LIST)?;
    migrate_domain_trust_bindings(tx)?;
    list_verified_bindings(tx, &verified, key)
}

/// Returns one owner/profile binding after identity, authority, and HMAC verification.
pub fn get_domain_binding(
    tx: &mut StorageTx<'_>,
    access: &TrustAccessContext<'_>,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let verified = verify_trusted_identity(access.owner, access.ctx, access.profile_id)?;
    let _meta = verify_command_access(tx, access.ctx, TRUST_METHOD_LIST)?;
    migrate_domain_trust_bindings(tx)?;
    get_verified_binding(tx, &verified, key, binding_id)
}

/// Transactional `#106` adapter: verifies one binding and returns a checked `DomainBindingRecord`.
///
/// Checks trusted owner context, pinned `vault.use_domain_binding` authority, profile binding,
/// current HMAC, version/revocation, freshness, active policy, effective taint, exact dispatch
/// action, and the caller's trusted cumulative spend before this operation. The returned record is
/// a value valid within this transaction, not a bearer permit; reservation and delivery remain
/// outside `#103`.
pub fn verify_domain_binding_record(
    tx: &mut StorageTx<'_>,
    access: &TrustAccessContext<'_>,
    key: &DestinationTrustHmacKey,
    request: &DestinationTrustAccessRequest,
    freshness: TrustFreshness,
) -> Result<DomainBindingRecord, StorageError> {
    let verified = verify_trusted_identity(access.owner, access.ctx, access.profile_id)?;
    let _meta = verify_command_access(tx, access.ctx, TRUST_METHOD_USE)?;
    migrate_domain_trust_bindings(tx)?;
    let record = authorize_binding_record(tx, access.owner, &verified, key, request, freshness)?;
    Ok(DomainBindingRecord {
        binding: record.binding,
        cumulative_spent: request.cumulative_spent,
        owner_user_id: record.owner_id,
        profile_id: record.profile_id,
    })
}

/// Same checks as [`verify_domain_binding_record`], but defers inserting `NewConsent`
/// identifiers until the caller commits an admission via [`consume_pending_recovery_consent`].
///
/// Used by `#107` retry admission so refusals that still commit `manual_reconcile` diagnostics
/// never burn the recovery confirmation.
pub(crate) fn verify_domain_binding_record_deferred(
    tx: &mut StorageTx<'_>,
    access: &TrustAccessContext<'_>,
    key: &DestinationTrustHmacKey,
    request: &DestinationTrustAccessRequest,
    freshness: TrustFreshness,
) -> Result<(DomainBindingRecord, Option<PendingRecoveryConsent>), StorageError> {
    let verified = verify_trusted_identity(access.owner, access.ctx, access.profile_id)?;
    let _meta = verify_command_access(tx, access.ctx, TRUST_METHOD_USE)?;
    migrate_domain_trust_bindings(tx)?;
    let (record, pending) =
        authorize_binding_record_deferred(tx, access.owner, &verified, key, request, freshness)?;
    Ok((
        DomainBindingRecord {
            binding: record.binding,
            cumulative_spent: request.cumulative_spent,
            owner_user_id: record.owner_id,
            profile_id: record.profile_id,
        },
        pending,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::storage::atomic::{migrate as migrate_atomic, set_authority_tx, AtomicLimits};
    use crate::storage::{
        init_zeroizing_allocator, AdmissionGate, CoalescePolicy, OpenMode, ProfileResolver,
        ProfileStorage, ProfileTxHandler, ProfileWriter, ResolvedProfile, SourceId, StorageConfig,
        StorageKey, SubmitOutcome, WorkClass, WorkSpec, WriterCommand, WriterConfig,
    };

    const SQLCIPHER_KEY_BYTE: u8 = 0x41;
    const HMAC_KEY_SEED: u8 = 0x5a;
    const OTHER_HMAC_KEY_SEED: u8 = 0x7b;
    const T0: u64 = 1_734_400_000_000;
    const POLICY_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let path = std::env::temp_dir().join(format!(
                "gx-trust-{}-{}-{}-{}",
                std::process::id(),
                seq,
                nanos,
                tag
            ));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&path).expect("create temp dir");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn set_private_mode(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        PathBuf::from(os)
    }

    fn copy_profile_files(src: &Path, dst: &Path) {
        fs::copy(src, dst).expect("copy profile db");
        set_private_mode(dst);
        let src_wal = sidecar(src, "-wal");
        if src_wal.exists() {
            let dst_wal = sidecar(dst, "-wal");
            fs::copy(&src_wal, &dst_wal).expect("copy profile wal");
            set_private_mode(&dst_wal);
        }
    }

    struct TestProfileResolver {
        path: PathBuf,
        key_byte: u8,
    }

    impl ProfileResolver for TestProfileResolver {
        fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key: StorageKey::from_raw_bytes([self.key_byte; 32])?,
            })
        }
    }

    struct TestHmacResolver {
        key_seed: Option<u8>,
        expected_profile: ProfileId,
    }

    impl DestinationTrustHmacKeyResolver for TestHmacResolver {
        fn resolve_hmac_key(
            &self,
            profile_id: &ProfileId,
        ) -> Result<DestinationTrustHmacKey, StorageError> {
            if profile_id != &self.expected_profile {
                return Err(StorageError::KeyUnavailable(
                    "synthetic keychain profile mismatch".to_owned(),
                ));
            }
            match self.key_seed {
                Some(seed) => DestinationTrustHmacKey::from_raw_bytes([seed; 32]),
                None => Err(StorageError::KeyUnavailable(
                    "synthetic keychain locked".to_owned(),
                )),
            }
        }
    }

    fn open_profile(
        path: &Path,
        profile_id: &ProfileId,
        key_byte: u8,
        mode: OpenMode,
    ) -> ProfileStorage {
        ProfileStorage::open(
            &TestProfileResolver {
                path: path.to_path_buf(),
                key_byte,
            },
            profile_id.clone(),
            mode,
            StorageConfig::default(),
        )
        .expect("open sqlcipher profile")
    }

    fn create_profile(
        tmp: &TempDir,
        db_name: &str,
        profile_id: &ProfileId,
        key_byte: u8,
    ) -> (PathBuf, ProfileStorage) {
        let db = tmp.join(db_name);
        let mut store = open_profile(&db, profile_id, key_byte, OpenMode::CreateNew);
        store
            .with_transaction(migrate_domain_trust_bindings)
            .expect("migrate trust table");
        (db, store)
    }

    fn hmac_key(seed: u8) -> DestinationTrustHmacKey {
        DestinationTrustHmacKey::from_raw_bytes([seed; 32]).expect("synthetic hmac key")
    }

    fn owner_context(profile: &str) -> OwnerContext {
        OwnerContext {
            user_id: "owner-local".to_owned(),
            profile_id: profile.to_owned(),
            project_id: None,
            membership_revision: 1,
            peer_id: None,
            is_owner_local: true,
        }
    }

    fn guest_context(profile: &str) -> OwnerContext {
        OwnerContext {
            user_id: "owner-local".to_owned(),
            profile_id: profile.to_owned(),
            project_id: None,
            membership_revision: 1,
            peer_id: Some("guest-peer".to_owned()),
            is_owner_local: false,
        }
    }

    fn zero_spent() -> BudgetEnvelope {
        BudgetEnvelope {
            max_usd_micros: 0,
            max_tokens: 0,
            max_wall_time_ms: 0,
            max_steps: 0,
        }
    }

    fn sample_budget() -> BudgetEnvelope {
        BudgetEnvelope {
            max_usd_micros: 5_000_000,
            max_tokens: 10_000,
            max_wall_time_ms: 60_000,
            max_steps: 5,
        }
    }

    fn request_budget() -> BudgetEnvelope {
        BudgetEnvelope {
            max_usd_micros: 100_000,
            max_tokens: 1_000,
            max_wall_time_ms: 5_000,
            max_steps: 1,
        }
    }

    fn sample_binding(binding_id: &str) -> DomainTrustBinding {
        DomainTrustBinding {
            binding_id: binding_id.to_owned(),
            origin: "https://shop.example.com".to_owned(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            allowed_classes: vec![DataSensitivityClass::PersonalPii],
            allowed_methods: vec!["POST".to_owned()],
            path_prefixes: vec!["/checkout".to_owned()],
            max_budget: Some(sample_budget()),
            approved_by: "touch_id".to_owned(),
            verified_at_ms: T0,
            expires_at_ms: Some(T0 + 60_000),
            policy_sha256: Some(POLICY_SHA.to_owned()),
            revoked: false,
        }
    }

    fn sample_dispatch(binding: &DomainTrustBinding) -> DomainDispatchFacts {
        DomainDispatchFacts {
            target_origin: binding.origin.clone(),
            method: binding.allowed_methods[0].clone(),
            path: "/checkout/pay".to_owned(),
            sensitivity_class: binding.allowed_classes[0],
            policy_sha256: POLICY_SHA.to_owned(),
            request_budget: request_budget(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
        }
    }

    fn consent_for(
        owner: &OwnerContext,
        version: u64,
        binding: &DomainTrustBinding,
        approval_id: &str,
        decided_at_ms: u64,
    ) -> L4GrantConsent {
        L4GrantConsent::synthetic_for_test(
            &owner.user_id,
            &owner.profile_id,
            version,
            binding,
            approval_id,
            decided_at_ms,
        )
        .expect("synthetic l4 consent")
    }

    fn grant_v1(
        tx: &mut StorageTx<'_>,
        owner: &OwnerContext,
        profile_id: &ProfileId,
        key: &DestinationTrustHmacKey,
        binding: &DomainTrustBinding,
        approval_id: &str,
    ) -> Result<StoredDomainTrustBinding, StorageError> {
        let consent = consent_for(owner, 1, binding, approval_id, T0);
        let request = GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding: binding.clone(),
        };
        grant_domain_trust_binding(tx, owner, profile_id, key, &request, &consent, T0)
    }

    fn grant_tx(
        store: &mut ProfileStorage,
        owner: &OwnerContext,
        profile_id: &ProfileId,
        key: &DestinationTrustHmacKey,
        request: &GrantDomainTrustBindingRequest,
        consent: &L4GrantConsent,
        now_ms: u64,
    ) -> Result<StoredDomainTrustBinding, StorageError> {
        store.with_transaction(|tx| {
            grant_domain_trust_binding(tx, owner, profile_id, key, request, consent, now_ms)
        })
    }

    fn access_request(
        binding_id: &str,
        expected_version: u64,
        dispatch: DomainDispatchFacts,
        now_ms: u64,
    ) -> DestinationTrustAccessRequest {
        DestinationTrustAccessRequest {
            binding_id: binding_id.to_owned(),
            expected_version,
            dispatch,
            effective_taint: TaintLevel::CleanUserIntent,
            cumulative_spent: zero_spent(),
            active_policy_sha256: POLICY_SHA.to_owned(),
            now_ms,
        }
    }

    fn anchor_evidence(record: &StoredDomainTrustBinding) -> IndependentTrustFreshness {
        IndependentTrustFreshness::from_independent_source(
            &record.owner_id,
            &record.profile_id,
            &record.binding.binding_id,
            record.version,
            record.row_sequence,
            record.binding.revoked,
            record.revoked_at_ms,
        )
        .expect("synthetic independent freshness evidence")
    }

    fn independent(record: &StoredDomainTrustBinding) -> TrustFreshness {
        TrustFreshness::Independent(anchor_evidence(record))
    }

    fn recovery_consent_for(
        owner: &OwnerContext,
        version: u64,
        binding: &DomainTrustBinding,
        recovery_id: &str,
        approval_id: &str,
        decided_at_ms: u64,
    ) -> L4GrantConsent {
        L4GrantConsent::synthetic_recovery_for_test(
            &owner.user_id,
            &owner.profile_id,
            version,
            binding,
            recovery_id,
            approval_id,
            decided_at_ms,
        )
        .expect("synthetic recovery consent")
    }

    fn authorize_tx(
        store: &mut ProfileStorage,
        owner: &OwnerContext,
        profile_id: &ProfileId,
        key: &DestinationTrustHmacKey,
        request: &DestinationTrustAccessRequest,
        freshness: TrustFreshness,
    ) -> Result<TrustAuthorizationDecision, StorageError> {
        store.with_transaction(|tx| {
            authorize_destination_trust(tx, owner, profile_id, key, request, freshness)
        })
    }

    #[test]
    fn grant_list_revoke_restart_and_old_consent_replay() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("lifecycle");
        let pid = ProfileId::new("prof-trust-life").expect("profile id");
        let db_path = tmp.join("profile.db");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let binding = sample_binding("bind-1");

        let mut store = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::CreateNew);
        store
            .with_transaction(|tx| {
                migrate_domain_trust_bindings(tx)?;
                migrate_domain_trust_bindings(tx)?;
                Ok(())
            })
            .expect("migrate idempotent");
        let granted = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding, "appr-1"))
            .expect("grant v1");
        assert_eq!(granted.version, 1);
        assert_eq!(granted.row_sequence, 1);
        assert_eq!(granted.approval_id, "appr-1");
        assert!(!granted.binding.revoked);
        assert_eq!(granted.revoked_at_ms, None);

        let listed = store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .expect("list owner");
        assert_eq!(listed, vec![granted.clone()]);
        let got = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-1"))
            .expect("get owner");
        assert_eq!(got, granted);

        let old_consent = consent_for(&owner, 1, &binding, "appr-1", T0);
        let replay = GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding: binding.clone(),
        };
        let replay_err = store
            .with_transaction(|tx| {
                grant_domain_trust_binding(tx, &owner, &pid, &key, &replay, &old_consent, T0 + 10)
            })
            .expect_err("grant replay must fail");
        assert!(matches!(replay_err, StorageError::TransactionFailed(_)));
        let count = store
            .with_transaction(|tx| {
                let params = [
                    SqlValue::Text(owner.user_id.clone()),
                    SqlValue::Text(owner.profile_id.clone()),
                ];
                let row = tx.query_row(COUNT_BINDINGS_SQL, &params)?;
                row.get_i64(0)
            })
            .expect("count bindings");
        assert_eq!(count, 1);

        let rollback = store
            .with_transaction(|tx| -> Result<(), StorageError> {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-1", 1, T0 + 500)?;
                Err(trust_err("simulated failure after revoke"))
            })
            .expect_err("artificial error must roll back revoke");
        assert!(matches!(rollback, StorageError::TransactionFailed(_)));
        let after_rollback = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-1"))
            .expect("binding remains after rollback");
        assert_eq!(after_rollback, granted);
        let listed_after_rollback = store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .expect("list after rollback");
        assert_eq!(listed_after_rollback, vec![granted.clone()]);

        let revoked = store
            .with_transaction(|tx| {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-1", 1, T0 + 1_000)
            })
            .expect("revoke v1");
        assert_eq!(revoked.version, 2);
        assert_eq!(revoked.row_sequence, 2);
        assert!(revoked.binding.revoked);
        assert_eq!(revoked.revoked_at_ms, Some(T0 + 1_000));
        assert_eq!(revoked.approval_id, "appr-1");

        for (expected_version, new_version) in [(0, 1), (1, 2), (2, 3)] {
            let req = GrantDomainTrustBindingRequest {
                expected_version,
                new_version,
                binding: binding.clone(),
            };
            let res = store.with_transaction(|tx| {
                grant_domain_trust_binding(tx, &owner, &pid, &key, &req, &old_consent, T0 + 2_000)
            });
            assert!(
                res.is_err(),
                "old consent must not grant expected={expected_version} new={new_version}"
            );
        }
        let fresh_same_id = consent_for(&owner, 3, &binding, "appr-2", T0);
        let revive = GrantDomainTrustBindingRequest {
            expected_version: 2,
            new_version: 3,
            binding: binding.clone(),
        };
        let revive_res = store.with_transaction(|tx| {
            grant_domain_trust_binding(tx, &owner, &pid, &key, &revive, &fresh_same_id, T0 + 2_500)
        });
        assert!(
            revive_res.is_err(),
            "revoked binding id is a terminal tombstone"
        );

        let dispatch = sample_dispatch(&binding);
        let access = access_request("bind-1", 2, dispatch, T0 + 3_000);
        let auth_err = authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access,
            independent(&revoked),
        )
        .expect_err("revoked binding must not authorize");
        match auth_err {
            StorageError::TransactionFailed(reason) => {
                assert_eq!(reason, "domain trust binding revoked");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let repeated = store
            .with_transaction(|tx| {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-1", 2, T0 + 4_000)
            })
            .expect("repeat revoke at current version is idempotent");
        assert_eq!(repeated, revoked);
        let stale_revoke = store.with_transaction(|tx| {
            revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-1", 1, T0 + 4_000)
        });
        assert!(stale_revoke.is_err());

        store.close().expect("close before restart");
        let mut reopened = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let after = reopened
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-1"))
            .expect("get after restart");
        assert_eq!(after, revoked);
        let listed = reopened
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .expect("list after restart");
        assert_eq!(listed, vec![revoked.clone()]);
        let denied = authorize_tx(
            &mut reopened,
            &owner,
            &pid,
            &key,
            &access,
            independent(&revoked),
        );
        assert!(denied.is_err());
        reopened.close().expect("close reopened");
    }

    #[test]
    fn hmac_tamper_substitution_missing_key_and_profile_mismatch_fail_closed() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("integrity");
        let pid = ProfileId::new("prof-trust-integ").expect("profile id");
        let db_path = tmp.join("base.db");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let wrong_key = hmac_key(OTHER_HMAC_KEY_SEED);

        let binding_a = sample_binding("bind-a");
        let mut binding_b = sample_binding("bind-b");
        binding_b.origin = "https://pay.example.com".to_owned();
        binding_b.path_prefixes = vec!["/pay".to_owned()];
        let mut store = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::CreateNew);
        store
            .with_transaction(|tx| {
                migrate_domain_trust_bindings(tx)?;
                grant_v1(tx, &owner, &pid, &key, &binding_a, "appr-a")?;
                grant_v1(tx, &owner, &pid, &key, &binding_b, "appr-b")?;
                Ok(())
            })
            .expect("seed bindings");
        let listed = store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].binding.binding_id, "bind-a");
        assert_eq!(listed[1].binding.binding_id, "bind-b");
        let mut other_owner = owner_context(pid.as_str());
        other_owner.user_id = "other-owner".to_owned();
        let other_list = store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &other_owner, &pid, &key))
            .expect("other owner list");
        assert!(other_list.is_empty());
        let other_get = store.with_transaction(|tx| {
            get_domain_trust_binding(tx, &other_owner, &pid, &key, "bind-a")
        });
        assert!(other_get.is_err());

        let unavailable = TestHmacResolver {
            key_seed: None,
            expected_profile: pid.clone(),
        };
        assert!(matches!(
            unavailable.resolve_hmac_key(&pid),
            Err(StorageError::KeyUnavailable(_))
        ));
        let resolved = TestHmacResolver {
            key_seed: Some(HMAC_KEY_SEED),
            expected_profile: pid.clone(),
        }
        .resolve_hmac_key(&pid)
        .expect("resolve synthetic key");
        assert_eq!(
            format!("{resolved:?}"),
            "DestinationTrustHmacKey([REDACTED])"
        );
        assert_eq!(format!("{key:?}"), "DestinationTrustHmacKey([REDACTED])");

        let wrong_err = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &wrong_key, "bind-a"))
            .expect_err("wrong hmac key must fail integrity");
        match wrong_err {
            StorageError::IntegrityCheckFailed { detail } => {
                assert_eq!(detail, HMAC_FAILURE_DETAIL);
            }
            other => panic!("unexpected wrong-key error: {other:?}"),
        }

        let foreign_pid = ProfileId::new("prof-trust-foreign").expect("foreign profile id");
        let foreign_owner = owner_context(foreign_pid.as_str());
        let foreign_err = store
            .with_transaction(|tx| {
                list_domain_trust_bindings(tx, &foreign_owner, &foreign_pid, &key)
            })
            .expect_err("foreign profile context must fail");
        assert_eq!(foreign_err, StorageError::ProfileMismatch);

        store.close().expect("close base");

        let tamper_cases: [(&str, &str); 5] = [
            (
                "tamper-method.db",
                "UPDATE domain_trust_bindings SET allowed_methods = '[\"GET\"]' \
                 WHERE binding_id = 'bind-a';",
            ),
            (
                "tamper-origin.db",
                "UPDATE domain_trust_bindings SET origin = 'https://evil.example.com' \
                 WHERE binding_id = 'bind-a';",
            ),
            (
                "tamper-version.db",
                "UPDATE domain_trust_bindings SET version = 7 WHERE binding_id = 'bind-a';",
            ),
            (
                "tamper-revoked.db",
                "UPDATE domain_trust_bindings SET revoked = 1, revoked_at_ms = 1734400001000 \
                 WHERE binding_id = 'bind-a';",
            ),
            (
                "tamper-policy.db",
                "UPDATE domain_trust_bindings SET policy_sha256 = \
                 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
                 WHERE binding_id = 'bind-a';",
            ),
        ];
        for (name, sql) in tamper_cases {
            let copy = tmp.join(name);
            copy_profile_files(&db_path, &copy);
            let mut copy_store =
                open_profile(&copy, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
            copy_store
                .with_transaction(|tx| {
                    tx.execute(sql, &[])?;
                    Ok(())
                })
                .expect("commit tamper");
            let err = copy_store
                .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-a"))
                .expect_err("tampered row must fail hmac");
            match err {
                StorageError::IntegrityCheckFailed { detail } => {
                    assert_eq!(detail, HMAC_FAILURE_DETAIL, "case {name}");
                }
                other => panic!("unexpected tamper error for {name}: {other:?}"),
            }
            let list_err = copy_store
                .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
                .expect_err("tampered list must fail hmac");
            assert!(matches!(
                list_err,
                StorageError::IntegrityCheckFailed { .. }
            ));
            copy_store.close().expect("close tamper copy");
        }

        let swap_path = tmp.join("tamper-row-swap.db");
        copy_profile_files(&db_path, &swap_path);
        let mut swap_store =
            open_profile(&swap_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        swap_store
            .with_transaction(|tx| {
                tx.execute(
                    "INSERT INTO domain_trust_bindings SELECT owner_id, profile_id, 'bind-dup', \
                     version, row_sequence, approval_id, origin, peer_scope, allowed_classes, \
                     allowed_methods, path_prefixes, max_budget_usd_micros, max_budget_tokens, \
                     max_budget_wall_time_ms, max_budget_steps, approved_by, verified_at_ms, \
                     expires_at_ms, policy_sha256, revoked, revoked_at_ms, row_hmac \
                     FROM domain_trust_bindings WHERE binding_id = 'bind-a';",
                    &[],
                )?;
                Ok(())
            })
            .expect("commit row substitution");
        let swap_err = swap_store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-dup"))
            .expect_err("substituted row must fail hmac");
        match swap_err {
            StorageError::IntegrityCheckFailed { detail } => {
                assert_eq!(detail, HMAC_FAILURE_DETAIL);
            }
            other => panic!("unexpected row-swap error: {other:?}"),
        }
        swap_store.close().expect("close swap copy");

        let profile_swap_path = tmp.join("tamper-profile-swap.db");
        copy_profile_files(&db_path, &profile_swap_path);
        let mut profile_swap_store = open_profile(
            &profile_swap_path,
            &pid,
            SQLCIPHER_KEY_BYTE,
            OpenMode::OpenExisting,
        );
        let swapped_pid = ProfileId::new("prof-trust-swapped").expect("swapped profile id");
        profile_swap_store
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE domain_trust_bindings SET profile_id = ?1 \
                     WHERE binding_id = 'bind-a';",
                    &[SqlValue::Text(swapped_pid.as_str().to_owned())],
                )?;
                Ok(())
            })
            .expect("commit profile_id substitution");
        let absent = profile_swap_store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-a"))
            .expect_err("profile-substituted row must be absent under original profile");
        match absent {
            StorageError::TransactionFailed(reason) => {
                assert_eq!(reason, "domain trust binding not found");
            }
            other => panic!("unexpected profile-substitution error: {other:?}"),
        }
        let remaining = profile_swap_store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .expect("list after profile_id substitution");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].binding.binding_id, "bind-b");
        let denied = authorize_tx(
            &mut profile_swap_store,
            &owner,
            &pid,
            &key,
            &access_request("bind-a", 1, sample_dispatch(&binding_a), T0 + 100),
            independent(&listed[0]),
        )
        .expect_err("profile-substituted row must not authorize");
        match denied {
            StorageError::TransactionFailed(reason) => {
                assert_eq!(reason, "domain trust binding not found");
            }
            other => panic!("unexpected profile-substitution auth error: {other:?}"),
        }
        profile_swap_store.close().expect("close profile-swap copy");
    }

    #[test]
    fn strict_binding_validation_blocks_empty_lists_bankcard_and_legacy_rows() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("strict");
        let pid = ProfileId::new("prof-trust-strict").expect("profile id");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let (_db_path, mut store) = create_profile(&tmp, "profile.db", &pid, SQLCIPHER_KEY_BYTE);
        let base = sample_binding("bind-base");
        let mut cases: Vec<(String, DomainTrustBinding)> = Vec::new();

        let mut empty_methods = base.clone();
        empty_methods.binding_id = "empty-methods".to_owned();
        empty_methods.allowed_methods.clear();
        assert!(empty_methods.validate().is_ok());
        cases.push(("empty-methods".to_owned(), empty_methods));

        let mut empty_paths = base.clone();
        empty_paths.binding_id = "empty-paths".to_owned();
        empty_paths.path_prefixes.clear();
        assert!(empty_paths.validate().is_ok());
        cases.push(("empty-paths".to_owned(), empty_paths));

        let mut root_path = base.clone();
        root_path.binding_id = "root-path".to_owned();
        root_path.path_prefixes = vec!["/".to_owned()];
        assert!(root_path.validate().is_ok());
        cases.push(("root-path".to_owned(), root_path));

        for (label, bad_path) in [
            ("dotdot", "/checkout/../admin"),
            ("double-slash", "/checkout//pay"),
            ("semicolon", "/checkout;x"),
            ("encoded-slash", "/checkout%2fpay"),
            ("lowercase-percent", "/checkout%2e"),
            ("query", "/checkout?x=1"),
        ] {
            let mut bad = base.clone();
            bad.binding_id = format!("bad-path-{label}");
            bad.path_prefixes = vec![bad_path.to_owned()];
            cases.push((format!("bad-path-{label}"), bad));
        }

        let mut bank_no_budget = base.clone();
        bank_no_budget.binding_id = "bank-no-budget".to_owned();
        bank_no_budget.allowed_classes = vec![DataSensitivityClass::BankCard];
        bank_no_budget.max_budget = None;
        assert!(bank_no_budget.validate().is_err());
        cases.push(("bank-no-budget".to_owned(), bank_no_budget));

        let mut bank_no_expiry = base.clone();
        bank_no_expiry.binding_id = "bank-no-expiry".to_owned();
        bank_no_expiry.allowed_classes = vec![DataSensitivityClass::BankCard];
        bank_no_expiry.expires_at_ms = None;
        assert!(bank_no_expiry.validate().is_err());
        cases.push(("bank-no-expiry".to_owned(), bank_no_expiry));

        let mut bad_expiry = base.clone();
        bad_expiry.binding_id = "bad-expiry".to_owned();
        bad_expiry.expires_at_ms = Some(T0);
        assert!(bad_expiry.validate().is_err());
        cases.push(("bad-expiry".to_owned(), bad_expiry));

        let mut no_policy = base.clone();
        no_policy.binding_id = "no-policy".to_owned();
        no_policy.policy_sha256 = None;
        assert!(no_policy.validate().is_ok());
        cases.push(("no-policy".to_owned(), no_policy));

        let mut bad_approver = base.clone();
        bad_approver.binding_id = "bad-approver".to_owned();
        bad_approver.approved_by = "touch\nid".to_owned();
        assert!(bad_approver.validate().is_err());
        cases.push(("bad-approver".to_owned(), bad_approver));

        for (label, binding) in cases {
            let consent = consent_for(&owner, 1, &binding, "appr-strict", T0);
            let request = GrantDomainTrustBindingRequest {
                expected_version: 0,
                new_version: 1,
                binding: binding.clone(),
            };
            let res = store.with_transaction(|tx| {
                grant_domain_trust_binding(tx, &owner, &pid, &key, &request, &consent, T0)
            });
            assert!(res.is_err(), "strict validation must reject {label}");
        }

        let mut bank_ok = base.clone();
        bank_ok.binding_id = "bank-ok".to_owned();
        bank_ok.allowed_classes = vec![DataSensitivityClass::BankCard];
        let granted = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &bank_ok, "appr-bank"))
            .expect("valid bank_card with budget and expiry grants");
        assert!(granted
            .binding
            .allowed_classes
            .contains(&DataSensitivityClass::BankCard));

        let legacy = StoredDomainTrustBinding {
            owner_id: owner.user_id.clone(),
            profile_id: owner.profile_id.clone(),
            version: 1,
            row_sequence: 2,
            approval_id: "appr-legacy".to_owned(),
            binding: {
                let mut b = base.clone();
                b.binding_id = "legacy-row".to_owned();
                b.allowed_methods.clear();
                b.path_prefixes.clear();
                b
            },
            revoked_at_ms: None,
        };
        store
            .with_transaction(|tx| insert_binding_row(tx, &key, &legacy))
            .expect("insert legacy hmac-valid row");
        let got = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "legacy-row"))
            .expect("legacy row readable as data");
        assert!(got.binding.allowed_methods.is_empty());
        assert!(got.binding.path_prefixes.is_empty());
        let access = access_request("legacy-row", 1, sample_dispatch(&base), T0 + 100);
        let denied = authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access,
            independent(&legacy),
        );
        assert!(matches!(denied, Err(StorageError::TransactionFailed(_))));
        store
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE domain_trust_bindings SET allowed_classes = ?1 \
                     WHERE binding_id = 'bank-ok';",
                    &[SqlValue::Text("[\"unknown_class\"]".to_owned())],
                )?;
                Ok(())
            })
            .expect("write unknown class column");
        let unknown_class_err = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bank-ok"))
            .expect_err("unknown sensitivity class must be rejected on read");
        match unknown_class_err {
            StorageError::IntegrityCheckFailed { detail } => {
                assert_eq!(detail, ROW_MALFORMED_DETAIL);
            }
            other => panic!("unexpected unknown-class error: {other:?}"),
        }
        assert!(store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .is_err());
        store.close().expect("close");
    }

    #[test]
    fn l4_consent_policy_and_provenance_rejections_are_fail_closed() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("consent");
        let pid = ProfileId::new("prof-trust-consent").expect("profile id");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let (_db_path, mut store) = create_profile(&tmp, "profile.db", &pid, SQLCIPHER_KEY_BYTE);
        let binding = sample_binding("bind-consent");

        let mut mismatched: Vec<DomainTrustBinding> = Vec::new();
        let mut v = binding.clone();
        v.origin = "https://other.example.com".to_owned();
        mismatched.push(v);
        let mut v = binding.clone();
        v.allowed_methods = vec!["GET".to_owned()];
        mismatched.push(v);
        let mut v = binding.clone();
        v.path_prefixes = vec!["/other".to_owned()];
        mismatched.push(v);
        let mut v = binding.clone();
        v.max_budget = Some(BudgetEnvelope {
            max_usd_micros: 1,
            max_tokens: 1,
            max_wall_time_ms: 1,
            max_steps: 1,
        });
        mismatched.push(v);
        let mut v = binding.clone();
        v.expires_at_ms = Some(T0 + 120_000);
        mismatched.push(v);
        let mut v = binding.clone();
        v.policy_sha256 = Some("a".repeat(64));
        mismatched.push(v);
        let mut v = binding.clone();
        v.binding_id = "other-id".to_owned();
        mismatched.push(v);

        for wrong in mismatched {
            let wrong_consent = consent_for(&owner, 1, &wrong, "appr-wrong", T0);
            let request = GrantDomainTrustBindingRequest {
                expected_version: 0,
                new_version: 1,
                binding: binding.clone(),
            };
            let res = store.with_transaction(|tx| {
                grant_domain_trust_binding(tx, &owner, &pid, &key, &request, &wrong_consent, T0)
            });
            assert!(res.is_err(), "mismatched consent must be rejected");
        }

        let mut other_owner = owner_context(pid.as_str());
        other_owner.user_id = "other-owner".to_owned();
        let request = GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding: binding.clone(),
        };
        let wrong_owner = consent_for(&other_owner, 1, &binding, "appr-other-owner", T0);
        let res = grant_tx(&mut store, &owner, &pid, &key, &request, &wrong_owner, T0);
        assert!(res.is_err());
        let wrong_version = consent_for(&owner, 2, &binding, "appr-wrong-version", T0);
        let res = grant_tx(&mut store, &owner, &pid, &key, &request, &wrong_version, T0);
        assert!(res.is_err());
        let mut wrong_level = consent_for(&owner, 1, &binding, "appr-l3", T0);
        wrong_level.trust_level = TrustLevel::L3;
        let res = grant_tx(&mut store, &owner, &pid, &key, &request, &wrong_level, T0);
        assert!(res.is_err());
        let mut not_approved = consent_for(&owner, 1, &binding, "appr-no", T0);
        not_approved.approved = false;
        let res = grant_tx(&mut store, &owner, &pid, &key, &request, &not_approved, T0);
        assert!(res.is_err());
        let future_consent = consent_for(&owner, 1, &binding, "appr-future", T0 + 10);
        let res = grant_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &request,
            &future_consent,
            T0 + 10,
        );
        assert!(res.is_err());
        let bad_id_consent = consent_for(&owner, 1, &binding, "bad\nid", T0);
        let res = grant_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &request,
            &bad_id_consent,
            T0,
        );
        assert!(res.is_err());

        let valid_consent = consent_for(&owner, 1, &binding, "appr-valid", T0);
        let granted = grant_tx(&mut store, &owner, &pid, &key, &request, &valid_consent, T0)
            .expect("valid consent grants");
        assert_eq!(granted.approval_id, "appr-valid");

        let dispatch = sample_dispatch(&binding);
        let ok = authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-consent", 1, dispatch.clone(), T0 + 100),
            independent(&granted),
        );
        assert!(ok.is_ok());
        let mut changed_policy = dispatch.clone();
        changed_policy.policy_sha256 = "b".repeat(64);
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-consent", 1, changed_policy, T0 + 100),
            independent(&granted),
        )
        .is_err());
        let mut active_changed = access_request("bind-consent", 1, dispatch, T0 + 100);
        active_changed.active_policy_sha256 = "c".repeat(64);
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &active_changed,
            independent(&granted),
        )
        .is_err());
        store.close().expect("close");
    }

    #[test]
    fn exact_version_cas_race_prevents_lost_update_and_revive() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("cas");
        let pid = ProfileId::new("prof-trust-cas").expect("profile id");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let (_db_path, mut store) = create_profile(&tmp, "profile.db", &pid, SQLCIPHER_KEY_BYTE);
        let binding = sample_binding("bind-cas");
        let granted = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding, "appr-1"))
            .expect("grant v1");
        assert_eq!(granted.version, 1);
        assert_eq!(granted.row_sequence, 1);

        let mut updated = binding.clone();
        updated.path_prefixes = vec!["/checkout".to_owned(), "/orders".to_owned()];
        let consent_v2 = consent_for(&owner, 2, &updated, "appr-v2", T0);
        let request_v2 = GrantDomainTrustBindingRequest {
            expected_version: 1,
            new_version: 2,
            binding: updated.clone(),
        };
        let v2 = store
            .with_transaction(|tx| {
                grant_domain_trust_binding(
                    tx,
                    &owner,
                    &pid,
                    &key,
                    &request_v2,
                    &consent_v2,
                    T0 + 10,
                )
            })
            .expect("first CAS winner v2");
        assert_eq!(v2.version, 2);
        assert_eq!(v2.row_sequence, 2);

        let stale_consent = consent_for(&owner, 2, &updated, "appr-stale", T0);
        let stale_request = GrantDomainTrustBindingRequest {
            expected_version: 1,
            new_version: 2,
            binding: updated,
        };
        let stale = store.with_transaction(|tx| {
            grant_domain_trust_binding(
                tx,
                &owner,
                &pid,
                &key,
                &stale_request,
                &stale_consent,
                T0 + 20,
            )
        });
        assert!(stale.is_err(), "stale expected_version must conflict");
        let after = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-cas"))
            .expect("get after race");
        assert_eq!(after, v2);

        let stale_revoke = store.with_transaction(|tx| {
            revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-cas", 1, T0 + 30)
        });
        assert!(stale_revoke.is_err());
        let v3 = store
            .with_transaction(|tx| {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-cas", 2, T0 + 40)
            })
            .expect("revoke v2");
        assert_eq!(v3.version, 3);
        assert_eq!(v3.row_sequence, 3);
        assert!(v3.binding.revoked);
        store.close().expect("close");
    }

    #[test]
    fn authorization_enforces_origin_methods_segments_ttl_budget_scope_and_guest_isolation() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("auth");
        let pid = ProfileId::new("prof-trust-auth").expect("profile id");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let (_db_path, mut store) = create_profile(&tmp, "profile.db", &pid, SQLCIPHER_KEY_BYTE);
        let binding = sample_binding("bind-auth");
        let granted = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding, "appr-auth"))
            .expect("grant");
        let base_dispatch = sample_dispatch(&binding);
        let valid = access_request("bind-auth", 1, base_dispatch.clone(), T0 + 100);
        let decision = authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &valid,
            independent(&granted),
        )
        .expect("valid authorization");
        assert_eq!(decision.version, 1);
        assert_eq!(decision.row_sequence, 1);
        let stored = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-auth"))
            .expect("get stored");
        let stored_debug = format!("{stored:?}");
        assert!(!stored_debug.contains("shop.example.com"));
        assert!(!stored_debug.contains("bind-auth"));
        assert!(!stored_debug.contains("appr-auth"));
        assert!(stored_debug.contains("REDACTED"));

        for tainted in [TaintLevel::UntrustedWeb, TaintLevel::UntrustedExternal] {
            let mut req = access_request("bind-auth", 1, base_dispatch.clone(), T0 + 100);
            req.effective_taint = tainted;
            match authorize_tx(&mut store, &owner, &pid, &key, &req, independent(&granted)) {
                Err(StorageError::TransactionFailed(reason)) => {
                    assert_eq!(reason, "domain trust taint denied", "taint {tainted:?}");
                }
                other => panic!("unexpected taint result for {tainted:?}: {other:?}"),
            }
        }

        let mut origin = base_dispatch.clone();
        origin.target_origin = "https://other.example.com".to_owned();
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-auth", 1, origin, T0 + 100),
            independent(&granted),
        )
        .is_err());
        let mut noncanonical = base_dispatch.clone();
        noncanonical.target_origin = "https://SHOP.example.com".to_owned();
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-auth", 1, noncanonical, T0 + 100),
            independent(&granted),
        )
        .is_err());
        for method in ["", "post", "GET"] {
            let mut dispatch = base_dispatch.clone();
            dispatch.method = method.to_owned();
            assert!(authorize_tx(
                &mut store,
                &owner,
                &pid,
                &key,
                &access_request("bind-auth", 1, dispatch, T0 + 100),
                independent(&granted),
            )
            .is_err());
        }
        let mut allowed_path = base_dispatch.clone();
        allowed_path.path = "/checkout".to_owned();
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-auth", 1, allowed_path, T0 + 100),
            independent(&granted),
        )
        .is_ok());
        for path in [
            "/checkout-evil",
            "/checkout/pay/../admin",
            "/checkout//pay",
            "/checkout%2fpay",
            "",
        ] {
            let mut dispatch = base_dispatch.clone();
            dispatch.path = path.to_owned();
            assert!(authorize_tx(
                &mut store,
                &owner,
                &pid,
                &key,
                &access_request("bind-auth", 1, dispatch, T0 + 100),
                independent(&granted),
            )
            .is_err());
        }
        let mut wrong_class = base_dispatch.clone();
        wrong_class.sensitivity_class = DataSensitivityClass::BankCard;
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-auth", 1, wrong_class, T0 + 100),
            independent(&granted),
        )
        .is_err());
        for now_ms in [T0.saturating_sub(1), T0 + 60_000, T0 + 60_001] {
            assert!(authorize_tx(
                &mut store,
                &owner,
                &pid,
                &key,
                &access_request("bind-auth", 1, base_dispatch.clone(), now_ms),
                independent(&granted),
            )
            .is_err());
        }
        let mut single_over = base_dispatch.clone();
        single_over.request_budget.max_usd_micros = 5_000_001;
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-auth", 1, single_over, T0 + 100),
            independent(&granted),
        )
        .is_err());
        let mut cumulative_over = access_request("bind-auth", 1, base_dispatch.clone(), T0 + 100);
        cumulative_over.cumulative_spent = BudgetEnvelope {
            max_usd_micros: 4_999_999,
            max_tokens: 0,
            max_wall_time_ms: 0,
            max_steps: 0,
        };
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &cumulative_over,
            independent(&granted),
        )
        .is_err());
        let mut overflow_spent = access_request("bind-auth", 1, base_dispatch.clone(), T0 + 100);
        overflow_spent.cumulative_spent = BudgetEnvelope {
            max_usd_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_wall_time_ms: u64::MAX,
            max_steps: u32::MAX,
        };
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &overflow_spent,
            independent(&granted),
        )
        .is_err());
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-auth", 2, base_dispatch.clone(), T0 + 100),
            independent(&granted),
        )
        .is_err());

        let guest = guest_context(pid.as_str());
        let guest_list = store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &guest, &pid, &key))
            .expect_err("guest list denied");
        let guest_existing = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &guest, &pid, &key, "bind-auth"))
            .expect_err("guest get denied");
        let guest_absent = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &guest, &pid, &key, "bind-missing"))
            .expect_err("guest absent denied");
        assert_eq!(guest_list, guest_existing);
        assert_eq!(guest_existing, guest_absent);
        assert!(matches!(guest_list, StorageError::TransactionFailed(_)));
        assert!(!guest_list.to_string().contains("bind-auth"));
        assert!(!guest_list.to_string().contains("shop.example.com"));
        let mut peer_guest = owner_context(pid.as_str());
        peer_guest.peer_id = Some("peer-1".to_owned());
        assert!(store
            .with_transaction(|tx| list_domain_trust_bindings(tx, &peer_guest, &pid, &key))
            .is_err());
        assert!(authorize_tx(
            &mut store,
            &guest,
            &pid,
            &key,
            &access_request("bind-auth", 1, base_dispatch, T0 + 100),
            independent(&granted),
        )
        .is_err());
        let guest_consent = consent_for(&guest, 1, &binding, "appr-guest", T0);
        let guest_request = GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding: sample_binding("bind-guest"),
        };
        let res = grant_tx(
            &mut store,
            &guest,
            &pid,
            &key,
            &guest_request,
            &guest_consent,
            T0,
        );
        assert!(res.is_err());
        let consent = consent_for(&owner, 1, &binding, "appr-debug", T0);
        let digest = consent.action_sha256.clone();
        let consent_debug = format!("{consent:?}");
        assert!(!consent_debug.contains("appr-debug"));
        assert!(!consent_debug.contains(&digest));
        store.close().expect("close");
    }

    #[test]
    fn restored_old_copy_requires_current_per_binding_evidence_or_recovery_bound_consent() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("restore");
        let pid = ProfileId::new("prof-trust-restore").expect("profile id");
        let db_path = tmp.join("live.db");
        let snapshot_path = tmp.join("snapshot.db");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let binding = sample_binding("bind-restore");

        let mut live = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::CreateNew);
        live.with_transaction(migrate_domain_trust_bindings)
            .expect("migrate");
        let granted = live
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding, "appr-original"))
            .expect("grant");
        assert_eq!(granted.version, 1);
        assert_eq!(granted.row_sequence, 1);
        live.close().expect("close for snapshot");
        copy_profile_files(&db_path, &snapshot_path);

        let mut live = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let revoked = live
            .with_transaction(|tx| {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-restore", 1, T0 + 2_000)
            })
            .expect("revoke live");
        assert_eq!(revoked.version, 2);
        assert_eq!(revoked.row_sequence, 2);
        live.close().expect("close live");

        let mut restored = open_profile(
            &snapshot_path,
            &pid,
            SQLCIPHER_KEY_BYTE,
            OpenMode::OpenExisting,
        );
        let restored_row = restored
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-restore"))
            .expect("restored row integrity valid");
        assert_eq!(restored_row.version, 1);
        assert_eq!(restored_row.row_sequence, 1);
        assert!(!restored_row.binding.revoked);

        let dispatch = sample_dispatch(&binding);
        let now = T0 + 5_000;
        match authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch.clone(), now),
            TrustFreshness::Unverified,
        ) {
            Err(StorageError::TransactionFailed(reason)) => {
                assert_eq!(reason, "domain trust binding freshness unverified");
            }
            other => panic!("unexpected unverified result: {other:?}"),
        }
        // Current independent evidence describes the live revoked tombstone, not the old copy.
        match authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch.clone(), now),
            independent(&revoked),
        ) {
            Err(StorageError::TransactionFailed(reason)) => {
                assert_eq!(reason, "domain trust binding freshness mismatch");
            }
            other => panic!("unexpected stale-copy result: {other:?}"),
        }
        let wrong_profile_evidence = IndependentTrustFreshness::from_independent_source(
            &owner.user_id,
            "prof-trust-other",
            "bind-restore",
            1,
            1,
            false,
            None,
        )
        .expect("synthetic wrong-profile evidence");
        assert!(authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch.clone(), now),
            TrustFreshness::Independent(wrong_profile_evidence),
        )
        .is_err());

        // A recovery confirmation must match this exact recovery context, not merely use a
        // different approval_id from an earlier check.
        let old_consent = consent_for(&owner, 1, &binding, "appr-original", T0);
        assert!(authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch.clone(), now),
            TrustFreshness::NewConsent {
                consent: old_consent,
                recovery_id: "recovery-current".to_owned(),
            },
        )
        .is_err());
        let previous_check_consent = recovery_consent_for(
            &owner,
            1,
            &binding,
            "recovery-previous",
            "appr-fresh",
            T0 + 1_000,
        );
        match authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch.clone(), now),
            TrustFreshness::NewConsent {
                consent: previous_check_consent,
                recovery_id: "recovery-current".to_owned(),
            },
        ) {
            Err(StorageError::TransactionFailed(reason)) => {
                assert_eq!(reason, "l4 consent does not match recovery context");
            }
            other => panic!("unexpected old recovery consent result: {other:?}"),
        }
        let reused_approval_consent = recovery_consent_for(
            &owner,
            1,
            &binding,
            "recovery-current",
            "appr-original",
            T0 + 3_000,
        );
        assert!(authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch.clone(), now),
            TrustFreshness::NewConsent {
                consent: reused_approval_consent,
                recovery_id: "recovery-current".to_owned(),
            },
        )
        .is_err());
        let recovery_consent = recovery_consent_for(
            &owner,
            1,
            &binding,
            "recovery-current",
            "appr-recovery",
            T0 + 3_000,
        );
        let reapproved = authorize_tx(
            &mut restored,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 1, dispatch, now),
            TrustFreshness::NewConsent {
                consent: recovery_consent,
                recovery_id: "recovery-current".to_owned(),
            },
        )
        .expect("recovery-bound fresh l4 consent satisfies recovery");
        assert_eq!(reapproved.version, 1);

        restored.close().expect("close restored");
        let mut live = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let live_row = live
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-restore"))
            .expect("live get");
        assert!(live_row.binding.revoked);
        assert_eq!(live_row.version, 2);
        assert!(authorize_tx(
            &mut live,
            &owner,
            &pid,
            &key,
            &access_request("bind-restore", 2, sample_dispatch(&binding), now),
            independent(&revoked),
        )
        .is_err());
        live.close().expect("close live end");
    }

    #[test]
    fn restored_old_a_with_newer_b_remaining_is_rejected_by_per_row_evidence() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("restore-a-b");
        let pid = ProfileId::new("prof-trust-a-b").expect("profile id");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let binding_a = sample_binding("bind-a");
        let binding_b = sample_binding("bind-b");
        let (_db_path, mut store) = create_profile(&tmp, "profile.db", &pid, SQLCIPHER_KEY_BYTE);

        let old_a = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding_a, "appr-a"))
            .expect("grant A");
        assert_eq!((old_a.version, old_a.row_sequence), (1, 1));
        let revoked_a = store
            .with_transaction(|tx| {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-a", 1, T0 + 2_000)
            })
            .expect("revoke A");
        assert_eq!((revoked_a.version, revoked_a.row_sequence), (2, 2));
        let granted_b = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding_b, "appr-b"))
            .expect("grant B");
        assert_eq!((granted_b.version, granted_b.row_sequence), (1, 3));

        // Put the valid old A row back while B stays present; MAX(row_sequence) remains 3.
        let old_a_hmac = compute_row_mac(&key, &old_a).expect("old A hmac");
        let old_a_values = row_sql_values(&old_a, &old_a_hmac).expect("old A sql values");
        store
            .with_transaction(|tx| {
                let params = [
                    old_a_values[3].clone(),
                    old_a_values[4].clone(),
                    old_a_values[19].clone(),
                    old_a_values[20].clone(),
                    old_a_values[21].clone(),
                    old_a_values[0].clone(),
                    old_a_values[1].clone(),
                    old_a_values[2].clone(),
                ];
                tx.execute(
                    "UPDATE domain_trust_bindings SET version = ?1, row_sequence = ?2, \
                     revoked = ?3, revoked_at_ms = ?4, row_hmac = ?5 \
                     WHERE owner_id = ?6 AND profile_id = ?7 AND binding_id = ?8;",
                    &params,
                )?;
                Ok(())
            })
            .expect("restore old A row");
        let replayed_a = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-a"))
            .expect("old A integrity valid");
        assert_eq!(replayed_a, old_a);
        let max_sequence = store
            .with_transaction(|tx| {
                let row = tx.query_row(
                    SELECT_MAX_SEQUENCE_SQL,
                    &[SqlValue::Text(owner.profile_id.clone())],
                )?;
                row.get_i64(0)
            })
            .expect("max sequence");
        assert_eq!(max_sequence, 3);

        let dispatch_a = sample_dispatch(&binding_a);
        let now = T0 + 4_000;
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-a", 1, dispatch_a.clone(), now),
            TrustFreshness::Unverified,
        )
        .is_err());
        match authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-a", 1, dispatch_a.clone(), now),
            independent(&revoked_a),
        ) {
            Err(StorageError::TransactionFailed(reason)) => {
                assert_eq!(reason, "domain trust binding freshness mismatch");
            }
            other => panic!("unexpected old-A result: {other:?}"),
        }
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-a", 1, dispatch_a, now),
            independent(&granted_b),
        )
        .is_err());
        let other_profile_evidence = IndependentTrustFreshness::from_independent_source(
            &owner.user_id,
            "prof-trust-other",
            "bind-a",
            1,
            1,
            false,
            None,
        )
        .expect("wrong profile evidence");
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-a", 1, sample_dispatch(&binding_a), now),
            TrustFreshness::Independent(other_profile_evidence),
        )
        .is_err());
        assert!(authorize_tx(
            &mut store,
            &owner,
            &pid,
            &key,
            &access_request("bind-b", 1, sample_dispatch(&binding_b), now),
            independent(&granted_b),
        )
        .is_ok());
        store.close().expect("close");
    }

    #[test]
    fn revocation_survives_backward_clock_and_restart_blocks_old_grant_replay() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("revoke-clock");
        let pid = ProfileId::new("prof-trust-clock").expect("profile id");
        let db_path = tmp.join("profile.db");
        let owner = owner_context(pid.as_str());
        let key = hmac_key(HMAC_KEY_SEED);
        let binding = sample_binding("bind-clock");

        let mut store = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::CreateNew);
        store
            .with_transaction(migrate_domain_trust_bindings)
            .expect("migrate");
        let granted = store
            .with_transaction(|tx| grant_v1(tx, &owner, &pid, &key, &binding, "appr-clock"))
            .expect("grant");
        assert_eq!(granted.binding.verified_at_ms, T0);

        let revoked = store
            .with_transaction(|tx| {
                revoke_domain_trust_binding(tx, &owner, &pid, &key, "bind-clock", 1, T0 - 5_000)
            })
            .expect("revocation is not blocked by backwards clock");
        assert_eq!(revoked.version, 2);
        assert_eq!(revoked.row_sequence, 2);
        assert!(revoked.binding.revoked);
        assert_eq!(revoked.revoked_at_ms, Some(T0));
        let reread = store
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-clock"))
            .expect("backdated tombstone rereads cleanly");
        assert_eq!(reread, revoked);
        store.close().expect("close for restart");

        let mut reopened = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let after_restart = reopened
            .with_transaction(|tx| get_domain_trust_binding(tx, &owner, &pid, &key, "bind-clock"))
            .expect("tombstone after restart");
        assert_eq!(after_restart, revoked);
        let old_consent = consent_for(&owner, 1, &binding, "appr-clock", T0);
        let old_request = GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding: binding.clone(),
        };
        assert!(reopened
            .with_transaction(|tx| {
                grant_domain_trust_binding(
                    tx,
                    &owner,
                    &pid,
                    &key,
                    &old_request,
                    &old_consent,
                    T0 + 10,
                )
            })
            .is_err());
        let fresh_consent = consent_for(&owner, 3, &binding, "appr-revive", T0);
        let revive_request = GrantDomainTrustBindingRequest {
            expected_version: 2,
            new_version: 3,
            binding: binding.clone(),
        };
        assert!(reopened
            .with_transaction(|tx| {
                grant_domain_trust_binding(
                    tx,
                    &owner,
                    &pid,
                    &key,
                    &revive_request,
                    &fresh_consent,
                    T0 + 20,
                )
            })
            .is_err());
        let listed = reopened
            .with_transaction(|tx| list_domain_trust_bindings(tx, &owner, &pid, &key))
            .expect("list after replay attempts");
        assert_eq!(listed, vec![revoked.clone()]);
        assert!(authorize_tx(
            &mut reopened,
            &owner,
            &pid,
            &key,
            &access_request("bind-clock", 2, sample_dispatch(&binding), T0 + 30),
            independent(&revoked),
        )
        .is_err());
        reopened.close().expect("close reopened");
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Stage2Counts {
        bindings: i64,
        journal: i64,
        receipts: i64,
        outbox: i64,
        used_bytes: i64,
        next_event_seq: i64,
    }

    fn stage2_counts(store: &mut ProfileStorage) -> Stage2Counts {
        store
            .with_transaction(|tx| {
                let bindings = tx
                    .query_row("SELECT COUNT(*) FROM domain_trust_bindings;", &[])?
                    .get_i64(0)?;
                let journal = tx
                    .query_row("SELECT COUNT(*) FROM domain_trust_journal;", &[])?
                    .get_i64(0)?;
                let receipts = tx
                    .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                    .get_i64(0)?;
                let outbox = tx
                    .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                    .get_i64(0)?;
                let meta = tx.query_row(
                    "SELECT used_bytes, next_event_seq FROM _guanxi_atomic_meta
                     WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok(Stage2Counts {
                    bindings,
                    journal,
                    receipts,
                    outbox,
                    used_bytes: meta.get_i64(0)?,
                    next_event_seq: meta.get_i64(1)?,
                })
            })
            .expect("read stage2 counts")
    }

    fn create_stage2_profile(
        tmp: &TempDir,
        db_name: &str,
        profile_id: &ProfileId,
        limits: AtomicLimits,
    ) -> (PathBuf, ProfileStorage) {
        let db = tmp.join(db_name);
        let mut store = open_profile(&db, profile_id, SQLCIPHER_KEY_BYTE, OpenMode::CreateNew);
        migrate_atomic(&mut store, limits).expect("migrate atomic schema");
        store
            .with_transaction(migrate_domain_trust_bindings)
            .expect("migrate trust schema");
        store
            .with_transaction(|tx| {
                for method in [
                    TRUST_METHOD_GRANT,
                    TRUST_METHOD_REVOKE,
                    TRUST_METHOD_LIST,
                    TRUST_METHOD_USE,
                ] {
                    set_authority_tx(tx, "owner-local", profile_id, method, 1, false)?;
                }
                Ok(())
            })
            .expect("seed trust authority");
        (db, store)
    }

    fn trusted_ctx(profile_id: &ProfileId) -> TrustedContext {
        TrustedContext::new("owner-local", profile_id.clone(), 1).expect("trusted context")
    }

    fn resolve_key(
        profile_id: &ProfileId,
        key_seed: Option<u8>,
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        TestHmacResolver {
            key_seed,
            expected_profile: profile_id.clone(),
        }
        .resolve_hmac_key(profile_id)
    }

    fn v1_grant_request(binding: &DomainTrustBinding) -> GrantDomainTrustBindingRequest {
        GrantDomainTrustBindingRequest {
            expected_version: 0,
            new_version: 1,
            binding: binding.clone(),
        }
    }

    fn access_ctx<'a>(
        ctx: &'a TrustedContext,
        owner: &'a OwnerContext,
        profile_id: &'a ProfileId,
    ) -> TrustAccessContext<'a> {
        TrustAccessContext {
            ctx,
            owner,
            profile_id,
        }
    }

    fn command_env<'a>(
        ctx: &'a TrustedContext,
        owner: &'a OwnerContext,
        profile_id: &'a ProfileId,
        operation_key: &'a OperationKey,
    ) -> TrustCommandEnvelope<'a> {
        TrustCommandEnvelope {
            ctx,
            owner,
            profile_id,
            operation_key,
            params_schema_version: 1,
        }
    }

    fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn bump_authorities(
        store: &mut ProfileStorage,
        profile_id: &ProfileId,
        revision: u64,
        revoked_method: Option<&str>,
    ) -> Result<(), StorageError> {
        store.with_transaction(|tx| {
            for method in [
                TRUST_METHOD_GRANT,
                TRUST_METHOD_REVOKE,
                TRUST_METHOD_LIST,
                TRUST_METHOD_USE,
            ] {
                let revoked = revoked_method == Some(method);
                set_authority_tx(tx, "owner-local", profile_id, method, revision, revoked)?;
            }
            Ok(())
        })
    }

    struct TrustWriterHandler {
        key: DestinationTrustHmacKey,
    }

    enum TrustWriterCommand {
        Grant {
            ctx: TrustedContext,
            owner: OwnerContext,
            profile_id: ProfileId,
            operation_key: OperationKey,
            params_schema_version: u32,
            request: Box<GrantDomainTrustBindingRequest>,
            consent: Box<L4GrantConsent>,
            now_ms: u64,
            fail_after_mutation: bool,
        },
        Revoke {
            ctx: TrustedContext,
            owner: OwnerContext,
            profile_id: ProfileId,
            operation_key: OperationKey,
            params_schema_version: u32,
            binding_id: String,
            expected_version: u64,
            now_ms: u64,
            fail_after_mutation: bool,
        },
    }

    impl WriterCommand for TrustWriterCommand {
        fn payload_bytes(&self) -> usize {
            128
        }
    }

    impl ProfileTxHandler for TrustWriterHandler {
        type Command = TrustWriterCommand;
        type Output = DomainTrustCommandOutcome;

        fn execute_tx(
            &mut self,
            tx: &mut StorageTx<'_>,
            cmd: Self::Command,
        ) -> Result<Self::Output, StorageError> {
            match cmd {
                TrustWriterCommand::Grant {
                    ctx,
                    owner,
                    profile_id,
                    operation_key,
                    params_schema_version,
                    request,
                    consent,
                    now_ms,
                    fail_after_mutation,
                } => {
                    let envelope = TrustCommandEnvelope {
                        ctx: &ctx,
                        owner: &owner,
                        profile_id: &profile_id,
                        operation_key: &operation_key,
                        params_schema_version,
                    };
                    let outcome = grant_domain_binding(
                        tx,
                        &envelope,
                        &self.key,
                        request.as_ref(),
                        consent.as_ref(),
                        now_ms,
                    )?;
                    if fail_after_mutation {
                        return Err(trust_err("simulated writer failure after trust mutation"));
                    }
                    Ok(outcome)
                }
                TrustWriterCommand::Revoke {
                    ctx,
                    owner,
                    profile_id,
                    operation_key,
                    params_schema_version,
                    binding_id,
                    expected_version,
                    now_ms,
                    fail_after_mutation,
                } => {
                    let envelope = TrustCommandEnvelope {
                        ctx: &ctx,
                        owner: &owner,
                        profile_id: &profile_id,
                        operation_key: &operation_key,
                        params_schema_version,
                    };
                    let outcome = revoke_domain_binding(
                        tx,
                        &envelope,
                        &self.key,
                        &binding_id,
                        expected_version,
                        now_ms,
                    )?;
                    if fail_after_mutation {
                        return Err(trust_err("simulated writer failure after trust mutation"));
                    }
                    Ok(outcome)
                }
            }
        }
    }

    fn submit_trust_writer_command(
        writer: &ProfileWriter<TrustWriterCommand, DomainTrustCommandOutcome>,
        profile_id: &ProfileId,
        operation_key: &OperationKey,
        command: TrustWriterCommand,
    ) -> SubmitOutcome<DomainTrustCommandOutcome> {
        let payload_bytes = command.payload_bytes();
        let spec = WorkSpec {
            profile_id: profile_id.clone(),
            source_id: SourceId::trusted_core("trust-test").expect("trusted source"),
            work_class: WorkClass::NewCommand,
            operation_key: operation_key.clone(),
            ordering_key: None,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let handle = writer.handle();
        let permit = handle
            .try_reserve(spec, payload_bytes)
            .expect("reserve permit");
        let submitted = handle
            .submit_reserved(permit, command)
            .expect("submit command");
        submitted.wait()
    }

    #[test]
    fn stage2_command_grant_replay_conflict_revoke_restart() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-cmd");
        let pid = ProfileId::new("prof-trust-stage2").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let binding = sample_binding("bind-stage2");
        let (db_path, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let grant_key = OperationKey::new("opk-trust-grant-000001").expect("op key");
        let request = v1_grant_request(&binding);
        let consent = consent_for(&owner, 1, &binding, "appr-stage2-grant", T0);
        let grant = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0)
            })
            .expect("fresh grant");
        assert_eq!(grant.action, DomainTrustCommandAction::Grant);
        assert_eq!(grant.binding_id, "bind-stage2");
        assert_eq!(
            (grant.version, grant.row_sequence, grant.replayed),
            (1, 1, false)
        );
        let counts1 = stage2_counts(&mut store);
        assert_eq!(
            (
                counts1.bindings,
                counts1.journal,
                counts1.receipts,
                counts1.outbox
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(counts1.next_event_seq, 2);
        assert!(counts1.used_bytes > 0);
        let artifacts = store
            .with_transaction(|tx| {
                let receipt = tx.query_row(
                    "SELECT canonical_payload, result_json FROM atomic_receipts
                     WHERE method = ?1 AND operation_key = ?2;",
                    &[
                        SqlValue::Text(TRUST_METHOD_GRANT.to_owned()),
                        SqlValue::Text("opk-trust-grant-000001".to_owned()),
                    ],
                )?;
                let canonical = match receipt.get(0) {
                    Some(SqlValue::Blob(bytes)) => bytes.clone(),
                    _ => panic!("canonical blob missing"),
                };
                let result_json = receipt.get_text(1)?.to_owned();
                let outbox = tx.query_row(
                    "SELECT event_id, payload_json FROM atomic_outbox WHERE event_seq = 1;",
                    &[],
                )?;
                let event_id = outbox.get_text(0)?.to_owned();
                let payload_json = outbox.get_text(1)?.to_owned();
                Ok((canonical, result_json, event_id, payload_json))
            })
            .expect("read artifacts");
        let (canonical, result_json, event_id, event_payload) = artifacts;
        assert_eq!(canonical.len(), 32);
        assert_eq!(event_id, "evt:1");
        for needle in [
            "shop.example.com",
            "/checkout",
            "appr-stage2-grant",
            POLICY_SHA,
        ] {
            assert!(
                !bytes_contain(&canonical, needle.as_bytes()),
                "canonical leaked {needle}"
            );
            assert!(!result_json.contains(needle), "result leaked {needle}");
            assert!(!event_payload.contains(needle), "event leaked {needle}");
        }
        assert!(!bytes_contain(&canonical, b"POST"));
        assert!(!result_json.contains("POST"));
        assert!(!event_payload.contains("POST"));

        let replay = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 12_345)
            })
            .expect("grant replay with a new now_ms");
        assert_eq!(replay.action, DomainTrustCommandAction::Grant);
        assert_eq!(
            (replay.version, replay.row_sequence, replay.replayed),
            (1, 1, true)
        );
        assert_eq!(stage2_counts(&mut store), counts1);

        let mut other_binding = binding.clone();
        other_binding.origin = "https://other.example.com".to_owned();
        let other_request = v1_grant_request(&other_binding);
        let other_consent = consent_for(&owner, 1, &other_binding, "appr-stage2-grant", T0);
        let conflict = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &other_request, &other_consent, T0 + 1)
            })
            .expect_err("same key with different semantics must conflict");
        assert!(conflict.to_string().contains("idempotency_conflict"));
        assert_eq!(stage2_counts(&mut store), counts1);
        let schema_conflict = store
            .with_transaction(|tx| {
                let mut envelope = command_env(&ctx, &owner, &pid, &grant_key);
                envelope.params_schema_version = 2;
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 2)
            })
            .expect_err("schema version change under existing key must conflict");
        assert!(schema_conflict.to_string().contains("idempotency_conflict"));
        let schema2_key = OperationKey::new("opk-trust-grant-000002").expect("op key");
        let schema_err = store
            .with_transaction(|tx| {
                let mut envelope = command_env(&ctx, &owner, &pid, &schema2_key);
                envelope.params_schema_version = 2;
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 3)
            })
            .expect_err("unseen schema version must be rejected");
        assert!(schema_err.to_string().contains("invalid_params"));
        assert_eq!(stage2_counts(&mut store), counts1);

        let revoke_key = OperationKey::new("opk-trust-revoke-000001").expect("op key");
        let revoked = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-stage2", 1, T0 + 1_000)
            })
            .expect("fresh revoke");
        assert_eq!(revoked.action, DomainTrustCommandAction::Revoke);
        assert_eq!(
            (revoked.version, revoked.row_sequence, revoked.replayed),
            (2, 2, false)
        );
        let counts2 = stage2_counts(&mut store);
        assert_eq!(
            (
                counts2.bindings,
                counts2.journal,
                counts2.receipts,
                counts2.outbox
            ),
            (1, 2, 2, 2)
        );
        assert_eq!(counts2.next_event_seq, 3);
        assert!(counts2.used_bytes > counts1.used_bytes);
        let repeat_key = OperationKey::new("opk-trust-revoke-000002").expect("op key");
        let repeat_err = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &repeat_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-stage2", 2, T0 + 2_000)
            })
            .expect_err("repeat revoke with a new key must not create a second event");
        assert!(repeat_err.to_string().contains("revoked"));
        let stale_err = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &repeat_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-stage2", 1, T0 + 2_000)
            })
            .expect_err("stale revoke version must conflict");
        assert!(stale_err.to_string().contains("version conflict"));
        assert_eq!(stage2_counts(&mut store), counts2);

        let grant_replay_after_revoke = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 9_999)
            })
            .expect("historical grant replay after revoke");
        assert_eq!(
            (
                grant_replay_after_revoke.action,
                grant_replay_after_revoke.version,
                grant_replay_after_revoke.replayed
            ),
            (DomainTrustCommandAction::Grant, 1, true)
        );
        let revoke_replay = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-stage2", 1, T0 + 10_000)
            })
            .expect("historical revoke replay");
        assert_eq!(
            (
                revoke_replay.action,
                revoke_replay.version,
                revoke_replay.replayed
            ),
            (DomainTrustCommandAction::Revoke, 2, true)
        );
        assert_eq!(stage2_counts(&mut store), counts2);

        store.close().expect("close before restart");
        let mut reopened = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let key_after =
            resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx after restart");
        let grant_restart = reopened
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key_after, &request, &consent, T0 + 20_000)
            })
            .expect("historical grant replay after restart");
        assert_eq!(
            (
                grant_restart.action,
                grant_restart.version,
                grant_restart.replayed
            ),
            (DomainTrustCommandAction::Grant, 1, true)
        );
        assert_eq!(stage2_counts(&mut reopened), counts2);
        let listed = reopened
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                list_domain_bindings(tx, &access, &key_after)
            })
            .expect("list after restart");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].version, 2);
        assert!(listed[0].binding.revoked);
        let authorized = reopened.with_transaction(|tx| {
            let access = access_ctx(&ctx, &owner, &pid);
            verify_domain_binding_record(
                tx,
                &access,
                &key_after,
                &access_request("bind-stage2", 2, sample_dispatch(&binding), T0 + 30_000),
                independent(&listed[0]),
            )
        });
        assert!(authorized.is_err());
        assert_eq!(stage2_counts(&mut reopened), counts2);
        assert!(matches!(
            resolve_key(&pid, None),
            Err(StorageError::KeyUnavailable(_))
        ));
        reopened.close().expect("close reopened");
    }

    #[test]
    fn stage2_rollback_after_mutation_and_capacity_rejection() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-atomic");
        let pid = ProfileId::new("prof-trust-stage2-atomic").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let binding = sample_binding("bind-atomic");
        let (_db, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let op_key = OperationKey::new("opk-trust-grant-atomic-1").expect("op key");
        let request = v1_grant_request(&binding);
        let consent = consent_for(&owner, 1, &binding, "appr-atomic", T0);
        let failed = store
            .with_transaction(|tx| -> Result<DomainTrustCommandOutcome, StorageError> {
                let envelope = command_env(&ctx, &owner, &pid, &op_key);
                let _outcome = grant_domain_binding(tx, &envelope, &key, &request, &consent, T0)?;
                Err(trust_err(
                    "simulated failure after domain mutation before commit",
                ))
            })
            .expect_err("artificial post-mutation error must roll back");
        assert!(failed.to_string().contains("simulated failure"));
        let empty = stage2_counts(&mut store);
        assert_eq!(
            (empty.bindings, empty.journal, empty.receipts, empty.outbox),
            (0, 0, 0, 0)
        );
        assert_eq!((empty.used_bytes, empty.next_event_seq), (0, 1));
        let granted = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &op_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0)
            })
            .expect("same key succeeds after full rollback");
        assert!(!granted.replayed);
        let counts = stage2_counts(&mut store);
        assert_eq!(
            (
                counts.bindings,
                counts.journal,
                counts.receipts,
                counts.outbox
            ),
            (1, 1, 1, 1)
        );

        let small_pid = ProfileId::new("prof-trust-stage2-small").expect("profile id");
        let small_owner = owner_context(small_pid.as_str());
        let small_ctx = trusted_ctx(&small_pid);
        let small_key =
            resolve_key(&small_pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let limits = AtomicLimits {
            max_logical_bytes: 1,
            completion_reserve_logical_bytes: 0,
            max_journal_entries_per_task: 10_000,
            append_reserve_units: 0,
            initial_budget_units: 0,
        };
        let (_small_db, mut small_store) =
            create_stage2_profile(&tmp, "small.db", &small_pid, limits);
        let small_binding = sample_binding("bind-small");
        let small_request = v1_grant_request(&small_binding);
        let small_consent = consent_for(&small_owner, 1, &small_binding, "appr-small", T0);
        let small_op = OperationKey::new("opk-trust-grant-small-01").expect("op key");
        let capacity_err = small_store
            .with_transaction(|tx| {
                let envelope = command_env(&small_ctx, &small_owner, &small_pid, &small_op);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &small_key,
                    &small_request,
                    &small_consent,
                    T0,
                )
            })
            .expect_err("logical volume limit must reject before mutation");
        assert!(capacity_err.to_string().contains("capacity_limit"));
        let small_empty = stage2_counts(&mut small_store);
        assert_eq!(
            (
                small_empty.bindings,
                small_empty.journal,
                small_empty.receipts,
                small_empty.outbox
            ),
            (0, 0, 0, 0)
        );
        small_store.close().expect("close small");
        store.close().expect("close");
    }

    #[test]
    fn stage2_profile_writer_commits_and_rolls_back_post_mutation_failure() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-writer");
        let pid = ProfileId::new("prof-trust-stage2-writer").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let binding = sample_binding("bind-writer");
        let (db_path, store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let writer: ProfileWriter<TrustWriterCommand, DomainTrustCommandOutcome> =
            ProfileWriter::spawn(
                store,
                TrustWriterHandler { key },
                AdmissionGate::new(),
                WriterConfig::default(),
            )
            .expect("spawn profile writer");
        let op_key = OperationKey::new("opk-trust-writer-grant-1").expect("op key");
        let failed = submit_trust_writer_command(
            &writer,
            &pid,
            &op_key,
            TrustWriterCommand::Grant {
                ctx: ctx.clone(),
                owner: owner.clone(),
                profile_id: pid.clone(),
                operation_key: op_key.clone(),
                params_schema_version: 1,
                request: Box::new(v1_grant_request(&binding)),
                consent: Box::new(consent_for(&owner, 1, &binding, "appr-writer", T0)),
                now_ms: T0,
                fail_after_mutation: true,
            },
        );
        assert!(matches!(
            failed,
            SubmitOutcome::RolledBackBeforeCommit { .. }
        ));
        let committed = submit_trust_writer_command(
            &writer,
            &pid,
            &op_key,
            TrustWriterCommand::Grant {
                ctx: ctx.clone(),
                owner: owner.clone(),
                profile_id: pid.clone(),
                operation_key: op_key.clone(),
                params_schema_version: 1,
                request: Box::new(v1_grant_request(&binding)),
                consent: Box::new(consent_for(&owner, 1, &binding, "appr-writer", T0)),
                now_ms: T0,
                fail_after_mutation: false,
            },
        );
        let granted = match committed {
            SubmitOutcome::Committed { value, .. } => value,
            other => panic!("expected committed grant, got {other:?}"),
        };
        assert_eq!(
            (granted.action, granted.version, granted.replayed),
            (DomainTrustCommandAction::Grant, 1, false)
        );
        let replayed = submit_trust_writer_command(
            &writer,
            &pid,
            &op_key,
            TrustWriterCommand::Grant {
                ctx: ctx.clone(),
                owner: owner.clone(),
                profile_id: pid.clone(),
                operation_key: op_key.clone(),
                params_schema_version: 1,
                request: Box::new(v1_grant_request(&binding)),
                consent: Box::new(consent_for(&owner, 1, &binding, "appr-writer", T0)),
                now_ms: T0 + 50,
                fail_after_mutation: false,
            },
        );
        let replay_value = match replayed {
            SubmitOutcome::Committed { value, .. } => value,
            other => panic!("expected committed replay, got {other:?}"),
        };
        assert!(replay_value.replayed);
        assert_eq!(replay_value.version, 1);
        let revoke_key = OperationKey::new("opk-trust-writer-revoke1").expect("op key");
        let revoked = submit_trust_writer_command(
            &writer,
            &pid,
            &revoke_key,
            TrustWriterCommand::Revoke {
                ctx: ctx.clone(),
                owner: owner.clone(),
                profile_id: pid.clone(),
                operation_key: revoke_key.clone(),
                params_schema_version: 1,
                binding_id: "bind-writer".to_owned(),
                expected_version: 1,
                now_ms: T0 + 1_000,
                fail_after_mutation: false,
            },
        );
        let revoked_value = match revoked {
            SubmitOutcome::Committed { value, .. } => value,
            other => panic!("expected committed revoke, got {other:?}"),
        };
        assert_eq!(
            (revoked_value.action, revoked_value.version),
            (DomainTrustCommandAction::Revoke, 2)
        );
        writer.shutdown_drain().expect("shutdown writer");

        let mut reopened = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let counts = stage2_counts(&mut reopened);
        assert_eq!(
            (
                counts.bindings,
                counts.journal,
                counts.receipts,
                counts.outbox
            ),
            (1, 2, 2, 2)
        );
        let key_after = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let listed = reopened
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                list_domain_bindings(tx, &access, &key_after)
            })
            .expect("list after writer shutdown");
        assert_eq!(listed.len(), 1);
        assert!(listed[0].binding.revoked);
        assert_eq!(listed[0].version, 2);
        reopened.close().expect("close reopened");
    }

    #[test]
    fn stage2_authority_guest_context_and_post_revoke_hmac_fail_closed() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-deny");
        let pid = ProfileId::new("prof-trust-stage2-deny").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let binding = sample_binding("bind-deny");
        let (_db_path, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());

        let bare_pid = ProfileId::new("prof-trust-bare").expect("profile id");
        let bare_guest = guest_context(bare_pid.as_str());
        let bare_ctx = trusted_ctx(&bare_pid);
        let mut bare = open_profile(
            &tmp.join("bare.db"),
            &bare_pid,
            SQLCIPHER_KEY_BYTE,
            OpenMode::CreateNew,
        );
        let guest_err = bare
            .with_transaction(|tx| {
                let access = access_ctx(&bare_ctx, &bare_guest, &bare_pid);
                list_domain_bindings(tx, &access, &key)
            })
            .expect_err("guest denied before storage read");
        assert!(guest_err.to_string().contains("owner access denied"));
        bare.close().expect("close bare");

        let initial = stage2_counts(&mut store);
        assert_eq!(
            (
                initial.bindings,
                initial.journal,
                initial.receipts,
                initial.outbox
            ),
            (0, 0, 0, 0)
        );
        let guest = guest_context(pid.as_str());
        let guest_op = OperationKey::new("opk-trust-guest-grant-1").expect("op key");
        let guest_err = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &guest, &pid, &guest_op);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding),
                    &consent_for(&guest, 1, &binding, "appr-guest", T0),
                    T0,
                )
            })
            .expect_err("guest grant denied");
        assert!(guest_err.to_string().contains("owner access denied"));
        assert_eq!(stage2_counts(&mut store), initial);

        let mut wrong_owner = owner_context(pid.as_str());
        wrong_owner.user_id = "other-owner".to_owned();
        let mismatch_owner = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &wrong_owner, &pid);
                list_domain_bindings(tx, &access, &key)
            })
            .expect_err("owner mismatch denied");
        assert!(mismatch_owner.to_string().contains("owner mismatch"));
        let other_pid = ProfileId::new("prof-trust-other").expect("profile id");
        let other_ctx =
            TrustedContext::new("owner-local", other_pid.clone(), 1).expect("other trusted ctx");
        let mismatch_profile = store
            .with_transaction(|tx| {
                let access = access_ctx(&other_ctx, &owner, &pid);
                list_domain_bindings(tx, &access, &key)
            })
            .expect_err("profile mismatch denied");
        assert!(matches!(mismatch_profile, StorageError::ProfileMismatch));

        let grant_key = OperationKey::new("opk-trust-deny-grant-01").expect("op key");
        let request = v1_grant_request(&binding);
        let consent = consent_for(&owner, 1, &binding, "appr-deny", T0);
        let grant = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0)
            })
            .expect("grant");
        assert_eq!(grant.version, 1);
        let counts1 = stage2_counts(&mut store);
        assert_eq!(
            (
                counts1.bindings,
                counts1.journal,
                counts1.receipts,
                counts1.outbox
            ),
            (1, 1, 1, 1)
        );

        let wrong_key = resolve_key(&pid, Some(OTHER_HMAC_KEY_SEED)).expect("resolve wrong key");
        let wrong_list = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                list_domain_bindings(tx, &access, &wrong_key)
            })
            .expect_err("wrong hmac key must fail list");
        assert!(wrong_list.to_string().contains("hmac"));
        let wrong_get = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                get_domain_binding(tx, &access, &wrong_key, "bind-deny")
            })
            .expect_err("wrong hmac key must fail get");
        assert!(wrong_get.to_string().contains("hmac"));
        assert_eq!(stage2_counts(&mut store), counts1);

        bump_authorities(&mut store, &pid, 2, None).expect("bump authorities to rev2");
        let stale_replay = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 10)
            })
            .expect_err("stale authority revision must be denied");
        assert!(stale_replay.to_string().contains("policy_denied"));
        let ctx2 = TrustedContext::new("owner-local", pid.clone(), 2).expect("ctx rev2");
        let replayed = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx2, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 10)
            })
            .expect("current authority replay");
        assert!(replayed.replayed);

        let revoke_key = OperationKey::new("opk-trust-deny-revoke-1").expect("op key");
        let revoked = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx2, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-deny", 1, T0 + 1_000)
            })
            .expect("revoke");
        assert_eq!((revoked.version, revoked.replayed), (2, false));
        let counts2 = stage2_counts(&mut store);
        assert_eq!(
            (
                counts2.bindings,
                counts2.journal,
                counts2.receipts,
                counts2.outbox
            ),
            (1, 2, 2, 2)
        );
        let repeat_key = OperationKey::new("opk-trust-deny-revoke-2").expect("op key");
        assert!(store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx2, &owner, &pid, &repeat_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-deny", 2, T0 + 1_100)
            })
            .is_err());
        assert_eq!(stage2_counts(&mut store), counts2);

        let revoked_row = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx2, &owner, &pid);
                get_domain_binding(tx, &access, &key, "bind-deny")
            })
            .expect("get revoked row");
        assert!(revoked_row.binding.revoked);
        let wrong_list_after_revoke = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx2, &owner, &pid);
                list_domain_bindings(tx, &access, &wrong_key)
            })
            .expect_err("wrong hmac key must fail after revoke");
        assert!(wrong_list_after_revoke.to_string().contains("hmac"));
        let wrong_adapter_after_revoke = store.with_transaction(|tx| {
            let access = access_ctx(&ctx2, &owner, &pid);
            verify_domain_binding_record(
                tx,
                &access,
                &wrong_key,
                &access_request("bind-deny", 2, sample_dispatch(&binding), T0 + 2_000),
                independent(&revoked_row),
            )
        });
        assert!(wrong_adapter_after_revoke.is_err());

        bump_authorities(&mut store, &pid, 3, Some(TRUST_METHOD_GRANT))
            .expect("revoke grant authority");
        let ctx3 = TrustedContext::new("owner-local", pid.clone(), 3).expect("ctx rev3");
        let revoked_authority_replay = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx3, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0 + 20)
            })
            .expect_err("replay after grant authority revocation must fail");
        assert!(revoked_authority_replay
            .to_string()
            .contains("policy_denied"));
        let fresh_grant_key = OperationKey::new("opk-trust-deny-grant-02").expect("op key");
        assert!(store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx3, &owner, &pid, &fresh_grant_key);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding),
                    &consent,
                    T0 + 20,
                )
            })
            .is_err());

        bump_authorities(&mut store, &pid, 4, Some(TRUST_METHOD_LIST))
            .expect("revoke list authority");
        let ctx4 = TrustedContext::new("owner-local", pid.clone(), 4).expect("ctx rev4");
        assert!(store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx4, &owner, &pid);
                list_domain_bindings(tx, &access, &key)
            })
            .is_err());
        assert!(store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx4, &owner, &pid);
                get_domain_binding(tx, &access, &key, "bind-deny")
            })
            .is_err());

        bump_authorities(&mut store, &pid, 5, Some(TRUST_METHOD_REVOKE))
            .expect("revoke revoke authority");
        let ctx5 = TrustedContext::new("owner-local", pid.clone(), 5).expect("ctx rev5");
        let revoked_revoke_replay = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx5, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-deny", 1, T0 + 30)
            })
            .expect_err("revoke replay after authority revocation must fail");
        assert!(revoked_revoke_replay.to_string().contains("policy_denied"));

        bump_authorities(&mut store, &pid, 6, Some(TRUST_METHOD_USE))
            .expect("revoke use authority");
        let ctx6 = TrustedContext::new("owner-local", pid.clone(), 6).expect("ctx rev6");
        assert!(store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx6, &owner, &pid);
                verify_domain_binding_record(
                    tx,
                    &access,
                    &key,
                    &access_request("bind-deny", 2, sample_dispatch(&binding), T0 + 2_000),
                    independent(&revoked_row),
                )
            })
            .is_err());
        assert_eq!(stage2_counts(&mut store), counts2);

        store
            .with_transaction(|tx| {
                tx.execute(
                    "UPDATE domain_trust_bindings SET version = 99 WHERE binding_id = 'bind-deny';",
                    &[],
                )?;
                Ok(())
            })
            .expect("tamper version after revoke");
        let tampered_list = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx6, &owner, &pid);
                list_domain_bindings(tx, &access, &key)
            })
            .expect_err("tampered version after revoke must fail hmac");
        assert!(tampered_list.to_string().contains("hmac"));
        let tampered_get = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx6, &owner, &pid);
                get_domain_binding(tx, &access, &key, "bind-deny")
            })
            .expect_err("tampered version get must fail hmac");
        assert!(tampered_get.to_string().contains("hmac"));
        let tampered_revoke_key = OperationKey::new("opk-trust-deny-revoke-3").expect("op key");
        let tampered_revoke = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx6, &owner, &pid, &tampered_revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-deny", 2, T0 + 3_000)
            })
            .expect_err("fresh revoke with tampered row must fail hmac");
        assert!(tampered_revoke.to_string().contains("hmac"));
        assert_eq!(stage2_counts(&mut store), counts2);
        store.close().expect("close");
    }

    fn adapter_result(
        store: &mut ProfileStorage,
        ctx: &TrustedContext,
        owner: &OwnerContext,
        profile_id: &ProfileId,
        key: &DestinationTrustHmacKey,
        request: &DestinationTrustAccessRequest,
        freshness: TrustFreshness,
    ) -> Result<DomainBindingRecord, StorageError> {
        store.with_transaction(|tx| {
            let access = access_ctx(ctx, owner, profile_id);
            verify_domain_binding_record(tx, &access, key, request, freshness)
        })
    }

    #[test]
    fn stage2_adapter_verifies_action_policy_taint_budget_and_freshness() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-adapter");
        let pid = ProfileId::new("prof-trust-stage2-adapter").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let binding = sample_binding("bind-adapter");
        let (_db_path, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let grant_key = OperationKey::new("opk-trust-adapter-grant1").expect("op key");
        let request = v1_grant_request(&binding);
        let consent = consent_for(&owner, 1, &binding, "appr-adapter", T0);
        store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(tx, &envelope, &key, &request, &consent, T0)
            })
            .expect("grant");
        let record = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                get_domain_binding(tx, &access, &key, "bind-adapter")
            })
            .expect("get binding");
        assert_eq!(record.version, 1);
        let valid_request = access_request("bind-adapter", 1, sample_dispatch(&binding), T0 + 100);
        let verified = adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &valid_request,
            independent(&record),
        )
        .expect("verified adapter record");
        assert_eq!(verified.binding, binding);
        assert_eq!(verified.owner_user_id, owner.user_id);
        assert_eq!(verified.profile_id, owner.profile_id);
        assert_eq!(verified.cumulative_spent, zero_spent());

        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &valid_request,
            TrustFreshness::Unverified,
        )
        .is_err());
        let mut wrong_policy = sample_dispatch(&binding);
        wrong_policy.policy_sha256 = "b".repeat(64);
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 1, wrong_policy, T0 + 100),
            independent(&record),
        )
        .is_err());
        let mut active_changed =
            access_request("bind-adapter", 1, sample_dispatch(&binding), T0 + 100);
        active_changed.active_policy_sha256 = "c".repeat(64);
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &active_changed,
            independent(&record),
        )
        .is_err());
        for tainted in [TaintLevel::UntrustedWeb, TaintLevel::UntrustedExternal] {
            let mut tainted_request =
                access_request("bind-adapter", 1, sample_dispatch(&binding), T0 + 100);
            tainted_request.effective_taint = tainted;
            assert!(adapter_result(
                &mut store,
                &ctx,
                &owner,
                &pid,
                &key,
                &tainted_request,
                independent(&record),
            )
            .is_err());
        }
        let mut origin_dispatch = sample_dispatch(&binding);
        origin_dispatch.target_origin = "https://other.example.com".to_owned();
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 1, origin_dispatch, T0 + 100),
            independent(&record),
        )
        .is_err());
        let mut method_dispatch = sample_dispatch(&binding);
        method_dispatch.method = "GET".to_owned();
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 1, method_dispatch, T0 + 100),
            independent(&record),
        )
        .is_err());
        let mut path_dispatch = sample_dispatch(&binding);
        path_dispatch.path = "/checkout-evil".to_owned();
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 1, path_dispatch, T0 + 100),
            independent(&record),
        )
        .is_err());
        let mut class_dispatch = sample_dispatch(&binding);
        class_dispatch.sensitivity_class = DataSensitivityClass::BankCard;
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 1, class_dispatch, T0 + 100),
            independent(&record),
        )
        .is_err());
        for now_ms in [T0.saturating_sub(1), T0 + 60_000, T0 + 60_001] {
            assert!(adapter_result(
                &mut store,
                &ctx,
                &owner,
                &pid,
                &key,
                &access_request("bind-adapter", 1, sample_dispatch(&binding), now_ms),
                independent(&record),
            )
            .is_err());
        }
        let mut single_over = sample_dispatch(&binding);
        single_over.request_budget.max_usd_micros = 5_000_001;
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 1, single_over, T0 + 100),
            independent(&record),
        )
        .is_err());
        let mut cumulative_over =
            access_request("bind-adapter", 1, sample_dispatch(&binding), T0 + 100);
        cumulative_over.cumulative_spent = BudgetEnvelope {
            max_usd_micros: 4_999_999,
            max_tokens: 0,
            max_wall_time_ms: 0,
            max_steps: 0,
        };
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &cumulative_over,
            independent(&record),
        )
        .is_err());
        let mut overflow_spent =
            access_request("bind-adapter", 1, sample_dispatch(&binding), T0 + 100);
        overflow_spent.cumulative_spent = BudgetEnvelope {
            max_usd_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_wall_time_ms: u64::MAX,
            max_steps: u32::MAX,
        };
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &overflow_spent,
            independent(&record),
        )
        .is_err());
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-adapter", 2, sample_dispatch(&binding), T0 + 100),
            independent(&record),
        )
        .is_err());
        let guest = guest_context(pid.as_str());
        assert!(adapter_result(
            &mut store,
            &ctx,
            &guest,
            &pid,
            &key,
            &valid_request,
            independent(&record),
        )
        .is_err());

        let revoke_key = OperationKey::new("opk-trust-adapter-rev-1").expect("op key");
        store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-adapter", 1, T0 + 1_000)
            })
            .expect("revoke");
        let revoked_row = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                get_domain_binding(tx, &access, &key, "bind-adapter")
            })
            .expect("get revoked row");
        assert!(revoked_row.binding.revoked);
        let revoked_request =
            access_request("bind-adapter", 2, sample_dispatch(&binding), T0 + 2_000);
        let revoked_result = adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &revoked_request,
            independent(&revoked_row),
        );
        assert!(revoked_result.is_err());
        assert!(revoked_result
            .err()
            .is_some_and(|err| err.to_string().contains("revoked")));
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &revoked_request,
            independent(&record),
        )
        .is_err());

        bump_authorities(&mut store, &pid, 2, Some(TRUST_METHOD_USE))
            .expect("revoke use authority");
        let ctx2 = TrustedContext::new("owner-local", pid.clone(), 2).expect("ctx rev2");
        let denied = adapter_result(
            &mut store,
            &ctx2,
            &owner,
            &pid,
            &key,
            &revoked_request,
            independent(&revoked_row),
        );
        assert!(denied
            .err()
            .is_some_and(|err| err.to_string().contains("policy_denied")));
        let counts = stage2_counts(&mut store);
        assert_eq!(
            (
                counts.bindings,
                counts.journal,
                counts.receipts,
                counts.outbox
            ),
            (1, 2, 2, 2)
        );
        store.close().expect("close");
    }

    #[test]
    fn stage2_command_extension_monotonic_version_and_stale_cas() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-extend");
        let pid = ProfileId::new("prof-trust-stage2-extend").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let (_db_path, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let binding = sample_binding("bind-ext");
        let grant_key = OperationKey::new("opk-trust-extend-grant1").expect("op key");
        store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding),
                    &consent_for(&owner, 1, &binding, "appr-ext1", T0),
                    T0,
                )
            })
            .expect("grant v1");

        let mut extended = binding.clone();
        extended.path_prefixes = vec!["/checkout".to_owned(), "/orders".to_owned()];
        let extension_key = OperationKey::new("opk-trust-extend-grant2").expect("op key");
        let extension_consent = consent_for(&owner, 2, &extended, "appr-ext2", T0);
        let extension_request = GrantDomainTrustBindingRequest {
            expected_version: 1,
            new_version: 2,
            binding: extended.clone(),
        };
        let extended_outcome = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &extension_key);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &extension_request,
                    &extension_consent,
                    T0 + 10,
                )
            })
            .expect("extend to v2");
        assert_eq!(
            (
                extended_outcome.action,
                extended_outcome.version,
                extended_outcome.row_sequence
            ),
            (DomainTrustCommandAction::Grant, 2, 2)
        );
        let counts_v2 = stage2_counts(&mut store);
        assert_eq!(
            (
                counts_v2.bindings,
                counts_v2.journal,
                counts_v2.receipts,
                counts_v2.outbox
            ),
            (1, 2, 2, 2)
        );
        let stored_v2 = store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                get_domain_binding(tx, &access, &key, "bind-ext")
            })
            .expect("get v2");
        assert_eq!(stored_v2.version, 2);
        assert_eq!(
            stored_v2.binding.path_prefixes,
            vec!["/checkout".to_owned(), "/orders".to_owned()]
        );

        let stale_key = OperationKey::new("opk-trust-extend-stale1").expect("op key");
        let stale_consent = consent_for(&owner, 2, &extended, "appr-ext-stale", T0);
        let stale_request = GrantDomainTrustBindingRequest {
            expected_version: 1,
            new_version: 2,
            binding: extended.clone(),
        };
        let stale_extension = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &stale_key);
                grant_domain_binding(tx, &envelope, &key, &stale_request, &stale_consent, T0 + 20)
            })
            .expect_err("stale extension version must conflict");
        assert!(stale_extension.to_string().contains("version conflict"));
        assert_eq!(stage2_counts(&mut store), counts_v2);
        let stale_revoke = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &stale_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-ext", 1, T0 + 30)
            })
            .expect_err("stale revoke version must conflict");
        assert!(stale_revoke.to_string().contains("version conflict"));
        assert_eq!(stage2_counts(&mut store), counts_v2);

        let revoke_key = OperationKey::new("opk-trust-extend-revoke1").expect("op key");
        let revoked = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key, "bind-ext", 2, T0 + 1_000)
            })
            .expect("revoke v2");
        assert_eq!((revoked.version, revoked.row_sequence), (3, 3));
        let counts_v3 = stage2_counts(&mut store);
        assert_eq!(
            (
                counts_v3.bindings,
                counts_v3.journal,
                counts_v3.receipts,
                counts_v3.outbox
            ),
            (1, 3, 3, 3)
        );
        let old_replay = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding),
                    &consent_for(&owner, 1, &binding, "appr-ext1", T0),
                    T0 + 2_000,
                )
            })
            .expect("v1 replay stays historical");
        assert_eq!(
            (
                old_replay.version,
                old_replay.row_sequence,
                old_replay.replayed
            ),
            (1, 1, true)
        );
        assert_eq!(stage2_counts(&mut store), counts_v3);
        store.close().expect("close");
    }

    #[test]
    fn revoke_plan_stays_compact() {
        let plan_size = std::mem::size_of::<RevokePlan>();
        let record_size = std::mem::size_of::<StoredDomainTrustBinding>();
        assert!(plan_size <= 32, "RevokePlan grew to {plan_size} bytes");
        assert!(
            plan_size < record_size,
            "RevokePlan ({plan_size}) must stay smaller than record ({record_size})"
        );
    }

    fn consumed_consent_count(store: &mut ProfileStorage) -> i64 {
        store
            .with_transaction(|tx| {
                tx.query_row("SELECT COUNT(*) FROM domain_trust_consumed_consents;", &[])?
                    .get_i64(0)
            })
            .expect("count consumed consents")
    }

    #[test]
    fn new_consent_consumes_recovery_and_approval_ids_atomically_across_restart_and_rollback() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("new-consent-once");
        let pid = ProfileId::new("prof-trust-consent-once").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let (db_path, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());

        let binding1 = sample_binding("bind-once-1");
        let mut binding2 = sample_binding("bind-once-2");
        binding2.origin = "https://other.example.com".to_owned();
        let grant_key_1 = OperationKey::new("opk-once-grant-00000001").expect("op key");
        store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key_1);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding1),
                    &consent_for(&owner, 1, &binding1, "appr-grant-v1", T0),
                    T0,
                )
            })
            .expect("grant bind-once-1 v1");

        let mut binding1_v2 = binding1.clone();
        binding1_v2.path_prefixes = vec!["/checkout".to_owned(), "/orders".to_owned()];
        let extend_key_1 = OperationKey::new("opk-once-extend-0000001").expect("op key");
        store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &extend_key_1);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &GrantDomainTrustBindingRequest {
                        expected_version: 1,
                        new_version: 2,
                        binding: binding1_v2.clone(),
                    },
                    &consent_for(&owner, 2, &binding1_v2, "appr-grant-v2", T0),
                    T0 + 10,
                )
            })
            .expect("extend bind-once-1 to v2");

        let grant_key_2 = OperationKey::new("opk-once-grant-00000002").expect("op key");
        store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key_2);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding2),
                    &consent_for(&owner, 1, &binding2, "appr-grant-b2", T0),
                    T0 + 20,
                )
            })
            .expect("grant bind-once-2 v1");

        let now = T0 + 100;
        let dispatch1 = sample_dispatch(&binding1_v2);
        let dispatch2 = sample_dispatch(&binding2);
        let valid_req1 = access_request("bind-once-1", 2, dispatch1.clone(), now);
        let valid_req2 = access_request("bind-once-2", 1, dispatch2, now);

        // 1. Rejections must never consume either recovery_id or approval_id.
        let version_err = adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-once-1", 1, dispatch1.clone(), now),
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 50,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .expect_err("version mismatch must fail");
        assert!(version_err.to_string().contains("version conflict"));

        let mut tainted_req = access_request("bind-once-1", 2, dispatch1.clone(), now);
        tainted_req.effective_taint = TaintLevel::UntrustedWeb;
        let taint_err = adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &tainted_req,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 50,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .expect_err("tainted dispatch must fail");
        assert!(taint_err.to_string().contains("taint denied"));

        let mut bad_policy_req = access_request("bind-once-1", 2, dispatch1.clone(), now);
        bad_policy_req.active_policy_sha256 = "f".repeat(64);
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &bad_policy_req,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 50,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .is_err());

        let mut bad_method = dispatch1.clone();
        bad_method.method = "GET".to_owned();
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-once-1", 2, bad_method, now),
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 50,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .is_err());

        let mut bad_path = dispatch1.clone();
        bad_path.path = "/forbidden".to_owned();
        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-once-1", 2, bad_path, now),
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 50,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .is_err());

        assert!(adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &access_request("bind-once-1", 2, dispatch1.clone(), T0 + 60_000),
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 50,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .is_err());
        assert_eq!(consumed_consent_count(&mut store), 0);

        // Historical grant approval_id (from v1 before extension, or sibling binding) is rejected.
        for historical_approval in ["appr-grant-v1", "appr-grant-b2"] {
            let err = adapter_result(
                &mut store,
                &ctx,
                &owner,
                &pid,
                &key,
                &valid_req1,
                TrustFreshness::NewConsent {
                    consent: recovery_consent_for(
                        &owner,
                        2,
                        &binding1_v2,
                        "rec-hist-check",
                        historical_approval,
                        T0 + 50,
                    ),
                    recovery_id: "rec-hist-check".to_owned(),
                },
            )
            .expect_err("historical grant approval_id must be rejected");
            let msg = err.to_string();
            assert!(msg.contains("approval id already consumed"));
            assert!(!msg.contains(historical_approval));
            assert!(!msg.contains("rec-hist-check"));
        }
        assert_eq!(consumed_consent_count(&mut store), 0);

        // 2. Rollback after a valid NewConsent check leaves both ids unconsumed.
        let rolled_back = store
            .with_transaction(|tx| -> Result<(), StorageError> {
                let access = access_ctx(&ctx, &owner, &pid);
                let _rec = verify_domain_binding_record(
                    tx,
                    &access,
                    &key,
                    &valid_req1,
                    TrustFreshness::NewConsent {
                        consent: recovery_consent_for(
                            &owner,
                            2,
                            &binding1_v2,
                            "rec-rollback",
                            "appr-rollback",
                            T0 + 50,
                        ),
                        recovery_id: "rec-rollback".to_owned(),
                    },
                )?;
                Err(trust_err("simulated rollback after new consent"))
            })
            .expect_err("forced rollback must abort transaction");
        assert!(rolled_back.to_string().contains("simulated rollback"));
        assert_eq!(consumed_consent_count(&mut store), 0);

        // Previously rejected and rolled-back ids both succeed once in a committing transaction.
        adapter_result(
            &mut store,
            &ctx,
            &owner,
            &pid,
            &key,
            &valid_req1,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-rollback",
                    "appr-rollback",
                    T0 + 50,
                ),
                recovery_id: "rec-rollback".to_owned(),
            },
        )
        .expect("rolled-back ids remain usable until commit");
        assert_eq!(consumed_consent_count(&mut store), 2);

        // 3. Replaying recovery_id or approval_id fails on same binding and sibling binding.
        for (req, ver, b, rec_id, appr_id, expected_substr) in [
            (
                &valid_req1,
                2,
                &binding1_v2,
                "rec-rollback",
                "appr-brand-new",
                "recovery id already consumed",
            ),
            (
                &valid_req2,
                1,
                &binding2,
                "rec-rollback",
                "appr-brand-new-b2",
                "recovery id already consumed",
            ),
            (
                &valid_req1,
                2,
                &binding1_v2,
                "rec-brand-new",
                "appr-rollback",
                "approval id already consumed",
            ),
            (
                &valid_req2,
                1,
                &binding2,
                "rec-brand-new-b2",
                "appr-rollback",
                "approval id already consumed",
            ),
        ] {
            let err = adapter_result(
                &mut store,
                &ctx,
                &owner,
                &pid,
                &key,
                req,
                TrustFreshness::NewConsent {
                    consent: recovery_consent_for(&owner, ver, b, rec_id, appr_id, T0 + 60),
                    recovery_id: rec_id.to_owned(),
                },
            )
            .expect_err("reused identifier must be rejected");
            let msg = err.to_string();
            assert!(msg.contains(expected_substr), "unexpected msg: {msg}");
            assert!(!msg.contains(rec_id));
            assert!(!msg.contains(appr_id));
            assert!(!msg.contains("bind-once-"));
            assert!(!msg.contains("shop.example.com"));
        }
        assert_eq!(consumed_consent_count(&mut store), 2);

        // 4. Double use inside the same transaction fails on the second call.
        let same_tx_err = store
            .with_transaction(|tx| -> Result<(), StorageError> {
                let access = access_ctx(&ctx, &owner, &pid);
                let _first = verify_domain_binding_record(
                    tx,
                    &access,
                    &key,
                    &valid_req1,
                    TrustFreshness::NewConsent {
                        consent: recovery_consent_for(
                            &owner,
                            2,
                            &binding1_v2,
                            "rec-same-tx",
                            "appr-same-tx-1",
                            T0 + 60,
                        ),
                        recovery_id: "rec-same-tx".to_owned(),
                    },
                )?;
                let _second = verify_domain_binding_record(
                    tx,
                    &access,
                    &key,
                    &valid_req2,
                    TrustFreshness::NewConsent {
                        consent: recovery_consent_for(
                            &owner,
                            1,
                            &binding2,
                            "rec-same-tx",
                            "appr-same-tx-2",
                            T0 + 60,
                        ),
                        recovery_id: "rec-same-tx".to_owned(),
                    },
                )?;
                Ok(())
            })
            .expect_err("second call with same recovery_id in one tx must fail");
        assert!(same_tx_err
            .to_string()
            .contains("recovery id already consumed"));
        assert_eq!(consumed_consent_count(&mut store), 2);

        // 5. Spent recovery approval_id cannot be reused in a fresh grant_domain_binding.
        let mut binding3 = sample_binding("bind-once-3");
        binding3.origin = "https://third.example.com".to_owned();
        let grant_key_3 = OperationKey::new("opk-once-grant-00000003").expect("op key");
        let reused_grant_err = store
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key_3);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key,
                    &v1_grant_request(&binding3),
                    &consent_for(&owner, 1, &binding3, "appr-rollback", T0),
                    T0 + 70,
                )
            })
            .expect_err("grant reusing consumed recovery approval_id must fail");
        assert!(reused_grant_err
            .to_string()
            .contains("approval id already consumed"));

        // 6. Direct SQLite duplicate insert violates STRICT table PRIMARY KEY.
        for (kind, ident) in [("recovery", "rec-rollback"), ("approval", "appr-rollback")] {
            let dup_err = store
                .with_transaction(|tx| {
                    tx.execute(
                        "INSERT INTO domain_trust_consumed_consents \
                         (owner_id, profile_id, kind, identifier, binding_id, binding_version, \
                          consumed_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6);",
                        &[
                            SqlValue::Text(owner.user_id.clone()),
                            SqlValue::Text(owner.profile_id.clone()),
                            SqlValue::Text(kind.to_owned()),
                            SqlValue::Text(ident.to_owned()),
                            SqlValue::Text("bind-once-1".to_owned()),
                            SqlValue::Integer(to_i64(now).expect("now i64")),
                        ],
                    )?;
                    Ok(())
                })
                .expect_err("PRIMARY KEY must reject duplicate consumed identifier");
            assert!(matches!(
                dup_err,
                StorageError::Database {
                    message: "constraint violation",
                    ..
                }
            ));
        }

        // 7. Consumption persists across DB close/reopen; fresh ids still succeed.
        store.close().expect("close before restart");
        let mut reopened = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        assert_eq!(consumed_consent_count(&mut reopened), 2);
        let replay_rec_after = adapter_result(
            &mut reopened,
            &ctx,
            &owner,
            &pid,
            &key,
            &valid_req1,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-rollback",
                    "appr-after-restart",
                    T0 + 70,
                ),
                recovery_id: "rec-rollback".to_owned(),
            },
        )
        .expect_err("recovery_id replay after restart must fail");
        assert!(replay_rec_after
            .to_string()
            .contains("recovery id already consumed"));
        let replay_appr_after = adapter_result(
            &mut reopened,
            &ctx,
            &owner,
            &pid,
            &key,
            &valid_req1,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-after-restart",
                    "appr-rollback",
                    T0 + 70,
                ),
                recovery_id: "rec-after-restart".to_owned(),
            },
        )
        .expect_err("approval_id replay after restart must fail");
        assert!(replay_appr_after
            .to_string()
            .contains("approval id already consumed"));
        adapter_result(
            &mut reopened,
            &ctx,
            &owner,
            &pid,
            &key,
            &valid_req1,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &owner,
                    2,
                    &binding1_v2,
                    "rec-reject-ok",
                    "appr-reject-ok",
                    T0 + 70,
                ),
                recovery_id: "rec-reject-ok".to_owned(),
            },
        )
        .expect("fresh unused ids succeed after restart");
        assert_eq!(consumed_consent_count(&mut reopened), 4);
        reopened.close().expect("close reopened");

        // 8. Different (owner_id, profile_id) namespace is isolated.
        let other_pid = ProfileId::new("prof-trust-consent-other").expect("other profile id");
        let other_owner = owner_context(other_pid.as_str());
        let other_ctx = trusted_ctx(&other_pid);
        let other_key = resolve_key(&other_pid, Some(HMAC_KEY_SEED)).expect("resolve other key");
        let (_other_db, mut other_store) =
            create_stage2_profile(&tmp, "other.db", &other_pid, AtomicLimits::default());
        let other_binding = sample_binding("bind-once-1");
        let other_grant_key = OperationKey::new("opk-once-other-grant-01").expect("op key");
        other_store
            .with_transaction(|tx| {
                let envelope = command_env(&other_ctx, &other_owner, &other_pid, &other_grant_key);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &other_key,
                    &v1_grant_request(&other_binding),
                    &consent_for(&other_owner, 1, &other_binding, "appr-other-init", T0),
                    T0,
                )
            })
            .expect("grant on other profile");
        adapter_result(
            &mut other_store,
            &other_ctx,
            &other_owner,
            &other_pid,
            &other_key,
            &access_request("bind-once-1", 1, sample_dispatch(&other_binding), now),
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &other_owner,
                    1,
                    &other_binding,
                    "rec-rollback",
                    "appr-rollback",
                    T0 + 50,
                ),
                recovery_id: "rec-rollback".to_owned(),
            },
        )
        .expect("same identifier strings on another profile are isolated");
        assert_eq!(consumed_consent_count(&mut other_store), 2);
        other_store.close().expect("close other store");

        // 9. Additive upgrade from legacy 2-table schema preserves existing bindings.
        let legacy_pid = ProfileId::new("prof-trust-legacy-mig").expect("legacy profile id");
        let legacy_owner = owner_context(legacy_pid.as_str());
        let legacy_ctx = trusted_ctx(&legacy_pid);
        let legacy_key = resolve_key(&legacy_pid, Some(HMAC_KEY_SEED)).expect("resolve key");
        let legacy_db = tmp.join("legacy-two-tables.db");
        let mut legacy_store = open_profile(
            &legacy_db,
            &legacy_pid,
            SQLCIPHER_KEY_BYTE,
            OpenMode::CreateNew,
        );
        migrate_atomic(&mut legacy_store, AtomicLimits::default()).expect("migrate atomic");
        legacy_store
            .with_transaction(|tx| {
                tx.execute(MIGRATION_SQL, &[])?;
                tx.execute(JOURNAL_MIGRATION_SQL, &[])?;
                for method in [
                    TRUST_METHOD_GRANT,
                    TRUST_METHOD_REVOKE,
                    TRUST_METHOD_LIST,
                    TRUST_METHOD_USE,
                ] {
                    set_authority_tx(tx, "owner-local", &legacy_pid, method, 1, false)?;
                }
                let rec = StoredDomainTrustBinding {
                    owner_id: legacy_owner.user_id.clone(),
                    profile_id: legacy_owner.profile_id.clone(),
                    version: 1,
                    row_sequence: 1,
                    approval_id: "appr-pre-upgrade".to_owned(),
                    binding: sample_binding("bind-legacy-mig"),
                    revoked_at_ms: None,
                };
                insert_binding_row(tx, &legacy_key, &rec)?;
                Ok(())
            })
            .expect("create legacy 2-table db");
        let upgraded_binding = sample_binding("bind-legacy-mig");
        let upgraded_req = access_request(
            "bind-legacy-mig",
            1,
            sample_dispatch(&upgraded_binding),
            now,
        );
        adapter_result(
            &mut legacy_store,
            &legacy_ctx,
            &legacy_owner,
            &legacy_pid,
            &legacy_key,
            &upgraded_req,
            TrustFreshness::NewConsent {
                consent: recovery_consent_for(
                    &legacy_owner,
                    1,
                    &upgraded_binding,
                    "rec-after-upgrade",
                    "appr-after-upgrade",
                    T0 + 50,
                ),
                recovery_id: "rec-after-upgrade".to_owned(),
            },
        )
        .expect("upgrade migrates consumed table and accepts fresh consent");
        assert_eq!(consumed_consent_count(&mut legacy_store), 2);
        legacy_store.close().expect("close legacy store");
    }

    #[test]
    fn stage2_revoke_failure_before_and_after_commit_preserves_consistency() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-revoke-fail");
        let pid = ProfileId::new("prof-trust-rev-fail").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let binding = sample_binding("bind-rev-fail");
        let (db_path, store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let writer: ProfileWriter<TrustWriterCommand, DomainTrustCommandOutcome> =
            ProfileWriter::spawn(
                store,
                TrustWriterHandler { key },
                AdmissionGate::new(),
                WriterConfig::default(),
            )
            .expect("spawn profile writer");

        let grant_key = OperationKey::new("opk-rev-fail-grant-0001").expect("op key");
        let granted = submit_trust_writer_command(
            &writer,
            &pid,
            &grant_key,
            TrustWriterCommand::Grant {
                ctx: ctx.clone(),
                owner: owner.clone(),
                profile_id: pid.clone(),
                operation_key: grant_key.clone(),
                params_schema_version: 1,
                request: Box::new(v1_grant_request(&binding)),
                consent: Box::new(consent_for(&owner, 1, &binding, "appr-rev-fail", T0)),
                now_ms: T0,
                fail_after_mutation: false,
            },
        );
        assert!(matches!(granted, SubmitOutcome::Committed { .. }));

        // Failure strictly before COMMIT rolls back revoke and keeps v1 active and consistent.
        let revoke_key = OperationKey::new("opk-rev-fail-revoke-001").expect("op key");
        let pre_commit_fail = submit_trust_writer_command(
            &writer,
            &pid,
            &revoke_key,
            TrustWriterCommand::Revoke {
                ctx: ctx.clone(),
                owner: owner.clone(),
                profile_id: pid.clone(),
                operation_key: revoke_key.clone(),
                params_schema_version: 1,
                binding_id: "bind-rev-fail".to_owned(),
                expected_version: 1,
                now_ms: T0 + 1_000,
                fail_after_mutation: true,
            },
        );
        assert!(matches!(
            pre_commit_fail,
            SubmitOutcome::RolledBackBeforeCommit { .. }
        ));
        writer
            .shutdown_drain()
            .expect("shutdown after pre-commit fail");

        let mut check_store =
            open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let key_check = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key");
        let counts_pre = stage2_counts(&mut check_store);
        assert_eq!(
            (
                counts_pre.bindings,
                counts_pre.journal,
                counts_pre.receipts,
                counts_pre.outbox
            ),
            (1, 1, 1, 1)
        );
        let row_pre = check_store
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                get_domain_binding(tx, &access, &key_check, "bind-rev-fail")
            })
            .expect("get v1 after rolled-back revoke");
        assert_eq!(row_pre.version, 1);
        assert!(!row_pre.binding.revoked);
        adapter_result(
            &mut check_store,
            &ctx,
            &owner,
            &pid,
            &key_check,
            &access_request("bind-rev-fail", 1, sample_dispatch(&binding), T0 + 500),
            independent(&row_pre),
        )
        .expect("v1 remains valid after pre-COMMIT revoke rollback");
        check_store.close().expect("close check store");

        // Re-open writer, commit revoke, then simulate caller-side failure strictly after COMMIT.
        let store2 = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let key2 = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key");
        let writer2: ProfileWriter<TrustWriterCommand, DomainTrustCommandOutcome> =
            ProfileWriter::spawn(
                store2,
                TrustWriterHandler { key: key2 },
                AdmissionGate::new(),
                WriterConfig::default(),
            )
            .expect("respawn profile writer");
        let post_commit_sim: Result<DomainTrustCommandOutcome, StorageError> =
            match submit_trust_writer_command(
                &writer2,
                &pid,
                &revoke_key,
                TrustWriterCommand::Revoke {
                    ctx: ctx.clone(),
                    owner: owner.clone(),
                    profile_id: pid.clone(),
                    operation_key: revoke_key.clone(),
                    params_schema_version: 1,
                    binding_id: "bind-rev-fail".to_owned(),
                    expected_version: 1,
                    now_ms: T0 + 1_000,
                    fail_after_mutation: false,
                },
            ) {
                SubmitOutcome::Committed { value, .. } => {
                    assert_eq!(
                        (value.action, value.version, value.replayed),
                        (DomainTrustCommandAction::Revoke, 2, false)
                    );
                    Err(trust_err("simulated transport failure after commit"))
                }
                other => panic!("expected committed revoke before post-commit fail, got {other:?}"),
            };
        assert!(post_commit_sim.is_err());
        writer2
            .shutdown_drain()
            .expect("shutdown after post-commit fail");

        let mut reopened = open_profile(&db_path, &pid, SQLCIPHER_KEY_BYTE, OpenMode::OpenExisting);
        let key_after = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key");
        let counts_post = stage2_counts(&mut reopened);
        assert_eq!(
            (
                counts_post.bindings,
                counts_post.journal,
                counts_post.receipts,
                counts_post.outbox
            ),
            (1, 2, 2, 2)
        );
        let row_post = reopened
            .with_transaction(|tx| {
                let access = access_ctx(&ctx, &owner, &pid);
                get_domain_binding(tx, &access, &key_after, "bind-rev-fail")
            })
            .expect("get revoked v2 after post-COMMIT failure");
        assert_eq!(row_post.version, 2);
        assert!(row_post.binding.revoked);
        assert!(adapter_result(
            &mut reopened,
            &ctx,
            &owner,
            &pid,
            &key_after,
            &access_request("bind-rev-fail", 1, sample_dispatch(&binding), T0 + 2_000),
            independent(&row_pre),
        )
        .is_err());
        assert!(adapter_result(
            &mut reopened,
            &ctx,
            &owner,
            &pid,
            &key_after,
            &access_request("bind-rev-fail", 2, sample_dispatch(&binding), T0 + 2_000),
            independent(&row_post),
        )
        .is_err());

        let revoke_replay = reopened
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &revoke_key);
                revoke_domain_binding(tx, &envelope, &key_after, "bind-rev-fail", 1, T0 + 3_000)
            })
            .expect("replay committed revoke returns historical status");
        assert_eq!(
            (
                revoke_replay.action,
                revoke_replay.version,
                revoke_replay.replayed
            ),
            (DomainTrustCommandAction::Revoke, 2, true)
        );
        let grant_replay = reopened
            .with_transaction(|tx| {
                let envelope = command_env(&ctx, &owner, &pid, &grant_key);
                grant_domain_binding(
                    tx,
                    &envelope,
                    &key_after,
                    &v1_grant_request(&binding),
                    &consent_for(&owner, 1, &binding, "appr-rev-fail", T0),
                    T0 + 3_500,
                )
            })
            .expect("late grant replay stays historical without reviving rights");
        assert_eq!(
            (
                grant_replay.action,
                grant_replay.version,
                grant_replay.replayed
            ),
            (DomainTrustCommandAction::Grant, 1, true)
        );
        assert_eq!(stage2_counts(&mut reopened), counts_post);
        reopened.close().expect("close reopened");
    }

    #[test]
    fn stage2_empty_methods_and_paths_fail_closed_without_consuming_consent() {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDir::new("stage2-empty");
        let pid = ProfileId::new("prof-trust-empty").expect("profile id");
        let owner = owner_context(pid.as_str());
        let ctx = trusted_ctx(&pid);
        let key = resolve_key(&pid, Some(HMAC_KEY_SEED)).expect("resolve key before tx");
        let (_db_path, mut store) =
            create_stage2_profile(&tmp, "profile.db", &pid, AtomicLimits::default());
        let base = sample_binding("bind-empty");

        let mut empty_methods = base.clone();
        empty_methods.binding_id = "grant-no-methods".to_owned();
        empty_methods.allowed_methods.clear();
        let mut empty_paths = base.clone();
        empty_paths.binding_id = "grant-no-paths".to_owned();
        empty_paths.path_prefixes.clear();

        for (op_name, bad_binding) in [
            ("opk-empty-methods-00001", &empty_methods),
            ("opk-empty-paths-0000001", &empty_paths),
        ] {
            let op_key = OperationKey::new(op_name).expect("op key");
            let err = store
                .with_transaction(|tx| {
                    let envelope = command_env(&ctx, &owner, &pid, &op_key);
                    grant_domain_binding(
                        tx,
                        &envelope,
                        &key,
                        &v1_grant_request(bad_binding),
                        &consent_for(&owner, 1, bad_binding, "appr-empty", T0),
                        T0,
                    )
                })
                .expect_err("stage-2 grant must reject empty methods or paths");
            assert!(matches!(err, StorageError::TransactionFailed(_)));
        }
        let empty_counts = stage2_counts(&mut store);
        assert_eq!(
            (
                empty_counts.bindings,
                empty_counts.journal,
                empty_counts.receipts,
                empty_counts.outbox
            ),
            (0, 0, 0, 0)
        );

        let legacy_no_methods = StoredDomainTrustBinding {
            owner_id: owner.user_id.clone(),
            profile_id: owner.profile_id.clone(),
            version: 1,
            row_sequence: 1,
            approval_id: "appr-legacy-methods".to_owned(),
            binding: {
                let mut b = base.clone();
                b.binding_id = "legacy-no-methods".to_owned();
                b.allowed_methods.clear();
                b
            },
            revoked_at_ms: None,
        };
        let legacy_no_paths = StoredDomainTrustBinding {
            owner_id: owner.user_id.clone(),
            profile_id: owner.profile_id.clone(),
            version: 1,
            row_sequence: 2,
            approval_id: "appr-legacy-paths".to_owned(),
            binding: {
                let mut b = base.clone();
                b.binding_id = "legacy-no-paths".to_owned();
                b.path_prefixes.clear();
                b
            },
            revoked_at_ms: None,
        };
        store
            .with_transaction(|tx| {
                insert_binding_row(tx, &key, &legacy_no_methods)?;
                insert_binding_row(tx, &key, &legacy_no_paths)?;
                Ok(())
            })
            .expect("insert hmac-valid legacy rows");

        let now = T0 + 100;
        for (record, rec_id, appr_id, expected_substr) in [
            (
                &legacy_no_methods,
                "rec-empty-methods",
                "appr-empty-methods",
                "method denied",
            ),
            (
                &legacy_no_paths,
                "rec-empty-paths",
                "appr-empty-paths",
                "path denied",
            ),
        ] {
            let loaded = store
                .with_transaction(|tx| {
                    let access = access_ctx(&ctx, &owner, &pid);
                    get_domain_binding(tx, &access, &key, &record.binding.binding_id)
                })
                .expect("legacy row remains readable as data");
            assert_eq!(loaded.binding.binding_id, record.binding.binding_id);

            let req = access_request(&record.binding.binding_id, 1, sample_dispatch(&base), now);
            let ind_err = adapter_result(
                &mut store,
                &ctx,
                &owner,
                &pid,
                &key,
                &req,
                independent(record),
            )
            .expect_err("empty list must never allow wildcard with Independent");
            assert!(
                ind_err.to_string().contains(expected_substr),
                "unexpected independent error: {ind_err}"
            );

            let new_consent_err = adapter_result(
                &mut store,
                &ctx,
                &owner,
                &pid,
                &key,
                &req,
                TrustFreshness::NewConsent {
                    consent: recovery_consent_for(
                        &owner,
                        1,
                        &record.binding,
                        rec_id,
                        appr_id,
                        T0 + 50,
                    ),
                    recovery_id: rec_id.to_owned(),
                },
            )
            .expect_err("empty list must never allow wildcard with NewConsent");
            assert!(
                new_consent_err.to_string().contains(expected_substr),
                "unexpected new-consent error: {new_consent_err}"
            );
        }
        assert_eq!(consumed_consent_count(&mut store), 0);
        store.close().expect("close");
    }
}
