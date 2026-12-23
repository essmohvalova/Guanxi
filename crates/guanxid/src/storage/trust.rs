//! Versioned HMAC-protected `domain_trust_bindings` store for `DestinationTrustStore` (`#103`).
//!
//! # Scope of stage 1
//! - Domain actions operate strictly on a caller-owned [`StorageTx`] and return existing
//!   [`StorageError`] values. There is no second writer, no internal `COMMIT`, no receipt,
//!   journal, or outbox: shared atomic profile operations and late replay live in `#102`.
//! - [`migrate_domain_trust_bindings`] creates only `domain_trust_bindings` with
//!   `CREATE TABLE IF NOT EXISTS` inside the passed transaction; `_guanxi_storage_meta` and the
//!   `#79` schema are untouched.
//! - Every row is authenticated with HMAC-SHA256 using a separate host key resolved outside the
//!   write transaction by a [`DestinationTrustHmacKeyResolver`] (never the SQLCipher key).
//!   Verification uses `hmac::Mac::verify_slice`.
//! - [`authorize_destination_trust`] is a storage/authorization pre-check, not the final `#33`
//!   send admission: transactional budget reservation and last-point cancel/revoke race remain
//!   in `#33`/`#104`.
//! - Restored database copies keep a valid HMAC; issuance therefore also requires per-binding
//!   freshness evidence from an independent source outside this DB copy, or an L4 recovery
//!   confirmation bound to that specific recovery attempt ([`TrustFreshness`]).

use std::fmt;

use guanxi_contract::is_clean_identifier;
use guanxi_contract::is_js_safe_u64;
use guanxi_contract::is_lower_sha256_hex;
use guanxi_contract::policy::{BudgetEnvelope, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::authorization::{
    constant_time_eq, is_canonical_rfc3986_path, to_lower_hex, verify_domain_dispatch,
    DomainBindingRecord, DomainDenyCode, DomainDispatchFacts, OwnerContext,
};

use super::{ProfileId, SqlRow, SqlValue, StorageError, StorageTx};

type HmacSha256 = Hmac<Sha256>;

const REDACTED: &str = "[REDACTED]";
const PEER_SCOPE_OWNER_LOCAL_ONLY: &str = "owner_local_only";
const HMAC_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.row.v1";
const CONSENT_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.consent.v1";
const RECOVERY_CONSENT_DOMAIN: &[u8] = b"guanxi.domain_trust_bindings.recovery_consent.v1";
const HMAC_FAILURE_DETAIL: &str = "domain trust binding hmac verification failed";
const ROW_MALFORMED_DETAIL: &str = "domain trust binding row is malformed";
const MAX_LISTED_BINDINGS: usize = 1024;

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

    #[cfg(test)]
    fn synthetic_for_test(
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
    fn synthetic_recovery_for_test(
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

/// Creates `domain_trust_bindings` inside the caller-owned transaction (`IF NOT EXISTS` only).
pub fn migrate_domain_trust_bindings(tx: &mut StorageTx<'_>) -> Result<(), StorageError> {
    tx.execute(MIGRATION_SQL, &[])?;
    Ok(())
}

/// Grants a new binding or extends an existing active one with exact version CAS and L4 consent.
pub fn grant_domain_trust_binding(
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
    let binding_id = request.binding.binding_id.as_str();
    let existing = fetch_existing_binding(tx, &verified, binding_id, key)?;
    match &existing {
        Some(current) => {
            if current.binding.revoked {
                return Err(trust_err("domain trust binding is revoked"));
            }
            if request.expected_version != current.version {
                return Err(trust_err("domain trust binding version conflict"));
            }
        }
        None => {
            if request.expected_version != 0 {
                return Err(trust_err("domain trust binding not found"));
            }
        }
    }
    let row_sequence = next_row_sequence(tx, verified.profile_id)?;
    let record = StoredDomainTrustBinding {
        owner_id: verified.owner_id.to_owned(),
        profile_id: verified.profile_id.to_owned(),
        version: request.new_version,
        row_sequence,
        approval_id: consent.approval_id.clone(),
        binding: request.binding.clone(),
        revoked_at_ms: None,
    };
    if existing.is_some() {
        update_binding_row(tx, key, &record, request.expected_version)?;
    } else {
        insert_binding_row(tx, key, &record)?;
    }
    Ok(record)
}

/// Irreversibly revokes a binding at its exact current version.
///
/// A backwards local wall clock never blocks revocation. The terminal tombstone records
/// `max(now_ms, verified_at_ms)` so rereading always satisfies the stored invariant and a
/// later replay of an old grant cannot resurrect the binding.
pub fn revoke_domain_trust_binding(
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
    if !is_clean_identifier(binding_id, 256) {
        return Err(trust_err("invalid domain trust binding identifier"));
    }
    if !is_js_safe_u64(expected_version) || expected_version == 0 {
        return Err(trust_err("invalid domain trust binding version"));
    }
    if !is_js_safe_u64(now_ms) || now_ms == 0 {
        return Err(trust_err("invalid trust timestamp"));
    }
    migrate_domain_trust_bindings(tx)?;
    let Some(mut current) = fetch_existing_binding(tx, &verified, binding_id, key)? else {
        return Err(trust_err("domain trust binding not found"));
    };
    if current.version != expected_version {
        return Err(trust_err("domain trust binding version conflict"));
    }
    if current.binding.revoked {
        return Ok(current);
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
    update_binding_row(tx, key, &current, old_version)?;
    Ok(current)
}

/// Lists owner/profile bindings (including revoked status) after HMAC verification.
///
/// Guest peers are denied before any metadata or binding read.
pub fn list_domain_trust_bindings(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
) -> Result<Vec<StoredDomainTrustBinding>, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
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

/// Returns one owner/profile binding after HMAC verification; guest/absent errors are hidden.
pub fn get_domain_trust_binding(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
    binding_id: &str,
) -> Result<StoredDomainTrustBinding, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    if !is_clean_identifier(binding_id, 256) {
        return Err(trust_err("invalid domain trust binding identifier"));
    }
    fetch_existing_binding(tx, &verified, binding_id, key)?
        .ok_or_else(|| trust_err("domain trust binding not found"))
}

/// Verifies integrity, freshness, version CAS, and full binding constraints before issuance.
///
/// This is a local pre-check only; transactional budget reservation, cancel/revoke race at the
/// last send point, and delivery remain in `#33`/`#104`.
pub fn authorize_destination_trust(
    tx: &mut StorageTx<'_>,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    key: &DestinationTrustHmacKey,
    request: &DestinationTrustAccessRequest,
    freshness: TrustFreshness,
) -> Result<TrustAuthorizationDecision, StorageError> {
    let verified = verify_local_owner(owner, profile_id)?;
    verify_profile_binding(tx, profile_id)?;
    if !is_clean_identifier(&request.binding_id, 256) {
        return Err(trust_err("invalid domain trust binding identifier"));
    }
    if !is_js_safe_u64(request.expected_version) || request.expected_version == 0 {
        return Err(trust_err("invalid domain trust binding version"));
    }
    if !is_js_safe_u64(request.now_ms) || request.now_ms == 0 {
        return Err(trust_err("invalid trust timestamp"));
    }
    let Some(record) = fetch_existing_binding(tx, &verified, &request.binding_id, key)? else {
        return Err(trust_err("domain trust binding not found"));
    };
    match freshness {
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
        }
    }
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
    Ok(TrustAuthorizationDecision {
        binding_id: record.binding.binding_id,
        version: record.version,
        row_sequence: record.row_sequence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::storage::{
        init_zeroizing_allocator, OpenMode, ProfileResolver, ProfileStorage, ResolvedProfile,
        StorageConfig, StorageKey,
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
}
