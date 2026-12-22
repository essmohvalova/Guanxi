//! 3-Mode Vault Broker, cross-OS IPC peer identity, `SecUI` approval, Tier-0 DLP/TOFU seam,
//! and deterministic `BANK_CARD_DENY` detection (`ADR-0002`, `ADR-0004`).

mod bank_card;
mod idna_tables;
mod idna_tables_data;
mod origin;

pub use bank_card::{contains_bank_card_input, is_sensitive_card_field};
pub use origin::is_canonical_https_origin;

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::policy::{is_safe_posix_path, BudgetEnvelope, TrustLevel};
use crate::{is_clean_identifier, is_js_safe_u64, is_lower_sha256_hex, MAX_SAFE_JS_INT};

/// Maximum allowed byte length of a serialized `VaultRef` URI.
pub const MAX_VAULT_REF_LEN: usize = 256;

/// Returns `true` for all Unicode 16.0 format (`Cf`) code points plus invisible filler,
/// blank, zero-width, and variation-selector code points excluded from IDNA labels,
/// `BANK_CARD_DENY` boundaries, and sensitive field-name tokenization.
#[inline]
pub(super) fn is_invisible_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}' // SOFT HYPHEN (Cf)
            | '\u{034F}' // COMBINING GRAPHEME JOINER (Mn)
            | '\u{0600}'..='\u{0605}' // Arabic format controls (Cf)
            | '\u{061C}' // ARABIC LETTER MARK (Cf)
            | '\u{06DD}' // ARABIC END OF AYAH (Cf)
            | '\u{070F}' // SYRIAC ABBREVIATION MARK (Cf)
            | '\u{0890}'..='\u{0891}' // Arabic format controls (Cf)
            | '\u{08E2}' // ARABIC DISPUTED END OF AYAH (Cf)
            | '\u{115F}'..='\u{1160}' // Hangul fillers (Lo)
            | '\u{17B4}'..='\u{17B5}' // Khmer inherent vowels (Mn)
            | '\u{180E}' // MONGOLIAN VOWEL SEPARATOR (Cf)
            | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM (Cf)
            | '\u{202A}'..='\u{202E}' // Bidi embedding/override (Cf)
            | '\u{2060}'..='\u{2064}' // WJ + invisible math operators (Cf)
            | '\u{2066}'..='\u{206F}' // Bidi isolates + deprecated format chars (Cf)
            | '\u{2800}' // BRAILLE PATTERN BLANK (So)
            | '\u{3164}' // HANGUL FILLER (Lo)
            | '\u{FE00}'..='\u{FE0F}' // Variation Selectors (Mn)
            | '\u{FEFF}' // BOM / ZWNBSP (Cf)
            | '\u{FFA0}' // HALFWIDTH HANGUL FILLER (Lo)
            | '\u{FFF9}'..='\u{FFFB}' // Interlinear annotation anchors (Cf)
            | '\u{110BD}' // Kaithi number sign (Cf)
            | '\u{110CD}' // Kaithi number sign above (Cf)
            | '\u{13430}'..='\u{1343F}' // Egyptian hieroglyph format controls (Cf)
            | '\u{1BCA0}'..='\u{1BCA3}' // Shorthand format controls (Cf)
            | '\u{1D159}' // MUSICAL SYMBOL NULL NOTEHEAD (So)
            | '\u{1D173}'..='\u{1D17A}' // Musical symbol format controls (Cf)
            | '\u{E0000}'..='\u{E007F}' // Tag block (covers all Tag Cf code points)
            | '\u{E0100}'..='\u{E01EF}' // Variation Selectors Supplement (Mn)
    )
}

/// Linear, lookaround-free JSON Schema regex matching `vault://<seg>(/<seg>)*` where each segment
/// uses `[A-Za-z0-9._-]+` and is neither `"."` nor `".."`.
const VAULT_REF_SCHEMA_PATTERN: &str = r"^vault://(([A-Za-z0-9_-]|\.[A-Za-z0-9_-]|\.\.[A-Za-z0-9._-])[A-Za-z0-9._-]*)(/(([A-Za-z0-9_-]|\.[A-Za-z0-9_-]|\.\.[A-Za-z0-9._-])[A-Za-z0-9._-]*))*$";

/// Error returned when parsing or deserializing an invalid `VaultRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRefError {
    message: String,
}

impl VaultRefError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for VaultRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VaultRefError {}

/// Opaque `vault://<seg>(/<seg>)*` URI reference safe for prompts, logs, and UI display.
///
/// Validated automatically on `serde` deserialization via `try_from = "String"`,
/// so raw JSON cannot bypass grammar or path-traversal checks.
///
/// ```
/// use guanxi_contract::vault_ipc::VaultRef;
///
/// let valid = VaultRef::parse("vault://github/pat_main").expect("valid vault ref");
/// assert_eq!(valid.as_str(), "vault://github/pat_main");
/// assert!(serde_json::from_str::<VaultRef>(r#""vault://../../etc/passwd""#).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VaultRef(String);

impl VaultRef {
    /// Parses and validates a `vault://<seg>(/<seg>)*` URI.
    ///
    /// Rules:
    /// - starts with `"vault://"`;
    /// - total length `<= 256` bytes;
    /// - non-empty path without leading/trailing `/` or empty segments (`//`);
    /// - each segment matches `[a-zA-Z0-9._-]+` and is neither `"."` nor `".."`.
    pub fn parse(raw: &str) -> Result<Self, VaultRefError> {
        let rest = raw
            .strip_prefix("vault://")
            .ok_or_else(|| VaultRefError::new("invalid vault_ref: must start with \"vault://\""))?;
        if raw.len() > MAX_VAULT_REF_LEN {
            return Err(VaultRefError::new(format!(
                "invalid vault_ref: length {} exceeds maximum {MAX_VAULT_REF_LEN}",
                raw.len()
            )));
        }
        if rest.is_empty() || rest.starts_with('/') || rest.ends_with('/') {
            return Err(VaultRefError::new(
                "invalid vault_ref: empty path or leading/trailing slash",
            ));
        }
        for seg in rest.split('/') {
            if seg.is_empty() {
                return Err(VaultRefError::new("invalid vault_ref: empty segment"));
            }
            if seg == "." || seg == ".." {
                return Err(VaultRefError::new(
                    "invalid vault_ref: dot-segment traversal is forbidden",
                ));
            }
            if !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(VaultRefError::new(
                    "invalid vault_ref: segment contains disallowed characters",
                ));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated `vault://...` URI slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for VaultRef {
    type Error = VaultRefError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl TryFrom<&str> for VaultRef {
    type Error = VaultRefError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<VaultRef> for String {
    fn from(value: VaultRef) -> Self {
        value.0
    }
}

impl AsRef<str> for VaultRef {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JsonSchema for VaultRef {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("VaultRef")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::VaultRef"))
    }

    fn inline_schema() -> bool {
        false
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 9,
            "maxLength": MAX_VAULT_REF_LEN,
            "pattern": VAULT_REF_SCHEMA_PATTERN,
            "description": "Opaque vault://<seg>(/<seg>)* URI reference safe for prompts, logs, and UI display."
        })
    }
}

/// Vault secret injection mode (Mode A, Mode B, Mode C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultMode {
    #[serde(rename = "reverse_proxy_oauth2")]
    ReverseProxyOAuth2,
    ProtocolSidecar,
    SandboxMcpEnv,
}

/// Sensitivity class of protected secrets and personal data (ADR-0004).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DataSensitivityClass {
    SecretCredential,
    BankCard,
    GovIdDocument,
    TaxId,
    SocialInsuranceId,
    FinancialAccount,
    PersonalPii,
    #[serde(rename = "auth_otp_2fa")]
    AuthOtp2Fa,
}

/// Deterministic action emitted by the Tier-0 DLP layer (ADR-0004).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    Allow,
    AllowBlindInject,
    Redact,
    RequireApproval,
    Deny,
}

/// Auditable verdict produced by Tier-0 DLP inspection (zero raw secret fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DlpVerdict {
    pub action: DlpAction,
    #[serde(default)]
    pub matched_classes: Vec<DataSensitivityClass>,
    pub rule_id: String,
    pub reason_code: String,
    #[serde(default)]
    pub redacted_evidence_hash: Option<String>,
}

/// Trust isolation scope for Human TOFU bindings (Chaos C6: guest peers never inherit host TOFU).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PeerTrustScope {
    #[default]
    OwnerLocalOnly,
}

/// Request to resolve an opaque VaultRef into an egress-bound handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultResolveRequest {
    pub vault_ref: VaultRef,
    pub requested_mode: VaultMode,
    #[serde(default)]
    pub target_host: Option<String>,
    #[serde(default)]
    pub target_origin: Option<String>,
    #[serde(default)]
    pub sensitivity_class: Option<DataSensitivityClass>,
}

/// Resolved opaque vault handle (zero raw secret fields in wire payloads and Debug output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultResolveResult {
    pub handle_id: String,
    pub vault_ref: VaultRef,
    pub mode: VaultMode,
    #[serde(default)]
    pub egress_allowlist: Vec<String>,
    pub redacted_hint: String,
}

/// Validation error returned by `DomainTrustBinding::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainTrustBindingError {
    InvalidIdentifier(&'static str),
    NonCanonicalOrigin,
    EmptyAllowedClasses,
    DuplicateAllowedClass,
    InvalidAllowedMethod,
    InvalidPathPrefix,
    InvalidPolicySha256,
    UnsafeJsInteger(&'static str),
    InvalidExpiryOrder,
    BankCardRequiresBudgetAndExpiry,
}

impl fmt::Display for DomainTrustBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(field) => {
                write!(
                    f,
                    "invalid domain trust binding field {field}: must be non-empty, trimmed, and free of control characters"
                )
            }
            Self::NonCanonicalOrigin => {
                f.write_str("domain trust binding origin must be a canonical https:// origin")
            }
            Self::EmptyAllowedClasses => {
                f.write_str("domain trust binding must specify at least one allowed_classes entry")
            }
            Self::DuplicateAllowedClass => {
                f.write_str("domain trust binding allowed_classes must not contain duplicates")
            }
            Self::InvalidAllowedMethod => f.write_str(
                "domain trust binding allowed_methods entries must be non-empty uppercase ASCII HTTP methods",
            ),
            Self::InvalidPathPrefix => f.write_str(
                "domain trust binding path_prefixes entries must be safe POSIX paths without query, fragment, whitespace, or control chars",
            ),
            Self::InvalidPolicySha256 => f.write_str(
                "domain trust binding policy_sha256 must be 64 lowercase ASCII hex characters",
            ),
            Self::UnsafeJsInteger(field) => {
                write!(
                    f,
                    "domain trust binding field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
                )
            }
            Self::InvalidExpiryOrder => f.write_str(
                "domain trust binding expires_at_ms must be strictly greater than verified_at_ms",
            ),
            Self::BankCardRequiresBudgetAndExpiry => f.write_str(
                "domain trust binding allowing bank_card requires both max_budget and expires_at_ms",
            ),
        }
    }
}

impl std::error::Error for DomainTrustBindingError {}

/// Human-approved TOFU destination binding stored in Tier-0 DestinationTrustStore (ADR-0004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DomainTrustBinding {
    pub binding_id: String,
    pub origin: String,
    #[serde(default)]
    pub peer_scope: PeerTrustScope,
    #[serde(default)]
    pub allowed_classes: Vec<DataSensitivityClass>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub max_budget: Option<BudgetEnvelope>,
    pub approved_by: String,
    pub verified_at_ms: u64,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub policy_sha256: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

impl DomainTrustBinding {
    /// Validates structural, origin, method, path prefix, digest, duplicate-class, numeric
    /// JS-safety, TTL, and `BankCard` invariants.
    ///
    /// Empty `allowed_methods`, empty `path_prefixes`, and bare `"/"` remain valid for `N-1`
    /// compatibility (`v0_9_n_minus_1_compat.json`).
    pub fn validate(&self) -> Result<(), DomainTrustBindingError> {
        if !is_clean_identifier(&self.binding_id, 256) {
            return Err(DomainTrustBindingError::InvalidIdentifier("binding_id"));
        }
        if !is_clean_identifier(&self.approved_by, 256) {
            return Err(DomainTrustBindingError::InvalidIdentifier("approved_by"));
        }
        if !is_canonical_https_origin(&self.origin) {
            return Err(DomainTrustBindingError::NonCanonicalOrigin);
        }
        if self.allowed_classes.is_empty() {
            return Err(DomainTrustBindingError::EmptyAllowedClasses);
        }
        for (idx, cls) in self.allowed_classes.iter().enumerate() {
            if self.allowed_classes[idx + 1..].contains(cls) {
                return Err(DomainTrustBindingError::DuplicateAllowedClass);
            }
        }
        for method in &self.allowed_methods {
            if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(DomainTrustBindingError::InvalidAllowedMethod);
            }
        }
        for prefix in &self.path_prefixes {
            if !is_safe_posix_path(prefix)
                || prefix
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
            {
                return Err(DomainTrustBindingError::InvalidPathPrefix);
            }
        }
        if let Some(ref sha) = self.policy_sha256 {
            if !is_lower_sha256_hex(sha) {
                return Err(DomainTrustBindingError::InvalidPolicySha256);
            }
        }
        if !is_js_safe_u64(self.verified_at_ms) {
            return Err(DomainTrustBindingError::UnsafeJsInteger("verified_at_ms"));
        }
        if let Some(exp) = self.expires_at_ms {
            if !is_js_safe_u64(exp) {
                return Err(DomainTrustBindingError::UnsafeJsInteger("expires_at_ms"));
            }
            if exp <= self.verified_at_ms {
                return Err(DomainTrustBindingError::InvalidExpiryOrder);
            }
        }
        if let Some(ref budget) = self.max_budget {
            if !budget.is_js_safe() {
                return Err(DomainTrustBindingError::UnsafeJsInteger("max_budget"));
            }
        }
        if self
            .allowed_classes
            .contains(&DataSensitivityClass::BankCard)
            && (self.max_budget.is_none() || self.expires_at_ms.is_none())
        {
            return Err(DomainTrustBindingError::BankCardRequiresBudgetAndExpiry);
        }
        Ok(())
    }

    /// **Preliminary** origin, sensitivity class, revocation, and TTL pre-filter.
    ///
    /// # Security Notice
    /// This method is **NOT sufficient for final authorization**. Tier-0 enforcement in
    /// `crates/guanxid` (`#32`) **MUST** additionally verify `allowed_methods`, `path_prefixes`,
    /// `max_budget`, and `peer_scope` (e.g., rejecting guest peers under `OwnerLocalOnly`)
    /// before releasing or blind-injecting any protected data.
    pub fn matches_origin_and_class(
        &self,
        origin: &str,
        class: DataSensitivityClass,
        now_ms: u64,
    ) -> bool {
        !self.revoked
            && self.validate().is_ok()
            && origin == self.origin
            && self.allowed_classes.contains(&class)
            && now_ms >= self.verified_at_ms
            && self.expires_at_ms.is_none_or(|exp| now_ms < exp)
    }
}

/// Cross-OS authenticated IPC caller identity verified by `guanxid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum IpcPeerIdentity {
    #[serde(rename = "macos_audit_token")]
    MacOsAuditToken {
        #[schemars(range(min = 0u32, max = u32::MAX))]
        pid: u32,
        #[schemars(range(min = 0u32, max = u32::MAX))]
        uid: u32,
        audit_token_sha256: String,
        code_signing_id: String,
    },
    LinuxUcred {
        #[schemars(range(min = 0u32, max = u32::MAX))]
        pid: u32,
        #[schemars(range(min = 0u32, max = u32::MAX))]
        uid: u32,
        #[schemars(range(min = 0u32, max = u32::MAX))]
        gid: u32,
    },
    WindowsPipeDacl {
        #[schemars(range(min = 0u32, max = u32::MAX))]
        pid: u32,
        sid: String,
        boot_token_sha256: String,
    },
}

/// Native SecUI biometric/PIN decision record bound to an action_sha256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecUiApproval {
    pub approval_id: String,
    pub action_sha256: String,
    pub localized_reason: String,
    pub trust_level: TrustLevel,
    pub approved: bool,
    pub decided_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn vault_ref_validates_on_parse_and_serde() {
        let ok: VaultRef = serde_json::from_str(r#""vault://openai/api_key-v1.prod""#).unwrap();
        assert_eq!(ok.as_str(), "vault://openai/api_key-v1.prod");
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#""vault://openai/api_key-v1.prod""#
        );
        // Three dots and dot-prefixed segments are valid non-traversal segments
        assert!(VaultRef::parse("vault://...").is_ok());
        assert!(VaultRef::parse("vault://.hidden/..v2").is_ok());

        let too_long = format!("vault://{}", "a".repeat(250));
        let bad_cases = [
            "",
            "http://example.com",
            "vault://",
            "vault:///",
            "vault://a/",
            "vault://a//b",
            "vault://.",
            "vault://..",
            "vault://../../etc/passwd",
            "vault://dir/./secret",
            "vault://has space",
            "vault://has?query=1",
            &too_long,
        ];
        for bad in bad_cases {
            let json = serde_json::to_string(bad).unwrap();
            assert!(
                serde_json::from_str::<VaultRef>(&json).is_err(),
                "expected serde rejection for vault_ref {bad:?}"
            );
        }
    }

    #[test]
    fn wire_names_for_vault_mode_ipc_identity_and_dlp_enums() {
        assert_eq!(
            serde_json::to_string(&VaultMode::ReverseProxyOAuth2).unwrap(),
            r#""reverse_proxy_oauth2""#
        );
        assert_eq!(
            serde_json::to_string(&VaultMode::ProtocolSidecar).unwrap(),
            r#""protocol_sidecar""#
        );
        assert_eq!(
            serde_json::to_string(&VaultMode::SandboxMcpEnv).unwrap(),
            r#""sandbox_mcp_env""#
        );
        assert_eq!(
            serde_json::to_string(&DataSensitivityClass::AuthOtp2Fa).unwrap(),
            r#""auth_otp_2fa""#
        );
        assert_eq!(
            serde_json::to_string(&DataSensitivityClass::BankCard).unwrap(),
            r#""bank_card""#
        );
        assert_eq!(
            serde_json::to_string(&DlpAction::AllowBlindInject).unwrap(),
            r#""allow_blind_inject""#
        );
        assert_eq!(
            serde_json::to_string(&PeerTrustScope::OwnerLocalOnly).unwrap(),
            r#""owner_local_only""#
        );

        let mac = IpcPeerIdentity::MacOsAuditToken {
            pid: 1234,
            uid: 501,
            audit_token_sha256: "abc123".into(),
            code_signing_id: "dev.guanxi.app".into(),
        };
        let encoded = serde_json::to_value(&mac).unwrap();
        assert_eq!(encoded["platform"], "macos_audit_token");
        let decoded: IpcPeerIdentity = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, mac);
    }

    #[test]
    fn domain_trust_binding_validate_and_matches_origin_and_class() {
        let budget = BudgetEnvelope {
            max_usd_micros: 50_000_000,
            max_tokens: 100_000,
            max_wall_time_ms: 60_000,
            max_steps: 10,
        };
        let binding = DomainTrustBinding {
            binding_id: "tofu-1".into(),
            origin: "https://shop.example.com".into(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            allowed_classes: vec![DataSensitivityClass::BankCard],
            allowed_methods: vec!["POST".into()],
            path_prefixes: vec!["/checkout".into()],
            max_budget: Some(budget),
            approved_by: "touch_id".into(),
            verified_at_ms: 1_734_400_000_000,
            expires_at_ms: Some(1_734_500_000_000),
            policy_sha256: Some(VALID_SHA256.into()),
            revoked: false,
        };
        assert!(binding.validate().is_ok());

        // N-1: empty allowed_methods, empty path_prefixes, and bare "/" remain valid
        let mut empty_lists = binding.clone();
        empty_lists.allowed_methods = vec![];
        empty_lists.path_prefixes = vec![];
        assert!(empty_lists.validate().is_ok());
        empty_lists.path_prefixes = vec!["/".into()];
        assert!(empty_lists.validate().is_ok());

        // Hardened F-13 checks
        let mut bad_id = binding.clone();
        bad_id.binding_id = "tofu\n1".into();
        assert_eq!(
            bad_id.validate(),
            Err(DomainTrustBindingError::InvalidIdentifier("binding_id"))
        );
        let mut bad_approver = binding.clone();
        bad_approver.approved_by = "touch\0id".into();
        assert_eq!(
            bad_approver.validate(),
            Err(DomainTrustBindingError::InvalidIdentifier("approved_by"))
        );
        for bad_method in ["", "post", "POST\r\nX-Inject: 1", "GET POST", "DELETE-1"] {
            let mut m = binding.clone();
            m.allowed_methods = vec![bad_method.into()];
            assert_eq!(
                m.validate(),
                Err(DomainTrustBindingError::InvalidAllowedMethod),
                "expected rejection for method {bad_method:?}"
            );
        }
        for bad_prefix in [
            "",
            "relative",
            "/v1/../admin",
            "/v1/\0x",
            "/v1?a=1",
            "/v1#frag",
            "/v1 path",
            "/v1\n/v2",
        ] {
            let mut p = binding.clone();
            p.path_prefixes = vec![bad_prefix.into()];
            assert_eq!(
                p.validate(),
                Err(DomainTrustBindingError::InvalidPathPrefix),
                "expected rejection for path_prefix {bad_prefix:?}"
            );
        }
        for bad_sha in ["deadbeef", &"A".repeat(64), &"g".repeat(64)] {
            let mut s = binding.clone();
            s.policy_sha256 = Some(bad_sha.into());
            assert_eq!(
                s.validate(),
                Err(DomainTrustBindingError::InvalidPolicySha256),
                "expected rejection for policy_sha256 {bad_sha:?}"
            );
        }
        let mut dup_cls = binding.clone();
        dup_cls.allowed_classes = vec![
            DataSensitivityClass::BankCard,
            DataSensitivityClass::BankCard,
        ];
        assert_eq!(
            dup_cls.validate(),
            Err(DomainTrustBindingError::DuplicateAllowedClass)
        );

        assert!(binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_450_000_000
        ));
        assert!(!binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_399_999_999
        ));
        assert!(!binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_500_000_000
        ));
        assert!(!binding.matches_origin_and_class(
            "https://evil.example.com",
            DataSensitivityClass::BankCard,
            1_734_450_000_000
        ));
        assert!(!binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::GovIdDocument,
            1_734_450_000_000
        ));

        let mut revoked = binding.clone();
        revoked.revoked = true;
        assert!(!revoked.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_450_000_000
        ));

        let mut no_budget = binding.clone();
        no_budget.max_budget = None;
        assert_eq!(
            no_budget.validate(),
            Err(DomainTrustBindingError::BankCardRequiresBudgetAndExpiry)
        );
        let mut no_expiry = binding.clone();
        no_expiry.expires_at_ms = None;
        assert_eq!(
            no_expiry.validate(),
            Err(DomainTrustBindingError::BankCardRequiresBudgetAndExpiry)
        );

        let mut unsafe_ts = binding.clone();
        unsafe_ts.expires_at_ms = Some(MAX_SAFE_JS_INT + 1);
        assert_eq!(
            unsafe_ts.validate(),
            Err(DomainTrustBindingError::UnsafeJsInteger("expires_at_ms"))
        );
        let mut unsafe_budget = binding;
        unsafe_budget.max_budget.as_mut().unwrap().max_tokens = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            unsafe_budget.validate(),
            Err(DomainTrustBindingError::UnsafeJsInteger("max_budget"))
        );
    }

    #[test]
    fn vault_ipc_structs_round_trip() {
        let req = VaultResolveRequest {
            vault_ref: VaultRef::parse("vault://github/pat").unwrap(),
            requested_mode: VaultMode::ReverseProxyOAuth2,
            target_host: Some("api.github.com".into()),
            target_origin: Some("https://api.github.com".into()),
            sensitivity_class: Some(DataSensitivityClass::SecretCredential),
        };
        assert_eq!(
            serde_json::from_str::<VaultResolveRequest>(&serde_json::to_string(&req).unwrap())
                .unwrap(),
            req
        );

        let res = VaultResolveResult {
            handle_id: "h-1".into(),
            vault_ref: req.vault_ref.clone(),
            mode: VaultMode::ReverseProxyOAuth2,
            egress_allowlist: vec!["api.github.com".into()],
            redacted_hint: "ghp_***".into(),
        };
        assert_eq!(
            serde_json::from_str::<VaultResolveResult>(&serde_json::to_string(&res).unwrap())
                .unwrap(),
            res
        );

        let verdict = DlpVerdict {
            action: DlpAction::Deny,
            matched_classes: vec![DataSensitivityClass::BankCard],
            rule_id: "dlp-card-01".into(),
            reason_code: "BANK_CARD_DENY".into(),
            redacted_evidence_hash: Some("blake3:deadbeef".into()),
        };
        assert_eq!(
            serde_json::from_str::<DlpVerdict>(&serde_json::to_string(&verdict).unwrap()).unwrap(),
            verdict
        );

        let approval = SecUiApproval {
            approval_id: "appr-1".into(),
            action_sha256: "abc".into(),
            localized_reason: "Approve L4 action".into(),
            trust_level: TrustLevel::L4,
            approved: true,
            decided_at_ms: 1_734_437_202_000,
        };
        assert_eq!(
            serde_json::from_str::<SecUiApproval>(&serde_json::to_string(&approval).unwrap())
                .unwrap(),
            approval
        );
    }
}
