//! 3-Mode Vault Broker, cross-OS IPC peer identity, `SecUI` approval, Tier-0 DLP/TOFU seam,
//! and deterministic `BANK_CARD_DENY` detection (`ADR-0002`, `ADR-0004`).

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::policy::{BudgetEnvelope, TrustLevel};
use crate::MAX_SAFE_JS_INT;

/// Maximum allowed byte length of a serialized [`VaultRef`] URI.
pub const MAX_VAULT_REF_LEN: usize = 256;

/// Error returned when parsing or deserializing an invalid [`VaultRef`].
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
/// Validated automatically on `serde` deserialization via `#[serde(try_from = "String", into = "String")]`,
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

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        String::json_schema(generator)
    }
}

/// Vault secret injection mode (`Mode A`, `Mode B`, `Mode C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultMode {
    #[serde(rename = "reverse_proxy_oauth2")]
    ReverseProxyOAuth2,
    ProtocolSidecar,
    SandboxMcpEnv,
}

/// Sensitivity class of protected secrets and personal data (`ADR-0004`).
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

/// Deterministic action emitted by the Tier-0 DLP layer (`ADR-0004`).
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

/// Auditable verdict produced by Tier-0 DLP inspection (**zero raw secret fields**).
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

/// Trust isolation scope for Human TOFU bindings (`Chaos C6`: guest peers never inherit host TOFU).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PeerTrustScope {
    #[default]
    OwnerLocalOnly,
}

/// Request to resolve an opaque [`VaultRef`] into an egress-bound handle.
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

/// Resolved opaque vault handle (**zero raw secret fields** in wire payloads and `Debug` output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultResolveResult {
    pub handle_id: String,
    pub vault_ref: VaultRef,
    pub mode: VaultMode,
    #[serde(default)]
    pub egress_allowlist: Vec<String>,
    pub redacted_hint: String,
}

/// Validates that `origin` is a canonical lowercase HTTPS DNS origin (`https://<host>[:<port>]`).
///
/// Pure `std` checks:
/// - exact lowercase `"https://"` scheme, no path/query/fragment/userinfo/whitespace/control chars;
/// - optional `:port` of ASCII digits `1..=65535`, no leading `'0'` or `'+'`, and `port != 443`;
/// - ASCII lowercase DNS hostname (`<= 253` bytes, `>= 2` labels, each `1..=63` bytes without
///   leading/trailing `-`), blocking Unicode homoglyphs (IDN must use Punycode `xn--...`);
/// - strict RFC 3696 / ICANN TLD rule (all-alpha `>= 2` or Punycode `xn--...`, never `localhost`),
///   blocking decimal/octal/hex IPv4 smuggling (`127.0.0.1`, `0177.0.0.1`, `0x7f.0x0.0x0.0x1`)
///   and IPv6 literals (`[::1]`).
///
/// ```
/// use guanxi_contract::vault_ipc::is_canonical_https_origin;
///
/// assert!(is_canonical_https_origin("https://api.example.com"));
/// assert!(is_canonical_https_origin("https://api.example.com:8443"));
/// assert!(is_canonical_https_origin("https://xn--80aswg.xn--p1ai"));
/// assert!(!is_canonical_https_origin("https://example.com:443"));
/// assert!(!is_canonical_https_origin("https://0x7f.0x0.0x0.0x1"));
/// assert!(!is_canonical_https_origin("https://localhost"));
/// ```
pub fn is_canonical_https_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']')
        })
    {
        return false;
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return false;
            }
            (h, Some(p))
        }
        None => (authority, None),
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 || port == 443 {
            return false;
        }
    }

    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || !host
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return false;
        }
        if let Some(puny_body) = label.strip_prefix("xn--") {
            if puny_body.is_empty() {
                return false;
            }
        }
    }

    let tld = labels[labels.len() - 1];
    if tld == "localhost" {
        return false;
    }
    let is_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase());
    let is_punycode_tld = tld.starts_with("xn--")
        && tld.len() >= 6
        && tld[4..].bytes().any(|b| b.is_ascii_lowercase());
    is_alpha_tld || is_punycode_tld
}

/// Validation error returned by [`DomainTrustBinding::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainTrustBindingError {
    InvalidIdentifier(&'static str),
    NonCanonicalOrigin,
    EmptyAllowedClasses,
    UnsafeJsInteger(&'static str),
    InvalidExpiryOrder,
    BankCardRequiresBudgetAndExpiry,
}

impl fmt::Display for DomainTrustBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(field) => {
                write!(f, "invalid domain trust binding field {field}: must be non-empty trimmed")
            }
            Self::NonCanonicalOrigin => {
                f.write_str("domain trust binding origin must be a canonical https:// origin")
            }
            Self::EmptyAllowedClasses => {
                f.write_str("domain trust binding must specify at least one allowed_classes entry")
            }
            Self::UnsafeJsInteger(field) => {
                write!(
                    f,
                    "domain trust binding field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
                )
            }
            Self::InvalidExpiryOrder => {
                f.write_str("domain trust binding expires_at_ms must be strictly greater than verified_at_ms")
            }
            Self::BankCardRequiresBudgetAndExpiry => f.write_str(
                "domain trust binding allowing bank_card requires both max_budget and expires_at_ms",
            ),
        }
    }
}

impl std::error::Error for DomainTrustBindingError {}

/// Human-approved TOFU destination binding stored in Tier-0 `DestinationTrustStore` (`ADR-0004`).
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
    /// Validates structural, origin, numeric JS-safety, TTL, and `BankCard` invariants.
    pub fn validate(&self) -> Result<(), DomainTrustBindingError> {
        if self.binding_id.is_empty() || self.binding_id.trim() != self.binding_id {
            return Err(DomainTrustBindingError::InvalidIdentifier("binding_id"));
        }
        if self.approved_by.is_empty() || self.approved_by.trim() != self.approved_by {
            return Err(DomainTrustBindingError::InvalidIdentifier("approved_by"));
        }
        if !is_canonical_https_origin(&self.origin) {
            return Err(DomainTrustBindingError::NonCanonicalOrigin);
        }
        if self.allowed_classes.is_empty() {
            return Err(DomainTrustBindingError::EmptyAllowedClasses);
        }
        if self.verified_at_ms > MAX_SAFE_JS_INT {
            return Err(DomainTrustBindingError::UnsafeJsInteger("verified_at_ms"));
        }
        if let Some(exp) = self.expires_at_ms {
            if exp > MAX_SAFE_JS_INT {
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
        pid: u32,
        uid: u32,
        audit_token_sha256: String,
        code_signing_id: String,
    },
    LinuxUcred {
        pid: u32,
        uid: u32,
        gid: u32,
    },
    WindowsPipeDacl {
        pid: u32,
        sid: String,
        boot_token_sha256: String,
    },
}

/// Native `SecUI` biometric/PIN decision record bound to an `action_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecUiApproval {
    pub approval_id: String,
    pub action_sha256: String,
    pub localized_reason: String,
    pub trust_level: TrustLevel,
    pub approved: bool,
    pub decided_at_ms: u64,
}

/// Deterministic `BANK_CARD_DENY` detector for free-form text (PAN + Luhn/IIN and explicit CVV/CVC).
///
/// Never logs candidate digits. Protects against false positives on Unix millisecond timestamps,
/// SHA-256 hex digests, HTTP status codes, port numbers, 12-digit RU INN, and words like `"acid"`.
pub fn contains_bank_card_input(text: &str) -> bool {
    contains_pan_candidate(text) || contains_cvv_candidate(text)
}

/// Deterministic `BANK_CARD_DENY` field-name / CDP attribute detector.
///
/// Splits on delimiters (`-`, `_`, whitespace, `.`, `/`, `:`) and camelCase boundaries so common
/// UI/domain names such as `"panel"` or `"company"` never false-positive on `"pan"`.
pub fn is_sensitive_card_field(field_hint: &str) -> bool {
    let tokens = tokenize_field_hint(field_hint);
    if tokens.is_empty() {
        return false;
    }

    for token in &tokens {
        if matches!(
            token.as_str(),
            "cvv"
                | "cvc"
                | "cvv2"
                | "cvc2"
                | "csc"
                | "pan"
                | "cardnumber"
                | "cardnum"
                | "ccnumber"
                | "cccsc"
                | "ccnum"
        ) {
            return true;
        }
    }

    for pair in tokens.windows(2) {
        if matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("cc", "number" | "csc" | "num" | "exp" | "cvv" | "cvc")
                | ("card", "number" | "num" | "cvv" | "cvc" | "csc" | "pan")
                | ("security", "code")
        ) {
            return true;
        }
    }

    false
}

fn tokenize_field_hint(hint: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_was_lower_or_digit = false;
    let mut prev_was_upper = false;
    let mut chars = hint.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch.is_alphanumeric() {
            let next_is_lower = chars.peek().is_some_and(|next| next.is_lowercase());
            if ch.is_uppercase()
                && !current.is_empty()
                && (prev_was_lower_or_digit || (prev_was_upper && next_is_lower))
            {
                tokens.push(std::mem::take(&mut current));
            }
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
            prev_was_lower_or_digit = ch.is_lowercase() || ch.is_numeric();
            prev_was_upper = ch.is_uppercase();
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_was_lower_or_digit = false;
            prev_was_upper = false;
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[derive(Clone, Copy)]
struct DigitGroup<'a> {
    digits: &'a str,
    start: usize,
    end: usize,
}

fn contains_pan_candidate(text: &str) -> bool {
    let bytes = text.as_bytes();

    // 1. Collect standalone ASCII digit groups whose outer edges are non-alphanumeric.
    let mut groups: Vec<DigitGroup<'_>> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let end = i;
            let left_ok = prev_char(text, start).is_none_or(|c| !c.is_alphanumeric());
            let right_ok = next_char(text, end).is_none_or(|c| !c.is_alphanumeric());
            if left_ok && right_ok {
                groups.push(DigitGroup {
                    digits: &text[start..end],
                    start,
                    end,
                });
            }
        } else {
            i += 1;
        }
    }

    // 2. Check standalone contiguous digit groups (13..=19 digits).
    for g in &groups {
        if is_valid_card_pan(g.digits) {
            return true;
        }
    }

    // 3. Check maximal runs separated only by '-' or ' ' (preserving outer boundaries so a 20+
    //    digit hyphenated key doesn't match a 16-digit prefix, while space-separated card numbers
    //    followed by expiry/CVV are still caught via 2..=5 group windows).
    let mut run_start = 0;
    while run_start < groups.len() {
        let mut run_end = run_start;
        let mut saw_space = false;
        while run_end + 1 < groups.len() {
            let sep = &text[groups[run_end].end..groups[run_end + 1].start];
            if is_pan_separator(sep) {
                if sep.chars().any(is_pan_space_char) {
                    saw_space = true;
                }
                run_end += 1;
            } else {
                break;
            }
        }

        if run_end > run_start {
            // Always test the full run (catches 4111-1111-1111-1111 and mixed separators).
            let mut combined = String::new();
            for g in &groups[run_start..=run_end] {
                combined.push_str(g.digits);
            }
            if is_valid_card_pan(&combined) {
                return true;
            }

            // If space-separated (e.g. "4111 1111 1111 1111 12/28" or "4111-1111-1111-1111 12/28"),
            // test contiguous sub-windows of 2..=5 groups that do not split across a hyphenated
            // neighbor. Purely hyphenated runs are only checked in full above.
            if saw_space {
                for win_start in run_start..=run_end {
                    if win_start > run_start {
                        let prev_sep = &text[groups[win_start - 1].end..groups[win_start].start];
                        if prev_sep.chars().any(is_pan_hyphen_char) {
                            continue;
                        }
                    }
                    let mut buf = String::new();
                    for win_end in win_start..=run_end.min(win_start + 4) {
                        buf.push_str(groups[win_end].digits);
                        if buf.len() > 19 {
                            break;
                        }
                        let right_breaks_hyphen = if win_end < run_end {
                            let next_sep = &text[groups[win_end].end..groups[win_end + 1].start];
                            next_sep.chars().any(is_pan_hyphen_char)
                        } else {
                            false
                        };
                        if win_end > win_start && !right_breaks_hyphen && is_valid_card_pan(&buf) {
                            return true;
                        }
                    }
                }
            }
        }

        run_start = run_end + 1;
    }

    false
}

fn is_pan_space_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{2009}')
}

fn is_pan_hyphen_char(ch: char) -> bool {
    matches!(ch, '-' | '\u{2010}' | '\u{2013}')
}

fn is_pan_separator(sep: &str) -> bool {
    !sep.is_empty() && sep.chars().all(|c| is_pan_space_char(c) || is_pan_hyphen_char(c))
}

fn is_valid_card_pan(digits: &str) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if !matches_known_card_iin(digits) {
        return false;
    }
    passes_luhn(digits)
}

fn matches_known_card_iin(digits: &str) -> bool {
    let len = digits.len();
    let d1 = digits.as_bytes()[0] - b'0';
    let p2 = digits[..2].parse::<u32>().unwrap_or(0);
    let p3 = digits[..3].parse::<u32>().unwrap_or(0);
    let p4 = digits[..4].parse::<u32>().unwrap_or(0);
    let p6 = digits[..6].parse::<u32>().unwrap_or(0);

    // Visa: 4, len 13 | 16 | 19
    if d1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51..=55 or 2221..=2720, len 16
    if ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16 {
        return true;
    }
    // Mir: 2200..=2204, len 16..=19
    if (2200..=2204).contains(&p4) && (16..=19).contains(&len) {
        return true;
    }
    // Amex: 34 | 37, len 15
    if matches!(p2, 34 | 37) && len == 15 {
        return true;
    }
    // UnionPay: 62, len 16..=19
    if p2 == 62 && (16..=19).contains(&len) {
        return true;
    }
    // Discover: 6011, 644..=649, 65, 622126..=622925, len 16 | 19
    if (p4 == 6011
        || (644..=649).contains(&p3)
        || p2 == 65
        || (622_126..=622_925).contains(&p6))
        && matches!(len, 16 | 19)
    {
        return true;
    }
    // JCB: 3528..=3589, len 16..=19
    if (3528..=3589).contains(&p4) && (16..=19).contains(&len) {
        return true;
    }
    // Maestro: standard ISO/IEC 7812 prefixes, len 13..=19 (>= 13 avoids 12-digit RU INN collision)
    if (matches!(
        p4,
        5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761 | 6762 | 6763
    ) || p2 == 67)
        && (13..=19).contains(&len)
    {
        return true;
    }

    false
}

fn passes_luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.as_bytes().iter().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn contains_cvv_candidate(text: &str) -> bool {
    const KEYWORDS: [&str; 7] = [
        "cvv2",
        "cvc2",
        "cvv",
        "cvc",
        "cid",
        "security code",
        "код безопасности",
    ];

    let lower = text.to_lowercase();
    for kw in KEYWORDS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(kw) {
            let start = search_from + rel;
            let end = start + kw.len();
            let left_ok = prev_char(&lower, start).is_none_or(|c| !c.is_alphanumeric());
            let right_ok = next_char(&lower, end).is_none_or(|c| !c.is_alphanumeric());
            if left_ok
                && right_ok
                && (has_nearby_cvv_digits(&lower[end..]) || has_preceding_cvv_digits(&lower[..start]))
            {
                return true;
            }
            // Advance by one char to continue searching.
            if let Some(ch) = lower[start..].chars().next() {
                search_from = start + ch.len_utf8();
            } else {
                break;
            }
        }
    }
    false
}

fn has_nearby_cvv_digits(after_kw: &str) -> bool {
    let mut chars = after_kw.char_indices().peekable();
    let mut skipped = 0usize;
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_ascii_digit() {
            let mut end = idx;
            let mut count = 0usize;
            for (c_idx, d_ch) in after_kw[idx..].char_indices() {
                if d_ch.is_ascii_digit() {
                    count += 1;
                    end = idx + c_idx + d_ch.len_utf8();
                } else {
                    break;
                }
            }
            let right_ok = next_char(after_kw, end).is_none_or(|c| !c.is_alphanumeric());
            return (3..=4).contains(&count) && right_ok;
        }
        if skipped >= 16 {
            return false;
        }
        if ch.is_whitespace()
            || matches!(ch, ':' | '=' | '-' | '#' | '(' | ')' | '"' | '\'' | '*' | '`')
        {
            chars.next();
            skipped += 1;
        } else {
            return false;
        }
    }
    false
}

fn has_preceding_cvv_digits(before_kw: &str) -> bool {
    let trimmed = before_kw.trim_end_matches(|ch: char| {
        ch.is_whitespace() || matches!(ch, '(' | '[' | '-' | ':' | '*' | '`')
    });
    if trimmed.len() == before_kw.len() {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut start = bytes.len();
    while start > 0 && bytes[start - 1].is_ascii_digit() {
        start -= 1;
    }
    let count = bytes.len() - start;
    if !(3..=4).contains(&count) {
        return false;
    }
    prev_char(trimmed, start).is_none_or(|c| !c.is_alphanumeric())
}

fn prev_char(s: &str, byte_idx: usize) -> Option<char> {
    s[..byte_idx].chars().next_back()
}

fn next_char(s: &str, byte_idx: usize) -> Option<char> {
    s[byte_idx..].chars().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_luhn_card(prefix: &str, total_len: usize) -> String {
        assert!(total_len > prefix.len());
        let mut body = prefix.to_owned();
        while body.len() + 1 < total_len {
            body.push('0');
        }
        for check in 0..=9 {
            let candidate = format!("{body}{check}");
            if passes_luhn(&candidate) {
                return candidate;
            }
        }
        unreachable!("every prefix has a valid Luhn check digit")
    }

    #[test]
    fn vault_ref_validates_on_parse_and_serde() {
        let ok: VaultRef = serde_json::from_str(r#""vault://openai/api_key-v1.prod""#).unwrap();
        assert_eq!(ok.as_str(), "vault://openai/api_key-v1.prod");
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#""vault://openai/api_key-v1.prod""#
        );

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
    fn canonical_https_origin_blocks_smuggling_and_allows_punycode() {
        // Valid canonical origins
        for good in [
            "https://example.com",
            "https://api.example.com:8443",
            "https://sub-1.example.co.uk",
            "https://xn--80aswg.xn--p1ai",
            "https://xn--e1afmkfd.xn--p1ai:9443",
        ] {
            assert!(
                is_canonical_https_origin(good),
                "expected canonical origin {good:?} to pass"
            );
        }

        // Rejected origins
        for bad in [
            "http://example.com",
            "HTTPS://example.com",
            "https://Example.com",
            "https://example.com:443",
            "https://example.com:+8443",
            "https://example.com:0443",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com/",
            "https://example.com/path",
            "https://example.com?q=1",
            "https://example.com#frag",
            "https://user@example.com",
            "https://localhost",
            "https://foo.localhost",
            "https://127.0.0.1",
            "https://0177.0.0.1",
            "https://0x7f.0x0.0x0.0x1",
            "https://0x7f.1",
            "https://0x7f000001",
            "https://[::1]",
            "https://[::1]:8443",
            "https://example.com.",
            "https://.example.com",
            "https://a..b.com",
            "https://-bad.com",
            "https://bad-.com",
            "https://xn--.com",
            "https://\u{0430}pple.com", // Cyrillic 'а' homoglyph
        ] {
            assert!(
                !is_canonical_https_origin(bad),
                "expected non-canonical origin {bad:?} to be rejected"
            );
        }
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
            policy_sha256: Some("deadbeef".into()),
            revoked: false,
        };
        assert!(binding.validate().is_ok());

        // Preliminary match bounds
        assert!(binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_450_000_000
        ));
        assert!(!binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_399_999_999 // now_ms < verified_at_ms
        ));
        assert!(!binding.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_500_000_000 // expired (now_ms >= expires_at_ms)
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

        // Revoked binding never matches
        let mut revoked = binding.clone();
        revoked.revoked = true;
        assert!(!revoked.matches_origin_and_class(
            "https://shop.example.com",
            DataSensitivityClass::BankCard,
            1_734_450_000_000
        ));

        // BankCard without max_budget or expires_at_ms fails validation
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

        // > MAX_SAFE_JS_INT rejected on verified_at_ms, expires_at_ms, and max_budget
        let mut unsafe_ts = binding.clone();
        unsafe_ts.expires_at_ms = Some(MAX_SAFE_JS_INT + 1);
        assert_eq!(
            unsafe_ts.validate(),
            Err(DomainTrustBindingError::UnsafeJsInteger("expires_at_ms"))
        );
        let mut unsafe_budget = binding.clone();
        unsafe_budget.max_budget.as_mut().unwrap().max_tokens = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            unsafe_budget.validate(),
            Err(DomainTrustBindingError::UnsafeJsInteger("max_budget"))
        );
    }

    #[test]
    fn bank_card_deny_positives_and_negatives() {
        let visa = make_luhn_card("411111", 16);
        let mc = make_luhn_card("550000", 16);
        let mir = make_luhn_card("220070", 16);
        let amex = make_luhn_card("378282", 15);

        let spaced_visa = format!(
            "{} {} {} {} 12/28",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let dashed_mir = format!(
            "{}-{}-{}-{}",
            &mir[0..4],
            &mir[4..8],
            &mir[8..12],
            &mir[12..16]
        );

        let nbsp_visa = format!(
            "{}\u{00A0}{}\u{00A0}{}\u{00A0}{}",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let endash_mir = format!(
            "{}\u{2013}{}\u{2013}{}\u{2013}{}",
            &mir[0..4],
            &mir[4..8],
            &mir[8..12],
            &mir[12..16]
        );

        // Positives
        assert!(contains_bank_card_input(&visa));
        assert!(contains_bank_card_input(&mc));
        assert!(contains_bank_card_input(&mir));
        assert!(contains_bank_card_input(&amex));
        assert!(contains_bank_card_input(&spaced_visa));
        assert!(contains_bank_card_input(&dashed_mir));
        assert!(contains_bank_card_input(&nbsp_visa));
        assert!(contains_bank_card_input(&endash_mir));
        assert!(contains_bank_card_input("CVV: 123"));
        assert!(contains_bank_card_input("CVV: **123**"));
        assert!(contains_bank_card_input("123 (CVV)"));
        assert!(contains_bank_card_input("cvc2=4567"));
        assert!(contains_bank_card_input("cid 890"));
        assert!(contains_bank_card_input("security code: 321"));
        assert!(contains_bank_card_input("код безопасности: 987"));

        // Negatives (must NOT false-positive)
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let embedded = format!("hash{visa}tail");
        assert!(!contains_bank_card_input("1734437202000")); // Unix ms timestamp
        assert!(!contains_bank_card_input(sha256));
        assert!(!contains_bank_card_input(&embedded));
        assert!(!contains_bank_card_input("HTTP 404"));
        assert!(!contains_bank_card_input("port 8080"));
        assert!(!contains_bank_card_input("2026"));
        assert!(!contains_bank_card_input("acid 123"));
        assert!(!contains_bank_card_input("cvv 12345"));
        assert!(!contains_bank_card_input("500100732259")); // 12-digit RU INN

        // Field name sensitivity detector (including camelCase acronyms)
        for sensitive in [
            "cc-number",
            "cc-csc",
            "cardnumber",
            "card-number",
            "cardNumber",
            "cvv",
            "cvc",
            "pan",
            "payment_pan",
            "userPanField",
            "CVVCode",
            "CVVInput",
            "userCVVField",
            "PANInput",
            "paymentPANNumber",
            "CVCValue",
            "CCSecurityCode",
        ] {
            assert!(
                is_sensitive_card_field(sensitive),
                "expected sensitive card field {sensitive:?}"
            );
        }
        for benign in [
            "panel",
            "panel_id",
            "structured_panel",
            "PanelID",
            "HTMLPanel",
            "company",
            "companyName",
            "CompanyName",
            "span",
            "SPANElement",
            "expand_all",
            "acid_level",
            "account_id",
        ] {
            assert!(
                !is_sensitive_card_field(benign),
                "expected benign field {benign:?} not to trigger"
            );
        }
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
