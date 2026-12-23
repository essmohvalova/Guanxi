//! Strict outbound domain dispatch verification extending `DomainTrustBinding::matches_origin_and_class`
//! with HTTPS origin, `policy_sha256`, TTL, HTTP method, RFC 3986 segment-bounded `path_prefixes`,
//! single/cumulative `max_budget`, `PeerTrustScope::OwnerLocalOnly`, and `CleanUserIntent` checks
//! (`#85`, `ADR-0004`, `ADR-0009`).
//!
//! NOTE: Passing this single-action check is NOT a standalone send pass; transactional budget
//! reservation, SQLCipher `DestinationTrustStore`/HMAC, and cancel/revoke race admission live in `#104`.

use guanxi_contract::is_lower_sha256_hex;
use guanxi_contract::policy::{
    is_non_root_posix_path, is_path_within_allowed, BudgetEnvelope, TaintLevel,
};
use guanxi_contract::vault_ipc::{
    is_canonical_https_origin, DomainTrustBinding, DomainTrustBindingError, PeerTrustScope,
};

use super::crypto::constant_time_eq;
use super::providers::{DomainBindingRecord, DomainDispatchFacts, OwnerContext};

/// Closed reason codes emitted when domain dispatch verification fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainDenyCode {
    BindingMissing,
    BindingRevoked,
    OwnerMismatch,
    TaintDenied,
    OriginDenied,
    ClassDenied,
    TtlDenied,
    PolicyShaMismatch,
    MethodDenied,
    PathDenied,
    SingleBudgetExceeded,
    CumulativeBudgetExceeded,
}

impl DomainDenyCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BindingMissing => "DOMAIN_BINDING_MISSING",
            Self::BindingRevoked => "DOMAIN_BINDING_REVOKED",
            Self::OwnerMismatch => "DOMAIN_OWNER_MISMATCH",
            Self::TaintDenied => "DOMAIN_TAINT_DENIED",
            Self::OriginDenied => "DOMAIN_ORIGIN_DENIED",
            Self::ClassDenied => "DOMAIN_CLASS_DENIED",
            Self::TtlDenied => "DOMAIN_TTL_DENIED",
            Self::PolicyShaMismatch => "DOMAIN_POLICY_SHA_MISMATCH",
            Self::MethodDenied => "DOMAIN_METHOD_DENIED",
            Self::PathDenied => "DOMAIN_PATH_DENIED",
            Self::SingleBudgetExceeded => "DOMAIN_SINGLE_BUDGET_EXCEEDED",
            Self::CumulativeBudgetExceeded => "DOMAIN_CUMULATIVE_BUDGET_EXCEEDED",
        }
    }
}

/// Validates a canonical RFC 3986 path safe for segment-bounded prefix checks.
///
/// Rejects non-ASCII bytes, relative paths, bare `"/"`, empty segments (`//`), `.` / `..`, `;`,
/// backslashes, query, fragment, whitespace, controls, malformed `%` escapes, lowercase `%xx`,
/// and percent-encoded separators, dots, controls, whitespace, or unreserved ASCII characters
/// (`A-Za-z0-9-._~`).
pub fn is_canonical_rfc3986_path(path: &str) -> bool {
    if !is_non_root_posix_path(path) || !path.is_ascii() {
        return false;
    }
    if path.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'?' | b'#' | b'\\' | b';')
    }) {
        return false;
    }
    // Reject empty segments (`//`) anywhere while permitting a single optional trailing `/`.
    if path.contains("//") {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let hi = upper_hex_nibble(bytes[i + 1]);
            let lo = upper_hex_nibble(bytes[i + 2]);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return false;
            };
            let decoded = (hi << 4) | lo;
            if decoded.is_ascii_control()
                || decoded.is_ascii_whitespace()
                || decoded.is_ascii_alphanumeric()
                || matches!(
                    decoded,
                    b'.' | b'/' | b'\\' | b'?' | b'#' | b'%' | b';' | b'-' | b'_' | b'~'
                )
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn upper_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Checks whether `method` is a non-empty uppercase ASCII HTTP token.
fn is_strict_http_method(method: &str) -> bool {
    !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase())
}

/// Checks `spent + request <= max` across all four exact integer dimensions without overflow.
fn cumulative_fits(spent: BudgetEnvelope, request: BudgetEnvelope, max: BudgetEnvelope) -> bool {
    let usd_ok = spent
        .max_usd_micros
        .checked_add(request.max_usd_micros)
        .is_some_and(|sum| sum <= max.max_usd_micros);
    let tokens_ok = spent
        .max_tokens
        .checked_add(request.max_tokens)
        .is_some_and(|sum| sum <= max.max_tokens);
    let wall_ok = spent
        .max_wall_time_ms
        .checked_add(request.max_wall_time_ms)
        .is_some_and(|sum| sum <= max.max_wall_time_ms);
    let steps_ok = spent
        .max_steps
        .checked_add(request.max_steps)
        .is_some_and(|sum| sum <= max.max_steps);
    usd_ok && tokens_ok && wall_ok && steps_ok
}

/// Verifies every mandatory constraint on an outbound domain dispatch using read-only facts.
///
/// Always checks all restrictions beyond `DomainTrustBinding::matches_origin_and_class`.
pub fn verify_domain_dispatch(
    dispatch: &DomainDispatchFacts,
    binding_rec: Option<&DomainBindingRecord>,
    owner: &OwnerContext,
    effective_taint: TaintLevel,
    active_bundle_sha256: &str,
    now_ms: u64,
) -> Result<(), DomainDenyCode> {
    // 1. Outbound domain dispatch requires clean user intent unconditionally.
    if effective_taint != TaintLevel::CleanUserIntent {
        return Err(DomainDenyCode::TaintDenied);
    }

    let Some(rec) = binding_rec else {
        return Err(DomainDenyCode::BindingMissing);
    };
    let binding = &rec.binding;
    if binding.revoked {
        return Err(DomainDenyCode::BindingRevoked);
    }

    // 2. Owner/profile and PeerTrustScope::OwnerLocalOnly isolation (Chaos C6).
    if rec.owner_user_id != owner.user_id || rec.profile_id != owner.profile_id {
        return Err(DomainDenyCode::OwnerMismatch);
    }
    if binding.peer_scope != PeerTrustScope::OwnerLocalOnly
        || dispatch.peer_scope != PeerTrustScope::OwnerLocalOnly
        || !owner.is_owner_local
        || owner.peer_id.is_some()
    {
        return Err(DomainDenyCode::OwnerMismatch);
    }

    // 3. Canonical lowercase HTTPS origin check on both binding and dispatch.
    if !is_canonical_https_origin(&binding.origin)
        || !is_canonical_https_origin(&dispatch.target_origin)
        || binding.origin != dispatch.target_origin
    {
        return Err(DomainDenyCode::OriginDenied);
    }

    // 4. Bounded TTL required on every outbound dispatch.
    let Some(expires_at_ms) = binding.expires_at_ms else {
        return Err(DomainDenyCode::TtlDenied);
    };
    if now_ms < binding.verified_at_ms || now_ms >= expires_at_ms {
        return Err(DomainDenyCode::TtlDenied);
    }

    // 5. Structural validation with accurate deny codes, then contract pre-filter.
    if let Err(err) = binding.validate() {
        return Err(map_binding_validation_error(err, binding));
    }
    if !binding.matches_origin_and_class(
        &dispatch.target_origin,
        dispatch.sensitivity_class,
        now_ms,
    ) {
        if !binding
            .allowed_classes
            .contains(&dispatch.sensitivity_class)
        {
            return Err(DomainDenyCode::ClassDenied);
        }
        return Err(DomainDenyCode::OriginDenied);
    }

    // 6. Policy digest binding (must match both dispatch facts and active Cedar generation).
    let Some(ref binding_sha) = binding.policy_sha256 else {
        return Err(DomainDenyCode::PolicyShaMismatch);
    };
    if !is_lower_sha256_hex(binding_sha)
        || !is_lower_sha256_hex(&dispatch.policy_sha256)
        || !is_lower_sha256_hex(active_bundle_sha256)
        || !constant_time_eq(binding_sha.as_bytes(), active_bundle_sha256.as_bytes())
        || !constant_time_eq(binding_sha.as_bytes(), dispatch.policy_sha256.as_bytes())
    {
        return Err(DomainDenyCode::PolicyShaMismatch);
    }

    // 7. Explicit non-empty allowed_methods check (N-1 empty list fails closed here).
    if binding.allowed_methods.is_empty()
        || !is_strict_http_method(&dispatch.method)
        || !binding
            .allowed_methods
            .iter()
            .any(|m| m == &dispatch.method)
    {
        return Err(DomainDenyCode::MethodDenied);
    }

    // 8. Segment-bounded RFC 3986 path_prefixes (N-1 empty list and bare "/" fail closed here).
    if binding.path_prefixes.is_empty() || !is_canonical_rfc3986_path(&dispatch.path) {
        return Err(DomainDenyCode::PathDenied);
    }
    let path_allowed = binding.path_prefixes.iter().any(|prefix| {
        is_canonical_rfc3986_path(prefix) && is_path_within_allowed(&dispatch.path, prefix)
    });
    if !path_allowed {
        return Err(DomainDenyCode::PathDenied);
    }

    // 9. Exact single-request and cumulative max_budget checks (no f64, checked addition).
    let Some(max_budget) = binding.max_budget else {
        return Err(DomainDenyCode::SingleBudgetExceeded);
    };
    if !max_budget.is_js_safe()
        || !dispatch.request_budget.is_js_safe()
        || !rec.cumulative_spent.is_js_safe()
    {
        return Err(DomainDenyCode::SingleBudgetExceeded);
    }
    if !dispatch.request_budget.is_narrower_or_equal(&max_budget) {
        return Err(DomainDenyCode::SingleBudgetExceeded);
    }
    if !cumulative_fits(rec.cumulative_spent, dispatch.request_budget, max_budget) {
        return Err(DomainDenyCode::CumulativeBudgetExceeded);
    }

    Ok(())
}

fn map_binding_validation_error(
    err: DomainTrustBindingError,
    binding: &DomainTrustBinding,
) -> DomainDenyCode {
    match err {
        DomainTrustBindingError::InvalidIdentifier(_)
        | DomainTrustBindingError::NonCanonicalOrigin => DomainDenyCode::OriginDenied,
        DomainTrustBindingError::EmptyAllowedClasses
        | DomainTrustBindingError::DuplicateAllowedClass => DomainDenyCode::ClassDenied,
        DomainTrustBindingError::InvalidAllowedMethod => DomainDenyCode::MethodDenied,
        DomainTrustBindingError::InvalidPathPrefix => DomainDenyCode::PathDenied,
        DomainTrustBindingError::InvalidPolicySha256 => DomainDenyCode::PolicyShaMismatch,
        DomainTrustBindingError::UnsafeJsInteger("max_budget") => {
            DomainDenyCode::SingleBudgetExceeded
        }
        DomainTrustBindingError::UnsafeJsInteger(_)
        | DomainTrustBindingError::InvalidExpiryOrder => DomainDenyCode::TtlDenied,
        DomainTrustBindingError::BankCardRequiresBudgetAndExpiry => {
            if binding.expires_at_ms.is_none() {
                DomainDenyCode::TtlDenied
            } else {
                DomainDenyCode::SingleBudgetExceeded
            }
        }
    }
}
