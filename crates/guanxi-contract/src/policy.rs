//! Tier-0 policy types (`L0..L4`), monotonic `mint_subgrant`, web taint, and POSIX path helpers.

use std::collections::HashMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::task_handoff::TaskId;
use crate::vault_ipc::{DataSensitivityClass, VaultRef};
use crate::{is_clean_identifier, is_js_safe_u64, MAX_SAFE_JS_INT, REDACTED_DEBUG};

/// Maximum UTF-8 byte length for `grant_id` / `requested_grant_id` in [`mint_subgrant`].
const MAX_GRANT_ID_LEN: usize = 256;

/// Monotonic action trust levels (`L0` read-only .. `L4` biometric approval).
///
/// Wire strings are frozen as `"L0" | "L1" | "L2" | "L3" | "L4"`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum TrustLevel {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
}

impl TrustLevel {
    /// Monotonic attenuation: a subgrant can only keep or lower the parent's trust level.
    pub fn can_delegate_to(self, child: TrustLevel) -> bool {
        child <= self
    }
}

/// High-level action category evaluated by Tier-0 policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    ReadOnly,
    DraftLocal,
    ReversibleWorktree,
    ExternalWrite,
    CriticalBiometric,
    BrowserInput,
}

/// Network egress zone shared across `policy` and `capability` selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EgressZone {
    ZeroEgress,
    LocalOnly,
    SecretVault,
    AllowlistedExternal,
    PublicWeb,
}

/// Integer-exact execution budget envelope (no `f64` drift).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BudgetEnvelope {
    pub max_usd_micros: u64,
    pub max_tokens: u64,
    pub max_wall_time_ms: u64,
    #[schemars(range(min = 0u32, max = u32::MAX))]
    pub max_steps: u32,
}

impl BudgetEnvelope {
    /// Returns `true` if every dimension of `self` is narrower than or equal to `parent`.
    pub fn is_narrower_or_equal(&self, parent: &Self) -> bool {
        self.max_usd_micros <= parent.max_usd_micros
            && self.max_tokens <= parent.max_tokens
            && self.max_wall_time_ms <= parent.max_wall_time_ms
            && self.max_steps <= parent.max_steps
    }

    /// Returns `true` if all 64-bit integer counters fit within JS `Number.MAX_SAFE_INTEGER`.
    pub fn is_js_safe(&self) -> bool {
        self.max_usd_micros <= MAX_SAFE_JS_INT
            && self.max_tokens <= MAX_SAFE_JS_INT
            && self.max_wall_time_ms <= MAX_SAFE_JS_INT
    }
}

/// Control/data-plane taint classification (`ADR-0002`, `ADR-0004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaintLevel {
    #[default]
    CleanUserIntent,
    UntrustedWeb,
    UntrustedExternal,
}

/// Dynamic context passed to Tier-0 Cedar policy evaluation (Request::context).
///
/// The custom Debug implementation redacts `input_text_preview` so raw PAN/CVV
/// candidates never leak into logs or panic messages.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyRequestContext {
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub web_tainted: bool,
    #[serde(default)]
    pub taint_level: TaintLevel,
    pub egress_zone: EgressZone,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub canonical_target_path: Option<String>,
    #[serde(default)]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub target_origin: Option<String>,
    #[serde(default)]
    pub sensitivity_class: Option<DataSensitivityClass>,
    #[serde(default)]
    pub input_field_hint: Option<String>,
    #[serde(default)]
    pub input_text_preview: Option<String>,
}

impl PolicyRequestContext {
    /// Resolves the effective taint level with a fail-closed N-1 bridge between legacy
    /// `web_tainted` and structured `taint_level`.
    ///
    /// - `UntrustedExternal` always stays `UntrustedExternal` (strictest).
    /// - `UntrustedWeb` always stays `UntrustedWeb`.
    /// - When `web_tainted == true`, an omitted or explicit `CleanUserIntent` never lifts
    ///   `UntrustedWeb` restrictions.
    /// - `CleanUserIntent` is returned only when `!web_tainted && taint_level == CleanUserIntent`.
    pub fn effective_taint(&self) -> TaintLevel {
        match self.taint_level {
            TaintLevel::UntrustedExternal => TaintLevel::UntrustedExternal,
            TaintLevel::UntrustedWeb => TaintLevel::UntrustedWeb,
            TaintLevel::CleanUserIntent => {
                if self.web_tainted {
                    TaintLevel::UntrustedWeb
                } else {
                    TaintLevel::CleanUserIntent
                }
            }
        }
    }
}

impl fmt::Debug for PolicyRequestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyRequestContext")
            .field("grant_id", &self.grant_id)
            .field("web_tainted", &self.web_tainted)
            .field("taint_level", &self.taint_level)
            .field("egress_zone", &self.egress_zone)
            .field("worktree_path", &self.worktree_path)
            .field("canonical_target_path", &self.canonical_target_path)
            .field("peer_id", &self.peer_id)
            .field("target_origin", &self.target_origin)
            .field("sensitivity_class", &self.sensitivity_class)
            .field("input_field_hint", &self.input_field_hint)
            .field(
                "input_text_preview",
                &self.input_text_preview.as_ref().map(|_| REDACTED_DEBUG),
            )
            .finish()
    }
}

/// Returns `true` if `path` is a non-empty absolute POSIX path without ASCII control characters
/// (`0x00..=0x1F`, `0x7F` — stricter than raw POSIX to prevent log/shell/header injection),
/// backslashes, or `.` / `..` segments.
pub fn is_safe_posix_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.bytes().any(|b| b.is_ascii_control())
        && !path.contains('\\')
        && path.split('/').all(|seg| seg != "." && seg != "..")
}

/// Returns `true` if `path` satisfies [`is_safe_posix_path`] and has at least one non-empty path
/// segment (rejecting bare root `"/"` and `"///"`).
pub fn is_non_root_posix_path(path: &str) -> bool {
    is_safe_posix_path(path) && path.split('/').any(|seg| !seg.is_empty())
}

/// Returns `true` if both `target` and `base` pass [`is_non_root_posix_path`] and the non-empty
/// path segments of `target` start with those of `base` (preventing `/repo-evil` prefix confusion).
///
/// ```
/// use guanxi_contract::policy::is_path_within_allowed;
///
/// assert!(is_path_within_allowed("/repo/src/lib.rs", "/repo"));
/// assert!(!is_path_within_allowed("/repo-evil/src/lib.rs", "/repo"));
/// assert!(!is_path_within_allowed("/repo/a", "/"));
/// ```
pub fn is_path_within_allowed(target: &str, base: &str) -> bool {
    if !is_non_root_posix_path(target) || !is_non_root_posix_path(base) {
        return false;
    }
    let mut target_segs = target.split('/').filter(|seg| !seg.is_empty());
    for base_seg in base.split('/').filter(|seg| !seg.is_empty()) {
        match target_segs.next() {
            Some(target_seg) if target_seg == base_seg => {}
            _ => return false,
        }
    }
    true
}

#[derive(Default)]
struct TrieNode<'a> {
    children: HashMap<&'a str, usize>,
    terminal: bool,
}

/// Iterative arena-backed POSIX segment trie for `O(total_bytes)` path containment checks
/// with `O(1)` stack usage on insert, lookup, and drop.
struct AllowedPathTrie<'a> {
    nodes: Vec<TrieNode<'a>>,
}

impl<'a> AllowedPathTrie<'a> {
    fn from_allowed_paths(paths: &'a [String]) -> Self {
        let mut trie = Self {
            nodes: vec![TrieNode::default()],
        };
        for path in paths {
            trie.insert(path.as_str());
        }
        trie
    }

    fn insert(&mut self, path: &'a str) {
        if !is_non_root_posix_path(path) {
            return;
        }
        let mut node_idx = 0usize;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let Some(node) = self.nodes.get(node_idx) else {
                return;
            };
            if node.terminal {
                return;
            }
            let next_idx = match node.children.get(seg) {
                Some(&existing) => existing,
                None => {
                    let idx = self.nodes.len();
                    self.nodes.push(TrieNode::default());
                    if let Some(parent) = self.nodes.get_mut(node_idx) {
                        parent.children.insert(seg, idx);
                    }
                    idx
                }
            };
            node_idx = next_idx;
        }
        if let Some(node) = self.nodes.get_mut(node_idx) {
            node.terminal = true;
        }
    }

    fn allows(&self, path: &str) -> bool {
        if !is_non_root_posix_path(path) {
            return false;
        }
        let mut node_idx = 0usize;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let Some(node) = self.nodes.get(node_idx) else {
                return false;
            };
            let Some(&next_idx) = node.children.get(seg) else {
                return false;
            };
            let Some(next) = self.nodes.get(next_idx) else {
                return false;
            };
            if next.terminal {
                return true;
            }
            node_idx = next_idx;
        }
        false
    }
}

/// Returns `true` iff every path in `child_paths` satisfies [`is_non_root_posix_path`] and lies
/// within some non-root POSIX path in `parent_paths`, matching pairwise [`is_path_within_allowed`]
/// in linear `O(total_bytes)` time with `O(1)` stack usage.
///
/// Empty `child_paths` always returns `true` (strictest attenuation); empty `parent_paths` allows
/// only empty `child_paths` (never wildcard).
pub fn allowed_paths_are_attenuated(child_paths: &[String], parent_paths: &[String]) -> bool {
    if child_paths.is_empty() {
        return true;
    }
    let trie = AllowedPathTrie::from_allowed_paths(parent_paths);
    child_paths.iter().all(|p| trie.allows(p.as_str()))
}

/// Action evaluation envelope submitted to Tier-0 `policy.evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActionEnvelope {
    pub action_id: String,
    pub task_id: TaskId,
    pub action_class: ActionClass,
    pub required_trust: TrustLevel,
    pub target_resource: String,
    #[serde(default)]
    pub vault_refs: Vec<VaultRef>,
    pub context: PolicyRequestContext,
    pub action_sha256: String,
}

/// Scoped delegation token issued for a task or subagent.
///
/// `expires_at_ms == None` represents no hard TTL (no `u64::MAX` sentinel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantToken {
    pub grant_id: String,
    #[serde(default)]
    pub parent_grant_id: Option<String>,
    pub max_trust: TrustLevel,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    pub budget: BudgetEnvelope,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

/// Request to mint a monotonically narrower child grant from an existing GrantToken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubgrantRequest {
    pub requested_grant_id: String,
    pub max_trust: TrustLevel,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    pub budget: BudgetEnvelope,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

/// Deterministic error returned when [`mint_subgrant`] rejects a delegation request.
///
/// The custom `Debug` implementation redacts raw path payloads (`InvalidPath.path` and
/// `PathOutsideParentScope.requested_path`) while keeping fields lossless for programmatic checks.
#[derive(Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidGrantId(String),
    TrustEscalation {
        parent: TrustLevel,
        requested: TrustLevel,
    },
    BudgetExceeded,
    UnsafeJsInteger(&'static str),
    TtlExceeded {
        parent_expires_at_ms: u64,
        requested_expires_at_ms: Option<u64>,
    },
    InvalidPath {
        side: &'static str,
        path: String,
    },
    PathOutsideParentScope {
        requested_path: String,
    },
}

impl fmt::Debug for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGrantId(reason) => f.debug_tuple("InvalidGrantId").field(reason).finish(),
            Self::TrustEscalation { parent, requested } => f
                .debug_struct("TrustEscalation")
                .field("parent", parent)
                .field("requested", requested)
                .finish(),
            Self::BudgetExceeded => f.write_str("BudgetExceeded"),
            Self::UnsafeJsInteger(field) => f.debug_tuple("UnsafeJsInteger").field(field).finish(),
            Self::TtlExceeded {
                parent_expires_at_ms,
                requested_expires_at_ms,
            } => f
                .debug_struct("TtlExceeded")
                .field("parent_expires_at_ms", parent_expires_at_ms)
                .field("requested_expires_at_ms", requested_expires_at_ms)
                .finish(),
            Self::InvalidPath { side, .. } => f
                .debug_struct("InvalidPath")
                .field("side", side)
                .field("path", &REDACTED_DEBUG)
                .finish(),
            Self::PathOutsideParentScope { .. } => f
                .debug_struct("PathOutsideParentScope")
                .field("requested_path", &REDACTED_DEBUG)
                .finish(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGrantId(reason) => write!(f, "invalid subgrant id: {reason}"),
            Self::TrustEscalation { parent, requested } => write!(
                f,
                "trust escalation denied: requested {requested:?} exceeds parent {parent:?}"
            ),
            Self::BudgetExceeded => {
                f.write_str("budget escalation denied: requested budget exceeds parent envelope")
            }
            Self::UnsafeJsInteger(field) => write!(
                f,
                "grant field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
            ),
            Self::TtlExceeded {
                parent_expires_at_ms,
                requested_expires_at_ms,
            } => write!(
                f,
                "ttl escalation denied: parent expires at {parent_expires_at_ms}, requested {requested_expires_at_ms:?}"
            ),
            Self::InvalidPath { side, .. } => {
                write!(f, "invalid non-root POSIX path in {side}")
            }
            Self::PathOutsideParentScope { .. } => {
                f.write_str("requested path is outside parent allowed_paths")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Monotonically attenuates `parent` into a child [`GrantToken`] according to `req`.
///
/// Enforces:
/// - non-empty trimmed, control-free `requested_grant_id` and `parent.grant_id` distinct from
///   each other;
/// - `req.max_trust <= parent.max_trust`, JS-safe `req.budget <= parent.budget`, and JS-safe
///   `req.expires_at_ms`;
/// - TTL narrowing when `parent.expires_at_ms` is `Some(_)`;
/// - symmetric POSIX non-root path validation on both `parent.allowed_paths` and
///   `req.allowed_paths`, plus fail-closed component containment (`is_path_within_allowed`).
pub fn mint_subgrant(
    parent: &GrantToken,
    req: &SubgrantRequest,
) -> Result<GrantToken, PolicyError> {
    if !is_clean_identifier(&parent.grant_id, MAX_GRANT_ID_LEN) {
        return Err(PolicyError::InvalidGrantId(
            "parent.grant_id must be non-empty, <= 256 bytes, trimmed, and free of control characters".into(),
        ));
    }
    if !is_clean_identifier(&req.requested_grant_id, MAX_GRANT_ID_LEN) {
        return Err(PolicyError::InvalidGrantId(
            "requested_grant_id must be non-empty, <= 256 bytes, trimmed, and free of control characters".into(),
        ));
    }
    if req.requested_grant_id == parent.grant_id {
        return Err(PolicyError::InvalidGrantId(
            "requested_grant_id must differ from parent.grant_id".into(),
        ));
    }
    if !parent.max_trust.can_delegate_to(req.max_trust) {
        return Err(PolicyError::TrustEscalation {
            parent: parent.max_trust,
            requested: req.max_trust,
        });
    }
    if !req.budget.is_js_safe() {
        return Err(PolicyError::UnsafeJsInteger("budget"));
    }
    if let Some(child_exp) = req.expires_at_ms {
        if !is_js_safe_u64(child_exp) {
            return Err(PolicyError::UnsafeJsInteger("expires_at_ms"));
        }
    }
    if !req.budget.is_narrower_or_equal(&parent.budget) {
        return Err(PolicyError::BudgetExceeded);
    }
    if let Some(parent_exp) = parent.expires_at_ms {
        match req.expires_at_ms {
            Some(child_exp) if child_exp <= parent_exp => {}
            other => {
                return Err(PolicyError::TtlExceeded {
                    parent_expires_at_ms: parent_exp,
                    requested_expires_at_ms: other,
                });
            }
        }
    }

    // Symmetrically validate every path in both parent and request before checking containment.
    for p in &parent.allowed_paths {
        if !is_non_root_posix_path(p) {
            return Err(PolicyError::InvalidPath {
                side: "parent.allowed_paths",
                path: p.clone(),
            });
        }
    }
    for c in &req.allowed_paths {
        if !is_non_root_posix_path(c) {
            return Err(PolicyError::InvalidPath {
                side: "request.allowed_paths",
                path: c.clone(),
            });
        }
    }
    // Fail-closed: empty parent.allowed_paths allows only empty req.allowed_paths (never wildcard).
    // Uses the shared iterative POSIX segment trie so server-side checks run in O(total_bytes)
    // time rather than O(P * C) under the guanxid state lock.
    if !req.allowed_paths.is_empty() {
        let allowed_trie = AllowedPathTrie::from_allowed_paths(&parent.allowed_paths);
        for c in &req.allowed_paths {
            if !allowed_trie.allows(c) {
                return Err(PolicyError::PathOutsideParentScope {
                    requested_path: c.clone(),
                });
            }
        }
    }

    Ok(GrantToken {
        grant_id: req.requested_grant_id.clone(),
        parent_grant_id: Some(parent.grant_id.clone()),
        max_trust: req.max_trust,
        allowed_paths: req.allowed_paths.clone(),
        budget: req.budget,
        expires_at_ms: req.expires_at_ms,
    })
}

/// Decision effect returned by Tier-0 policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
    RequireSecUiApproval,
}

/// Structured policy evaluation decision returned by `policy.evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDecision {
    pub effect: PolicyEffect,
    pub reason_code: String,
    pub explanation: String,
    #[serde(default)]
    pub matched_rule: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_budget() -> BudgetEnvelope {
        BudgetEnvelope {
            max_usd_micros: 500_000,
            max_tokens: 100_000,
            max_wall_time_ms: 120_000,
            max_steps: 20,
        }
    }

    fn sample_parent_grant() -> GrantToken {
        GrantToken {
            grant_id: "grant-parent".into(),
            parent_grant_id: None,
            max_trust: TrustLevel::L3,
            allowed_paths: vec!["/repo".into()],
            budget: sample_budget(),
            expires_at_ms: Some(1_734_500_000_000),
        }
    }

    #[test]
    fn posix_path_helpers_enforce_safety_and_boundaries() {
        assert!(is_safe_posix_path("/"));
        assert!(is_safe_posix_path("///"));
        assert!(is_safe_posix_path("/repo/src"));
        assert!(!is_safe_posix_path(""));
        assert!(!is_safe_posix_path("repo/src"));
        assert!(!is_safe_posix_path("/repo/../etc"));
        assert!(!is_safe_posix_path("/repo/./src"));
        assert!(!is_safe_posix_path("/repo\\evil"));
        assert!(!is_safe_posix_path("/repo/\0evil"));
        assert!(!is_safe_posix_path("/repo/\nevil"));
        assert!(!is_safe_posix_path("/repo/\x7fevil"));

        assert!(!is_non_root_posix_path("/"));
        assert!(!is_non_root_posix_path("///"));
        assert!(is_non_root_posix_path("/repo"));
        assert!(is_non_root_posix_path("/repo/"));

        assert!(is_path_within_allowed("/repo", "/repo"));
        assert!(is_path_within_allowed("/repo/sub/file.rs", "/repo"));
        assert!(is_path_within_allowed("/repo//sub", "/repo/"));
        assert!(!is_path_within_allowed("/repo-evil", "/repo"));
        assert!(!is_path_within_allowed("/repo-evil/file.rs", "/repo"));
        assert!(!is_path_within_allowed("/repo/sub", "/"));
        assert!(!is_path_within_allowed("/repo/sub", "///"));
        assert!(!is_path_within_allowed("/", "/repo"));
        assert!(!is_path_within_allowed("/repo/../etc/passwd", "/repo"));
        assert!(!is_path_within_allowed("", "/repo"));
    }

    #[test]
    fn effective_taint_is_fail_closed_across_n_minus_1_combinations() {
        // Legacy payload without taint_level, web_tainted = true -> UntrustedWeb
        let legacy_tainted: PolicyRequestContext =
            serde_json::from_str(r#"{"web_tainted": true, "egress_zone": "zero_egress"}"#).unwrap();
        assert_eq!(legacy_tainted.taint_level, TaintLevel::CleanUserIntent);
        assert_eq!(legacy_tainted.effective_taint(), TaintLevel::UntrustedWeb);

        // Contradictory: web_tainted = true + explicit clean_user_intent -> UntrustedWeb
        let contradictory: PolicyRequestContext = serde_json::from_str(
            r#"{"web_tainted": true, "taint_level": "clean_user_intent", "egress_zone": "zero_egress"}"#,
        )
        .unwrap();
        assert_eq!(contradictory.effective_taint(), TaintLevel::UntrustedWeb);

        // Strictest wins: web_tainted = true + untrusted_external -> UntrustedExternal
        let external_and_web: PolicyRequestContext = serde_json::from_str(
            r#"{"web_tainted": true, "taint_level": "untrusted_external", "egress_zone": "zero_egress"}"#,
        )
        .unwrap();
        assert_eq!(
            external_and_web.effective_taint(),
            TaintLevel::UntrustedExternal
        );

        // web_tainted omitted (false) + untrusted_web -> UntrustedWeb
        let new_only: PolicyRequestContext = serde_json::from_str(
            r#"{"taint_level": "untrusted_web", "egress_zone": "zero_egress"}"#,
        )
        .unwrap();
        assert!(!new_only.web_tainted);
        assert_eq!(new_only.effective_taint(), TaintLevel::UntrustedWeb);

        // Both clean -> CleanUserIntent
        let clean: PolicyRequestContext =
            serde_json::from_str(r#"{"egress_zone": "local_only"}"#).unwrap();
        assert_eq!(clean.effective_taint(), TaintLevel::CleanUserIntent);
    }

    #[test]
    fn policy_request_context_debug_redacts_input_text_preview() {
        let ctx = PolicyRequestContext {
            grant_id: None,
            web_tainted: false,
            taint_level: TaintLevel::CleanUserIntent,
            egress_zone: EgressZone::ZeroEgress,
            worktree_path: None,
            canonical_target_path: None,
            peer_id: None,
            target_origin: None,
            sensitivity_class: None,
            input_field_hint: Some("cc-number".into()),
            input_text_preview: Some("SECRET_PREVIEW_TOKEN_DO_NOT_LOG".into()),
        };
        let dbg = format!("{ctx:?}");
        let dbg_pretty = format!("{ctx:#?}");
        assert!(!dbg.contains("SECRET_PREVIEW_TOKEN_DO_NOT_LOG"));
        assert!(!dbg_pretty.contains("SECRET_PREVIEW_TOKEN_DO_NOT_LOG"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn mint_subgrant_enforces_monotonic_attenuation_and_symmetric_paths() {
        let parent = sample_parent_grant();

        // Valid narrower subgrant
        let ok_req = SubgrantRequest {
            requested_grant_id: "grant-child-1".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/repo/crates".into()],
            budget: BudgetEnvelope {
                max_usd_micros: 100_000,
                max_tokens: 20_000,
                max_wall_time_ms: 30_000,
                max_steps: 5,
            },
            expires_at_ms: Some(1_734_499_000_000),
        };
        let child = mint_subgrant(&parent, &ok_req).expect("valid subgrant");
        assert_eq!(child.parent_grant_id.as_deref(), Some("grant-parent"));
        assert_eq!(child.max_trust, TrustLevel::L2);

        // Empty / padded / control / duplicate grant id
        for bad_id in [
            "",
            "   ",
            " grant-child",
            "grant\nchild",
            "grant\0id",
            "grant-parent",
        ] {
            let mut req = ok_req.clone();
            req.requested_grant_id = bad_id.into();
            assert!(matches!(
                mint_subgrant(&parent, &req),
                Err(PolicyError::InvalidGrantId(_))
            ));
        }
        let mut ctrl_parent = parent.clone();
        ctrl_parent.grant_id = "grant\nparent".into();
        assert!(matches!(
            mint_subgrant(&ctrl_parent, &ok_req),
            Err(PolicyError::InvalidGrantId(_))
        ));
        let mut oversized_parent = parent.clone();
        oversized_parent.grant_id = "g".repeat(MAX_GRANT_ID_LEN + 1);
        assert!(matches!(
            mint_subgrant(&oversized_parent, &ok_req),
            Err(PolicyError::InvalidGrantId(_))
        ));
        let mut oversized_req = ok_req.clone();
        oversized_req.requested_grant_id = "c".repeat(MAX_GRANT_ID_LEN + 1);
        assert!(matches!(
            mint_subgrant(&parent, &oversized_req),
            Err(PolicyError::InvalidGrantId(_))
        ));

        // JS-safe integer enforcement on req.budget and req.expires_at_ms
        let mut unsafe_budget_parent = parent.clone();
        unsafe_budget_parent.budget.max_tokens = u64::MAX;
        let mut unsafe_budget_req = ok_req.clone();
        unsafe_budget_req.budget.max_tokens = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            mint_subgrant(&unsafe_budget_parent, &unsafe_budget_req),
            Err(PolicyError::UnsafeJsInteger("budget"))
        );
        let mut no_ttl_parent = parent.clone();
        no_ttl_parent.expires_at_ms = None;
        let mut unsafe_ttl_req = ok_req.clone();
        unsafe_ttl_req.expires_at_ms = Some(MAX_SAFE_JS_INT + 1);
        assert_eq!(
            mint_subgrant(&no_ttl_parent, &unsafe_ttl_req),
            Err(PolicyError::UnsafeJsInteger("expires_at_ms"))
        );
        // Expired child grant with parent.expires_at_ms: None remains allowed for GRANT_EXPIRED tests
        let mut expired_child_req = ok_req.clone();
        expired_child_req.expires_at_ms = Some(1);
        assert!(mint_subgrant(&no_ttl_parent, &expired_child_req).is_ok());

        // PolicyError::Display and Debug must not echo raw untrusted paths
        let path_canary = "/secret/CANARY_4111_PATH";
        let inv_err = PolicyError::InvalidPath {
            side: "request.allowed_paths",
            path: path_canary.into(),
        };
        assert!(!inv_err.to_string().contains(path_canary));
        assert!(!format!("{inv_err:?}").contains(path_canary));
        assert!(!format!("{inv_err:#?}").contains(path_canary));
        assert!(format!("{inv_err:?}").contains("<redacted>"));
        let out_err = PolicyError::PathOutsideParentScope {
            requested_path: path_canary.into(),
        };
        assert!(!out_err.to_string().contains(path_canary));
        assert!(!format!("{out_err:?}").contains(path_canary));
        assert!(!format!("{out_err:#?}").contains(path_canary));
        assert!(format!("{out_err:?}").contains("<redacted>"));

        // Trust escalation
        let mut req = ok_req.clone();
        req.max_trust = TrustLevel::L4;
        assert!(matches!(
            mint_subgrant(&parent, &req),
            Err(PolicyError::TrustEscalation { .. })
        ));

        // Budget escalation
        let mut req = ok_req.clone();
        req.budget.max_steps = 21;
        assert!(matches!(
            mint_subgrant(&parent, &req),
            Err(PolicyError::BudgetExceeded)
        ));

        // TTL missing or exceeded when parent has TTL
        let mut req = ok_req.clone();
        req.expires_at_ms = None;
        assert!(matches!(
            mint_subgrant(&parent, &req),
            Err(PolicyError::TtlExceeded { .. })
        ));
        req.expires_at_ms = Some(1_734_500_000_001);
        assert!(matches!(
            mint_subgrant(&parent, &req),
            Err(PolicyError::TtlExceeded { .. })
        ));

        // Prefix confusion / traversal / root / backslash / empty path
        for bad_path in [
            "/repo-evil",
            "/repo/../etc",
            "/repo/./a",
            "/",
            "///",
            "/repo\\a",
            "",
        ] {
            let mut req = ok_req.clone();
            req.allowed_paths = vec![bad_path.into()];
            assert!(
                mint_subgrant(&parent, &req).is_err(),
                "expected rejection for child path {bad_path:?}"
            );
        }

        // Symmetric check: invalid parent path rejected even when req.allowed_paths is empty
        let mut bad_parent = parent.clone();
        bad_parent.allowed_paths = vec!["/".into()];
        let mut empty_req = ok_req.clone();
        empty_req.allowed_paths = vec![];
        assert!(matches!(
            mint_subgrant(&bad_parent, &empty_req),
            Err(PolicyError::InvalidPath {
                side: "parent.allowed_paths",
                ..
            })
        ));

        // Fail-closed: empty parent.allowed_paths allows only empty child allowed_paths
        let mut no_path_parent = parent.clone();
        no_path_parent.allowed_paths = vec![];
        assert!(mint_subgrant(&no_path_parent, &empty_req).is_ok());
        assert!(matches!(
            mint_subgrant(&no_path_parent, &ok_req),
            Err(PolicyError::PathOutsideParentScope { .. })
        ));
    }

    #[test]
    fn allowed_paths_trie_matches_pairwise_reference_and_scales_linearly_in_mint_subgrant() {
        use std::time::{Duration, Instant};

        fn reference_attenuated(child: &[String], parent: &[String]) -> bool {
            child
                .iter()
                .all(|c| parent.iter().any(|p| is_path_within_allowed(c, p)))
        }

        let parent_sets: Vec<Vec<String>> = vec![
            vec![],
            vec!["/".into()],
            vec!["/repo".into()],
            vec!["/repo/".into(), "/repo//sub".into()],
            vec!["/repo/sub".into(), "/repo".into()],
            vec!["/a/b".into(), "/a/b/c".into(), "/x/y/".into()],
            vec!["/repo".into(), "/invalid/../path".into()],
        ];
        let child_sets: Vec<Vec<String>> = vec![
            vec![],
            vec!["/".into()],
            vec!["/repo".into()],
            vec!["/repo/".into(), "/repo//sub/file.rs".into()],
            vec!["/repo-evil".into()],
            vec!["/repo/sub".into(), "/repo-evil/sub".into()],
            vec!["/a/b/c/d".into(), "/x/y/z".into()],
            vec!["/a".into()],
            vec!["/repo/../etc".into()],
        ];

        for p_set in &parent_sets {
            let p_all_valid = p_set.iter().all(|p| is_non_root_posix_path(p));
            for c_set in &child_sets {
                let c_all_valid = c_set.iter().all(|c| is_non_root_posix_path(c));
                let expected = reference_attenuated(c_set, p_set);
                assert_eq!(
                    allowed_paths_are_attenuated(c_set, p_set),
                    expected,
                    "trie vs pairwise mismatch for child={c_set:?} parent={p_set:?}"
                );

                // Verify mint_subgrant matches pairwise reference whenever all paths are valid
                // and rejects symmetrically with InvalidPath when either side has an invalid path.
                let mut parent_grant = sample_parent_grant();
                parent_grant.allowed_paths = p_set.clone();
                let req = SubgrantRequest {
                    requested_grant_id: "grant-equiv".into(),
                    max_trust: TrustLevel::L2,
                    allowed_paths: c_set.clone(),
                    budget: sample_budget(),
                    expires_at_ms: parent_grant.expires_at_ms,
                };
                match mint_subgrant(&parent_grant, &req) {
                    Ok(_) => assert!(
                        p_all_valid && c_all_valid && expected,
                        "mint_subgrant unexpectedly accepted child={c_set:?} parent={p_set:?}"
                    ),
                    Err(PolicyError::InvalidPath { side, .. }) => {
                        if !p_all_valid {
                            assert_eq!(side, "parent.allowed_paths");
                        } else {
                            assert!(!c_all_valid);
                            assert_eq!(side, "request.allowed_paths");
                        }
                    }
                    Err(PolicyError::PathOutsideParentScope { requested_path }) => {
                        assert!(p_all_valid && c_all_valid && !expected);
                        assert!(
                            !p_set
                                .iter()
                                .any(|p| is_path_within_allowed(&requested_path, p)),
                            "reported path must actually be outside parent scope"
                        );
                    }
                    Err(other) => panic!("unexpected PolicyError: {other:?}"),
                }
            }
        }

        // Large directory stress test directly through mint_subgrant: 2,000 parent dirs x 50,000
        // child dirs hitting the last parent entry (worst case for O(P * C) pairwise loops).
        let parent_2k: Vec<String> = (0..2_000)
            .map(|i| format!("/workspace/svc-{i:04}"))
            .collect();
        let mut child_50k: Vec<String> = vec!["/workspace/svc-1999/sub/file".to_owned(); 50_000];
        let mut big_parent = sample_parent_grant();
        big_parent.allowed_paths = parent_2k;
        let big_req = SubgrantRequest {
            requested_grant_id: "grant-big-ok".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: child_50k.clone(),
            budget: sample_budget(),
            expires_at_ms: big_parent.expires_at_ms,
        };
        let t0 = Instant::now();
        assert!(mint_subgrant(&big_parent, &big_req).is_ok());
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "2k x 50k mint_subgrant took too long: {:?}",
            t0.elapsed()
        );

        if let Some(last) = child_50k.last_mut() {
            *last = "/workspace/svc-2000/sub/file".to_owned();
        }
        let big_req_err = SubgrantRequest {
            requested_grant_id: "grant-big-err".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: child_50k,
            budget: sample_budget(),
            expires_at_ms: big_parent.expires_at_ms,
        };
        let t1 = Instant::now();
        assert!(matches!(
            mint_subgrant(&big_parent, &big_req_err),
            Err(PolicyError::PathOutsideParentScope { .. })
        ));
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "2k x 50k negative mint_subgrant took too long: {:?}",
            t1.elapsed()
        );
    }

    #[test]
    fn wire_names_for_policy_enums() {
        assert_eq!(serde_json::to_string(&TrustLevel::L0).unwrap(), r#""L0""#);
        assert_eq!(serde_json::to_string(&TrustLevel::L4).unwrap(), r#""L4""#);
        assert_eq!(
            serde_json::to_string(&PolicyEffect::RequireSecUiApproval).unwrap(),
            r#""require_sec_ui_approval""#
        );
        assert_eq!(
            serde_json::to_string(&ActionClass::ReversibleWorktree).unwrap(),
            r#""reversible_worktree""#
        );
        assert_eq!(
            serde_json::to_string(&EgressZone::AllowlistedExternal).unwrap(),
            r#""allowlisted_external""#
        );

        let envelope = ActionEnvelope {
            action_id: "act-1".into(),
            task_id: TaskId::new("task-1").unwrap(),
            action_class: ActionClass::ReversibleWorktree,
            required_trust: TrustLevel::L2,
            target_resource: "/repo/src/lib.rs".into(),
            vault_refs: vec![VaultRef::parse("vault://github/token").unwrap()],
            context: PolicyRequestContext {
                grant_id: Some("grant-parent".into()),
                web_tainted: false,
                taint_level: TaintLevel::CleanUserIntent,
                egress_zone: EgressZone::ZeroEgress,
                worktree_path: Some("/repo".into()),
                canonical_target_path: Some("/repo/src/lib.rs".into()),
                peer_id: None,
                target_origin: None,
                sensitivity_class: None,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: "abc123".into(),
        };
        assert_eq!(
            serde_json::from_str::<ActionEnvelope>(&serde_json::to_string(&envelope).unwrap())
                .unwrap(),
            envelope
        );

        let grant = sample_parent_grant();
        assert_eq!(
            serde_json::from_str::<GrantToken>(&serde_json::to_string(&grant).unwrap()).unwrap(),
            grant
        );

        let decision = PolicyDecision {
            effect: PolicyEffect::RequireSecUiApproval,
            reason_code: "L4_BIOMETRIC_REQUIRED".into(),
            explanation: "Biometric approval needed".into(),
            matched_rule: Some("cedar::l4_gate".into()),
        };
        assert_eq!(
            serde_json::from_str::<PolicyDecision>(&serde_json::to_string(&decision).unwrap())
                .unwrap(),
            decision
        );
    }
}
