//! Read-only trusted fact providers, action-level security floors, and SecUI parameter binding
//! records consumed by [`super::DecisionPolicyEvaluator`] (`#85`, `ADR-0008`, `ADR-0009`).
//!
//! Client fields in `ActionEnvelope` never prove ownership, project membership, authority,
//! canonical paths, risk level, or source cleanliness on their own.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::policy::{
    ActionClass, BudgetEnvelope, EgressZone, GrantToken, TaintLevel, TrustLevel,
};
use guanxi_contract::task_handoff::TaskId;
use guanxi_contract::vault_ipc::{
    DataSensitivityClass, DomainTrustBinding, PeerTrustScope, SecUiApproval,
};
use guanxi_contract::MAX_SAFE_JS_INT;

use super::crypto::{to_lower_hex, CanonicalWriter};

const SECUI_BINDING_DOMAIN: &[u8] = b"guanxi.secui.binding.v1\0";
const SECUI_INPUT_BINDING_DOMAIN: &[u8] = b"guanxi.secui.input_binding.v1\0";

/// Trusted owner, profile, project, and peer identity resolved from a verified channel (`ADR-0008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerContext {
    pub user_id: String,
    pub profile_id: String,
    pub project_id: Option<String>,
    pub membership_revision: u64,
    pub peer_id: Option<String>,
    pub is_owner_local: bool,
}

/// Read-only identity provider resolving authenticated ownership for a task.
pub trait IdentityProvider: Send + Sync {
    fn resolve_identity(&self, task_id: &TaskId) -> Option<OwnerContext>;
}

/// Trusted grant record associated with an owner/profile/project boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    pub grant: GrantToken,
    pub owner_user_id: String,
    pub profile_id: String,
    pub project_id: Option<String>,
    pub revoked: bool,
}

/// Read-only grant lookup provider (`#86` owns `mint_subgrant` and full chain verification).
pub trait GrantProvider: Send + Sync {
    fn get_grant(&self, grant_id: &str) -> Option<GrantRecord>;
}

/// Trusted read-only destination trust binding paired with already-consumed spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainBindingRecord {
    pub binding: DomainTrustBinding,
    pub cumulative_spent: BudgetEnvelope,
    pub owner_user_id: String,
    pub profile_id: String,
}

/// Read-only lookup provider for `DomainTrustBinding` records (`#104` owns transactional reserve).
pub trait DomainTrustProvider: Send + Sync {
    fn find_binding(
        &self,
        origin: &str,
        owner_user_id: &str,
        profile_id: &str,
    ) -> Option<DomainBindingRecord>;
}

/// Trusted facts describing an outbound domain dispatch evaluated against `DomainTrustBinding`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainDispatchFacts {
    pub target_origin: String,
    pub method: String,
    pub path: String,
    pub sensitivity_class: DataSensitivityClass,
    pub policy_sha256: String,
    pub request_budget: BudgetEnvelope,
    pub peer_scope: PeerTrustScope,
}

/// Native SecUI approval record bound to exact action parameters, generation, and revocation epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecUiApprovalRecord {
    pub approval: SecUiApproval,
    pub action_sha256: String,
    pub target_descriptor: String,
    pub bound_generation: u64,
    pub bound_revocation_epoch: u64,
    pub expires_at_ms: u64,
}

/// Read-only lookup provider for post-`Allow` `SecUiApproval` records (`#37` owns native UI).
pub trait SecUiApprovalProvider: Send + Sync {
    fn get_approval(&self, approval_id: &str) -> Option<SecUiApprovalRecord>;
}

/// File operation intent governing `target_guard` symlink/handle checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAccessIntent {
    ReadOnly,
    WriteExisting,
    CreateNew,
}

impl FileAccessIntent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::WriteExisting => "write_existing",
            Self::CreateNew => "create_new",
        }
    }
}

/// Server-resolved trusted facts for a single action evaluation.
///
/// Missing fields fail closed; `model_id` is informational only and never relaxes taint checks.
#[derive(Debug, Clone)]
pub struct TrustedActionFacts {
    pub trusted_grant_id: Option<String>,
    pub trusted_action_class: Option<ActionClass>,
    pub trusted_required_trust: Option<TrustLevel>,
    pub trusted_egress_zone: Option<EgressZone>,
    pub trusted_taint_level: Option<TaintLevel>,
    pub taint_fact_present: bool,
    pub trusted_sensitivity_class: Option<DataSensitivityClass>,
    pub trusted_target_path: Option<PathBuf>,
    pub trusted_worktree_root: Option<PathBuf>,
    pub trusted_target_origin: Option<String>,
    pub trusted_input_field_hint: Option<String>,
    pub trusted_input_text_preview: Option<String>,
    pub file_intent: Option<FileAccessIntent>,
    pub domain_dispatch: Option<DomainDispatchFacts>,
    pub approval_id: Option<String>,
    pub model_id: Option<String>,
    pub expected_generation: Option<u64>,
    pub deadline_ms: Option<u64>,
    pub mode: super::AuthorizationMode,
    pub effect_state: super::EffectState,
}

impl Default for TrustedActionFacts {
    fn default() -> Self {
        Self {
            trusted_grant_id: None,
            trusted_action_class: None,
            trusted_required_trust: None,
            trusted_egress_zone: None,
            trusted_taint_level: None,
            taint_fact_present: false,
            trusted_sensitivity_class: None,
            trusted_target_path: None,
            trusted_worktree_root: None,
            trusted_target_origin: None,
            trusted_input_field_hint: None,
            trusted_input_text_preview: None,
            file_intent: None,
            domain_dispatch: None,
            approval_id: None,
            model_id: None,
            expected_generation: None,
            deadline_ms: None,
            mode: super::AuthorizationMode::Standard,
            effect_state: super::EffectState::NotStarted,
        }
    }
}

/// Read-only provider supplying server-verified facts for an incoming `ActionEnvelope`.
pub trait ActionFactsProvider: Send + Sync {
    fn resolve_facts(
        &self,
        envelope: &guanxi_contract::policy::ActionEnvelope,
    ) -> Option<TrustedActionFacts>;
}

/// Monotonic wall-clock source (`ms` since UNIX epoch, capped to JS-safe integer range).
pub trait PolicyClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Default system wall-clock implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPolicyClock;

impl PolicyClock for SystemPolicyClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(MAX_SAFE_JS_INT))
            .unwrap_or(0)
            .min(MAX_SAFE_JS_INT)
    }
}

/// Minimum required [`TrustLevel`] floor for every [`ActionClass`] (`ADR-0002`, `ADR-0009`).
pub const fn min_trust_for_action_class(cls: ActionClass) -> TrustLevel {
    match cls {
        ActionClass::ReadOnly => TrustLevel::L0,
        ActionClass::DraftLocal => TrustLevel::L1,
        ActionClass::ReversibleWorktree => TrustLevel::L2,
        ActionClass::BrowserInput => TrustLevel::L2,
        ActionClass::ExternalWrite => TrustLevel::L3,
        ActionClass::CriticalBiometric => TrustLevel::L4,
    }
}

/// Strictness rank for [`TaintLevel`].
pub const fn taint_rank(taint: TaintLevel) -> u8 {
    match taint {
        TaintLevel::CleanUserIntent => 0,
        TaintLevel::UntrustedWeb => 1,
        TaintLevel::UntrustedExternal => 2,
    }
}

/// Returns the stricter of two taint levels (`UntrustedExternal > UntrustedWeb > CleanUserIntent`).
pub const fn strictest_taint(a: TaintLevel, b: TaintLevel) -> TaintLevel {
    if taint_rank(a) >= taint_rank(b) {
        a
    } else {
        b
    }
}

/// Strictness rank for [`EgressZone`].
pub const fn egress_rank(zone: EgressZone) -> u8 {
    match zone {
        EgressZone::ZeroEgress => 0,
        EgressZone::LocalOnly => 1,
        EgressZone::SecretVault => 2,
        EgressZone::AllowlistedExternal => 3,
        EgressZone::PublicWeb => 4,
    }
}

/// Returns the wider/riskier egress zone so client claims can never downgrade egress.
pub const fn strictest_egress(a: EgressZone, b: EgressZone) -> EgressZone {
    if egress_rank(a) >= egress_rank(b) {
        a
    } else {
        b
    }
}

/// Canonical parameter snapshot hashed into `SecUiApproval.action_sha256` bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecUiBindingParams<'a> {
    pub user_id: &'a str,
    pub profile_id: &'a str,
    pub project_id: Option<&'a str>,
    pub membership_revision: u64,
    pub peer_id: Option<&'a str>,
    pub is_owner_local: bool,
    pub grant_id: &'a str,
    pub action_id: &'a str,
    pub action_class: ActionClass,
    pub required_trust: TrustLevel,
    pub egress_zone: EgressZone,
    pub effective_taint: TaintLevel,
    pub target_descriptor: &'a str,
    pub sensitivity_class: Option<DataSensitivityClass>,
    pub vault_refs: &'a [String],
    pub request_budget: Option<BudgetEnvelope>,
    pub input_binding_sha256: Option<&'a str>,
    pub generation: u64,
    pub revocation_epoch: u64,
    pub policy_bundle_sha256: &'a str,
}

/// Computes the deterministic lowercase hex SHA-256 digest binding client and trusted input
/// hints/previews for `SecUiApproval` without exposing plaintext to Cedar or logs.
pub fn compute_input_binding_sha256(
    client_input_field_hint: Option<&str>,
    client_input_text_preview: Option<&str>,
    trusted_input_field_hint: Option<&str>,
    trusted_input_text_preview: Option<&str>,
) -> String {
    let mut w = CanonicalWriter::new(SECUI_INPUT_BINDING_DOMAIN);
    for value in [
        client_input_field_hint,
        client_input_text_preview,
        trusted_input_field_hint,
        trusted_input_text_preview,
    ] {
        match value {
            Some(s) => {
                w.write_bool(true);
                w.write_str(s);
            }
            None => w.write_bool(false),
        }
    }
    to_lower_hex(&w.finish_sha256())
}

/// Computes the deterministic lowercase hex SHA-256 binding digest for a `SecUiApproval`.
///
/// Any change to target, parameters, policy generation/digest, owner, project, or revocation epoch
/// produces a distinct digest and invalidates previously issued approvals.
pub fn compute_secui_binding_sha256(params: &SecUiBindingParams<'_>) -> String {
    let mut w = CanonicalWriter::new(SECUI_BINDING_DOMAIN);
    w.write_str(params.user_id);
    w.write_str(params.profile_id);
    match params.project_id {
        Some(p) => {
            w.write_bool(true);
            w.write_str(p);
        }
        None => w.write_bool(false),
    }
    w.write_u64(params.membership_revision);
    match params.peer_id {
        Some(p) => {
            w.write_bool(true);
            w.write_str(p);
        }
        None => w.write_bool(false),
    }
    w.write_bool(params.is_owner_local);
    w.write_str(params.grant_id);
    w.write_str(params.action_id);
    w.write_str(super::authorizer::action_class_str(params.action_class));
    w.write_u64(u64::from(params.required_trust as u8));
    w.write_u64(u64::from(egress_rank(params.egress_zone)));
    w.write_u64(u64::from(taint_rank(params.effective_taint)));
    w.write_str(params.target_descriptor);
    match params.sensitivity_class {
        Some(cls) => {
            w.write_bool(true);
            w.write_str(&serde_json::to_string(&cls).unwrap_or_default());
        }
        None => w.write_bool(false),
    }
    let mut refs: Vec<&str> = params.vault_refs.iter().map(String::as_str).collect();
    refs.sort_unstable();
    w.write_u64(refs.len() as u64);
    for r in refs {
        w.write_str(r);
    }
    match params.request_budget {
        Some(b) => {
            w.write_bool(true);
            w.write_u64(b.max_usd_micros);
            w.write_u64(b.max_tokens);
            w.write_u64(b.max_wall_time_ms);
            w.write_u64(u64::from(b.max_steps));
        }
        None => w.write_bool(false),
    }
    match params.input_binding_sha256 {
        Some(digest) => {
            w.write_bool(true);
            w.write_str(digest);
        }
        None => w.write_bool(false),
    }
    w.write_u64(params.generation);
    w.write_u64(params.revocation_epoch);
    w.write_str(params.policy_bundle_sha256);
    to_lower_hex(&w.finish_sha256())
}
