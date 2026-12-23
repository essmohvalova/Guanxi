//! Read-only synthetic providers implementing the `#85` adapter traits for Profile 2 and
//! Profile 5a (`DecisionPolicyEvaluator`), with zero `MockEngine` usage.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, GrantToken, PolicyRequestContext,
    TaintLevel, TrustLevel,
};
use guanxi_contract::task_handoff::TaskId;
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};
use guanxid::authorization::{
    ActionFactsProvider, DomainBindingRecord, DomainTrustProvider, GrantProvider, GrantRecord,
    IdentityProvider, OwnerContext, PolicyClock, SecUiApprovalProvider, SecUiApprovalRecord,
    TrustedActionFacts,
};

use crate::policies::{BENCH_NOW_MS, BENCH_ONE_HOUR_MS};

pub struct FixedClock(pub AtomicU64);

impl FixedClock {
    pub fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }
}

impl PolicyClock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub struct StaticIdentityProvider {
    owner: OwnerContext,
}

impl StaticIdentityProvider {
    pub fn local_owner() -> Self {
        Self {
            owner: OwnerContext {
                user_id: "user-bench".to_owned(),
                profile_id: "profile-bench".to_owned(),
                project_id: Some("proj-bench".to_owned()),
                membership_revision: 1,
                peer_id: None,
                is_owner_local: true,
            },
        }
    }
}

impl IdentityProvider for StaticIdentityProvider {
    fn resolve_identity(&self, _task_id: &TaskId) -> Option<OwnerContext> {
        Some(self.owner.clone())
    }
}

pub struct MapGrantProvider {
    entries: RwLock<BTreeMap<String, GrantRecord>>,
}

impl MapGrantProvider {
    pub fn with_grant(grant_id: &str, allowed_paths: Vec<String>) -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
            grant_id.to_owned(),
            GrantRecord {
                grant: GrantToken {
                    grant_id: grant_id.to_owned(),
                    parent_grant_id: None,
                    max_trust: TrustLevel::L4,
                    allowed_paths,
                    budget: sample_budget(10_000_000, 1_000_000, 600_000, 1_000),
                    expires_at_ms: Some(BENCH_NOW_MS + 24 * BENCH_ONE_HOUR_MS),
                },
                owner_user_id: "user-bench".to_owned(),
                profile_id: "profile-bench".to_owned(),
                project_id: Some("proj-bench".to_owned()),
                revoked: false,
            },
        );
        Self {
            entries: RwLock::new(entries),
        }
    }
}

impl GrantProvider for MapGrantProvider {
    fn get_grant(&self, grant_id: &str) -> Option<GrantRecord> {
        self.entries.read().ok()?.get(grant_id).cloned()
    }
}

pub struct MapDomainProvider {
    entries: RwLock<BTreeMap<String, DomainBindingRecord>>,
}

impl MapDomainProvider {
    pub fn with_api_binding(policy_sha256: &str) -> Self {
        let mut entries = BTreeMap::new();
        let origin = "https://api.example.com".to_owned();
        entries.insert(
            origin.clone(),
            DomainBindingRecord {
                binding: DomainTrustBinding {
                    binding_id: "bind-bench-api".to_owned(),
                    origin,
                    peer_scope: PeerTrustScope::OwnerLocalOnly,
                    allowed_classes: vec![DataSensitivityClass::SecretCredential],
                    allowed_methods: vec!["POST".to_owned()],
                    path_prefixes: vec!["/v1/submit".to_owned()],
                    max_budget: Some(sample_budget(1_000_000, 500_000, 60_000, 10)),
                    approved_by: "touch_id".to_owned(),
                    verified_at_ms: BENCH_NOW_MS - 10_000,
                    expires_at_ms: Some(BENCH_NOW_MS + 24 * BENCH_ONE_HOUR_MS),
                    policy_sha256: Some(policy_sha256.to_owned()),
                    revoked: false,
                },
                cumulative_spent: sample_budget(0, 0, 0, 0),
                owner_user_id: "user-bench".to_owned(),
                profile_id: "profile-bench".to_owned(),
            },
        );
        Self {
            entries: RwLock::new(entries),
        }
    }
}

impl DomainTrustProvider for MapDomainProvider {
    fn find_binding(
        &self,
        origin: &str,
        _owner_user_id: &str,
        _profile_id: &str,
    ) -> Option<DomainBindingRecord> {
        self.entries.read().ok()?.get(origin).cloned()
    }
}

pub struct EmptySecUiProvider;

impl SecUiApprovalProvider for EmptySecUiProvider {
    fn get_approval(&self, _approval_id: &str) -> Option<SecUiApprovalRecord> {
        None
    }
}

/// Dedicated single-worker facts provider avoiding cross-thread lock contention in Profile 2.
#[derive(Default)]
pub struct WorkerFactsProvider {
    current: Mutex<Option<TrustedActionFacts>>,
}

impl WorkerFactsProvider {
    pub fn set(&self, facts: Option<TrustedActionFacts>) {
        if let Ok(mut guard) = self.current.lock() {
            *guard = facts;
        }
    }
}

impl ActionFactsProvider for WorkerFactsProvider {
    fn resolve_facts(&self, _envelope: &ActionEnvelope) -> Option<TrustedActionFacts> {
        self.current.lock().ok()?.clone()
    }
}

pub fn sample_budget(usd: u64, tokens: u64, wall_ms: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd,
        max_tokens: tokens,
        max_wall_time_ms: wall_ms,
        max_steps: steps,
    }
}

pub fn make_envelope(
    action_id: &str,
    task_id: &str,
    action_class: ActionClass,
    required_trust: TrustLevel,
    target_resource: &str,
    egress_zone: EgressZone,
    taint_level: TaintLevel,
) -> ActionEnvelope {
    ActionEnvelope {
        action_id: action_id.to_owned(),
        task_id: TaskId::new(task_id).expect("valid task id"),
        action_class,
        required_trust,
        target_resource: target_resource.to_owned(),
        vault_refs: vec![],
        context: PolicyRequestContext {
            grant_id: Some("grant-bench".to_owned()),
            web_tainted: taint_level != TaintLevel::CleanUserIntent,
            taint_level,
            egress_zone,
            worktree_path: None,
            canonical_target_path: None,
            peer_id: None,
            target_origin: None,
            sensitivity_class: None,
            input_field_hint: None,
            input_text_preview: None,
        },
        action_sha256: "b".repeat(64),
    }
}
