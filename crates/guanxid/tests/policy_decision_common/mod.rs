//! Shared read-only test providers and fixture helpers for `#85` `policy_decision*` tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, GrantToken, PolicyRequestContext,
    TaintLevel, TrustLevel,
};
use guanxi_contract::task_handoff::TaskId;
use guanxi_contract::vault_ipc::{
    DataSensitivityClass, DomainTrustBinding, PeerTrustScope, SecUiApproval,
};
use guanxid::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    ActionFactsProvider, CedarAuthorizer, DecisionEvaluation, DecisionPolicyEvaluator,
    DomainBindingRecord, DomainDispatchFacts, DomainTrustProvider, GrantProvider, GrantRecord,
    IdentityProvider, InMemoryAuditSink, OwnerContext, PolicyClock, PolicyStore,
    SecUiApprovalProvider, SecUiApprovalRecord, SecretKey, TrustedActionFacts,
};

pub const NOW_MS: u64 = 1_766_500_000_000;
pub const ONE_HOUR_MS: u64 = 3_600_000;
pub const TEST_ISSUER: &str = "guanxi-decision-test";
pub const TEST_KEY_ID: &str = "key-decision-1";

pub fn test_secret() -> SecretKey {
    SecretKey::new(b"synthetic-decision-key-32-bytes!".to_vec()).expect("valid key")
}

pub struct FixedClock(pub AtomicU64);

impl FixedClock {
    pub fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    pub fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl PolicyClock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
pub struct MapIdentityProvider {
    entries: Mutex<BTreeMap<String, OwnerContext>>,
}

impl MapIdentityProvider {
    pub fn insert(&self, task_id: &str, ctx: OwnerContext) {
        self.entries
            .lock()
            .expect("lock")
            .insert(task_id.to_owned(), ctx);
    }
}

impl IdentityProvider for MapIdentityProvider {
    fn resolve_identity(&self, task_id: &TaskId) -> Option<OwnerContext> {
        self.entries
            .lock()
            .expect("lock")
            .get(task_id.as_str())
            .cloned()
    }
}

#[derive(Default)]
pub struct MapGrantProvider {
    entries: Mutex<BTreeMap<String, GrantRecord>>,
}

impl MapGrantProvider {
    pub fn insert(&self, rec: GrantRecord) {
        self.entries
            .lock()
            .expect("lock")
            .insert(rec.grant.grant_id.clone(), rec);
    }
}

impl GrantProvider for MapGrantProvider {
    fn get_grant(&self, grant_id: &str) -> Option<GrantRecord> {
        self.entries.lock().expect("lock").get(grant_id).cloned()
    }
}

#[derive(Default)]
pub struct MapDomainProvider {
    entries: Mutex<BTreeMap<String, DomainBindingRecord>>,
}

impl MapDomainProvider {
    pub fn insert(&self, rec: DomainBindingRecord) {
        self.entries
            .lock()
            .expect("lock")
            .insert(rec.binding.origin.clone(), rec);
    }
}

impl DomainTrustProvider for MapDomainProvider {
    fn find_binding(
        &self,
        origin: &str,
        _owner_user_id: &str,
        _profile_id: &str,
    ) -> Option<DomainBindingRecord> {
        self.entries.lock().expect("lock").get(origin).cloned()
    }
}

#[derive(Default)]
pub struct MapSecUiProvider {
    entries: Mutex<BTreeMap<String, SecUiApprovalRecord>>,
    calls: AtomicUsize,
}

impl MapSecUiProvider {
    pub fn insert(&self, rec: SecUiApprovalRecord) {
        self.entries
            .lock()
            .expect("lock")
            .insert(rec.approval.approval_id.clone(), rec);
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SecUiApprovalProvider for MapSecUiProvider {
    fn get_approval(&self, approval_id: &str) -> Option<SecUiApprovalRecord> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.entries.lock().expect("lock").get(approval_id).cloned()
    }
}

#[derive(Default)]
pub struct SingleFactsProvider {
    current: Mutex<Option<TrustedActionFacts>>,
}

impl SingleFactsProvider {
    pub fn set(&self, facts: Option<TrustedActionFacts>) {
        *self.current.lock().expect("lock") = facts;
    }
}

impl ActionFactsProvider for SingleFactsProvider {
    fn resolve_facts(&self, _envelope: &ActionEnvelope) -> Option<TrustedActionFacts> {
        self.current.lock().expect("lock").clone()
    }
}

pub struct TestExecutor {
    pub calls: AtomicUsize,
}

impl TestExecutor {
    pub fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    pub fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn run_if_allowed(&self, eval: &DecisionEvaluation) {
        if eval.outcome.allow_execution {
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn write_if_allowed(
        &self,
        eval: DecisionEvaluation,
        payload: &[u8],
    ) -> Result<bool, guanxid::authorization::TargetError> {
        if !eval.outcome.allow_execution {
            return Ok(false);
        }
        let target = eval
            .verified_target
            .expect("file Allow must carry VerifiedTarget");
        self.calls.fetch_add(1, Ordering::SeqCst);
        target.write_all(payload)?;
        Ok(true)
    }
}

pub struct TestHarness {
    pub store: Arc<PolicyStore>,
    pub audit: Arc<InMemoryAuditSink>,
    pub authorizer: Arc<CedarAuthorizer>,
    pub identity: Arc<MapIdentityProvider>,
    pub grants: Arc<MapGrantProvider>,
    pub domains: Arc<MapDomainProvider>,
    pub secui: Arc<MapSecUiProvider>,
    pub facts: Arc<SingleFactsProvider>,
    pub clock: Arc<FixedClock>,
    pub evaluator: DecisionPolicyEvaluator,
    pub active_bundle_sha256: String,
    pub active_generation: u64,
}

impl TestHarness {
    pub fn new() -> Self {
        let store = Arc::new(PolicyStore::new_in_memory());
        let audit = Arc::new(InMemoryAuditSink::default());
        let candidate = standard_policy_bundle_candidate(
            "decision-v1",
            1,
            TEST_ISSUER,
            TEST_KEY_ID,
            &test_secret(),
            NOW_MS - 1_000,
            NOW_MS + ONE_HOUR_MS,
        );
        let cfg = standard_trusted_policy_config(
            TEST_ISSUER,
            TEST_KEY_ID,
            test_secret(),
            NOW_MS,
            24 * ONE_HOUR_MS,
        );
        let validated = stage_and_validate(&cfg, candidate).expect("16-rule bundle must validate");
        let gen = store.publish(validated, NOW_MS).expect("publish v1");
        let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&store), audit.clone()));
        let identity = Arc::new(MapIdentityProvider::default());
        let grants = Arc::new(MapGrantProvider::default());
        let domains = Arc::new(MapDomainProvider::default());
        let secui = Arc::new(MapSecUiProvider::default());
        let facts = Arc::new(SingleFactsProvider::default());
        let clock = Arc::new(FixedClock::new(NOW_MS));
        let evaluator = DecisionPolicyEvaluator::with_clock(
            Arc::clone(&authorizer),
            identity.clone(),
            grants.clone(),
            domains.clone(),
            secui.clone(),
            facts.clone(),
            clock.clone(),
        );
        identity.insert("task-1", owner_local());
        Self {
            store,
            audit,
            authorizer,
            identity,
            grants,
            domains,
            secui,
            facts,
            clock,
            evaluator,
            active_bundle_sha256: gen.bundle_sha256.clone(),
            active_generation: gen.generation,
        }
    }

    pub fn publish_next(&self, version: &str, sequence: u64) -> (u64, String) {
        let candidate = standard_policy_bundle_candidate(
            version,
            sequence,
            TEST_ISSUER,
            TEST_KEY_ID,
            &test_secret(),
            NOW_MS - 1_000,
            NOW_MS + ONE_HOUR_MS,
        );
        let cfg = standard_trusted_policy_config(
            TEST_ISSUER,
            TEST_KEY_ID,
            test_secret(),
            NOW_MS,
            24 * ONE_HOUR_MS,
        );
        let validated = stage_and_validate(&cfg, candidate).expect("bundle validates");
        let gen = self.store.publish(validated, NOW_MS).expect("publish next");
        (gen.generation, gen.bundle_sha256.clone())
    }
}

pub fn owner_local() -> OwnerContext {
    OwnerContext {
        user_id: "user-alice".to_owned(),
        profile_id: "profile-main".to_owned(),
        project_id: Some("proj-1".to_owned()),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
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

pub fn grant_record(
    grant_id: &str,
    max_trust: TrustLevel,
    allowed_paths: Vec<String>,
    expires_at_ms: Option<u64>,
) -> GrantRecord {
    GrantRecord {
        grant: GrantToken {
            grant_id: grant_id.to_owned(),
            parent_grant_id: None,
            max_trust,
            allowed_paths,
            budget: sample_budget(10_000_000, 1_000_000, 600_000, 100),
            expires_at_ms,
        },
        owner_user_id: "user-alice".to_owned(),
        profile_id: "profile-main".to_owned(),
        project_id: Some("proj-1".to_owned()),
        revoked: false,
    }
}

pub fn make_envelope(
    action_id: &str,
    action_class: ActionClass,
    required_trust: TrustLevel,
    target_resource: &str,
    egress_zone: EgressZone,
    taint_level: TaintLevel,
    web_tainted: bool,
) -> ActionEnvelope {
    ActionEnvelope {
        action_id: action_id.to_owned(),
        task_id: TaskId::new("task-1").expect("task id"),
        action_class,
        required_trust,
        target_resource: target_resource.to_owned(),
        vault_refs: vec![],
        context: PolicyRequestContext {
            grant_id: Some("grant-1".to_owned()),
            web_tainted,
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
        action_sha256: "a".repeat(64),
    }
}

pub fn basic_facts(
    action_class: ActionClass,
    egress_zone: EgressZone,
    worktree_root: Option<PathBuf>,
) -> TrustedActionFacts {
    TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(action_class),
        trusted_egress_zone: Some(egress_zone),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        trusted_worktree_root: worktree_root,
        taint_fact_present: true,
        ..TrustedActionFacts::default()
    }
}

pub fn basic_file_facts(
    action_class: ActionClass,
    egress_zone: EgressZone,
    worktree_root: Option<PathBuf>,
    target_path: PathBuf,
) -> TrustedActionFacts {
    TrustedActionFacts {
        trusted_target_path: Some(target_path),
        ..basic_facts(action_class, egress_zone, worktree_root)
    }
}

pub fn domain_binding_record(policy_sha256: &str) -> DomainBindingRecord {
    DomainBindingRecord {
        binding: DomainTrustBinding {
            binding_id: "bind-shop-1".to_owned(),
            origin: "https://shop.example.com".to_owned(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            allowed_classes: vec![DataSensitivityClass::SecretCredential],
            allowed_methods: vec!["POST".to_owned()],
            path_prefixes: vec!["/checkout".to_owned()],
            max_budget: Some(sample_budget(1_000_000, 50_000, 60_000, 5)),
            approved_by: "touch_id".to_owned(),
            verified_at_ms: NOW_MS - 10_000,
            expires_at_ms: Some(NOW_MS + ONE_HOUR_MS),
            policy_sha256: Some(policy_sha256.to_owned()),
            revoked: false,
        },
        cumulative_spent: sample_budget(400_000, 10_000, 5_000, 1),
        owner_user_id: "user-alice".to_owned(),
        profile_id: "profile-main".to_owned(),
    }
}

pub fn domain_dispatch_facts(policy_sha256: &str) -> DomainDispatchFacts {
    DomainDispatchFacts {
        target_origin: "https://shop.example.com".to_owned(),
        method: "POST".to_owned(),
        path: "/checkout/pay".to_owned(),
        sensitivity_class: DataSensitivityClass::SecretCredential,
        policy_sha256: policy_sha256.to_owned(),
        request_budget: sample_budget(500_000, 20_000, 10_000, 2),
        peer_scope: PeerTrustScope::OwnerLocalOnly,
    }
}

pub fn secui_record(
    approval_id: &str,
    digest: &str,
    target_descriptor: &str,
    generation: u64,
    revocation_epoch: u64,
    approved: bool,
    expires_at_ms: u64,
) -> SecUiApprovalRecord {
    SecUiApprovalRecord {
        approval: SecUiApproval {
            approval_id: approval_id.to_owned(),
            action_sha256: digest.to_owned(),
            localized_reason: "Approve synthetic L4 test".to_owned(),
            trust_level: TrustLevel::L4,
            approved,
            decided_at_ms: NOW_MS,
        },
        action_sha256: digest.to_owned(),
        target_descriptor: target_descriptor.to_owned(),
        bound_generation: generation,
        bound_revocation_epoch: revocation_epoch,
        expires_at_ms,
    }
}
