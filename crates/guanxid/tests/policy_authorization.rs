//! Comprehensive integration tests for `guanxid::authorization` backed by real `cedar-policy`
//! (`#80`, `ADR-0002`, `ADR-0009`).

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Policy, PolicyId,
    PolicySet, Request,
};
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, EgressZone, PolicyRequestContext, TaintLevel, TrustLevel,
};
use guanxi_contract::task_handoff::TaskId;
use guanxid::authorization::{
    classify_cedar_response, compute_bundle_sha256, compute_bundle_signature_hex,
    stage_and_validate, AuthorizationMode, AuthorizationOutcome, BundleLoadError, CedarAuthorizer,
    EffectState, ExpectedDecision, FileRevocationPersistence, InMemoryAuditSink,
    InMemoryRevocationPersistence, PersistenceError, PolicyBundleCandidate, PolicyDocument,
    PolicyErrorClass, PolicyEvalRequest, PolicyExample, PolicyOutcomeCode, PolicyStore,
    RawDecisionKind, RevocationPersistence, RevocationState, RevocationTarget, SchemaFormat,
    SecretKey, StoreError, TrustedKey, TrustedPolicyConfig, MAX_EXAMPLES_PER_BUNDLE,
};

const NOW_MS: u64 = 1_766_500_000_000;
const ONE_HOUR_MS: u64 = 3_600_000;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const TEST_CEDAR_SCHEMA: &str = r#"
namespace Guanxi {
  entity Agent = {
    role: String,
  };
  entity Resource = {
    restricted: Bool,
  };
  type ActionContext = {
    effective_taint: String,
    taint: Bool,
    full_access: Bool,
    trust_level: String,
    action_class: String,
    egress_zone: String,
    target_resource: String,
    amount: Long,
    bonus: Long,
    grant_id?: String,
    peer_id?: String,
    worktree_path?: String,
    canonical_target_path?: String,
    target_origin?: String,
    sensitivity_class?: String,
  };
  action "file.read" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "email.send" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "dest.check" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
}
"#;

struct FailingPersistence {
    inner: InMemoryRevocationPersistence,
    fail_saves: AtomicBool,
}

impl FailingPersistence {
    fn new() -> Self {
        Self {
            inner: InMemoryRevocationPersistence::default(),
            fail_saves: AtomicBool::new(false),
        }
    }

    fn set_fail_saves(&self, fail: bool) {
        self.fail_saves.store(fail, Ordering::SeqCst);
    }
}

impl RevocationPersistence for FailingPersistence {
    fn load(&self) -> Result<Option<RevocationState>, PersistenceError> {
        self.inner.load()
    }

    fn save(&self, state: &RevocationState) -> Result<(), PersistenceError> {
        if self.fail_saves.load(Ordering::SeqCst) {
            return Err(PersistenceError::IoFailed);
        }
        self.inner.save(state)
    }
}

struct TestExecutor {
    calls: AtomicUsize,
}

impl TestExecutor {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn maybe_execute(&self, outcome: &AuthorizationOutcome) {
        if outcome.allow_execution {
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn test_secret() -> SecretKey {
    SecretKey::new(b"synthetic-test-signing-key-32-bytes!".to_vec()).expect("valid test key")
}

fn trusted_config(now_ms: u64) -> TrustedPolicyConfig {
    TrustedPolicyConfig::new(["v1".to_owned()], 24 * ONE_HOUR_MS, now_ms)
        .with_trusted_key(TrustedKey {
            key_id: "key-1".to_owned(),
            issuer: "guanxi-test-issuer".to_owned(),
            secret: test_secret(),
            not_before_ms: Some(NOW_MS - ONE_HOUR_MS),
            expires_at_ms: Some(NOW_MS + 48 * ONE_HOUR_MS),
        })
        .with_mandatory_forbids(["forbid_tainted_egress".to_owned()])
        .with_required_actions([
            r#"Guanxi::Action::"file.read""#.to_owned(),
            r#"Guanxi::Action::"email.send""#.to_owned(),
        ])
}

fn base_entities() -> serde_json::Value {
    serde_json::json!([
        {
            "uid": { "type": "Guanxi::Agent", "id": "agent-1" },
            "attrs": { "role": "worker" },
            "parents": []
        },
        {
            "uid": { "type": "Guanxi::Resource", "id": "doc-1" },
            "attrs": { "restricted": false },
            "parents": []
        }
    ])
}

fn example_ctx(taint: bool, egress_zone: &str, amount: i64, bonus: i64) -> serde_json::Value {
    serde_json::json!({
        "effective_taint": if taint { "untrusted_web" } else { "clean_user_intent" },
        "taint": taint,
        "full_access": false,
        "trust_level": "L1",
        "action_class": "read_only",
        "egress_zone": egress_zone,
        "target_resource": "/workspace/doc.txt",
        "amount": amount,
        "bonus": bonus,
    })
}

fn sign_candidate(mut candidate: PolicyBundleCandidate, key: &SecretKey) -> PolicyBundleCandidate {
    let digest = compute_bundle_sha256(&candidate);
    candidate.declared_sha256 = guanxid::authorization::to_lower_hex(&digest);
    candidate.origin_signature_hex = compute_bundle_signature_hex(key, &digest);
    candidate
}

fn standard_policies() -> Vec<PolicyDocument> {
    vec![
        PolicyDocument {
            id: "permit_all_agent".to_owned(),
            source: r#"permit(principal == Guanxi::Agent::"agent-1", action, resource);"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_tainted_egress".to_owned(),
            source: r#"forbid(principal, action == Guanxi::Action::"email.send", resource) when { context.taint };"#
                .to_owned(),
        },
        PolicyDocument {
            id: "forbid_email_overflow_limit".to_owned(),
            source: r#"forbid(principal, action == Guanxi::Action::"email.send", resource) when { context.amount + context.bonus > 100 };"#
                .to_owned(),
        },
        PolicyDocument {
            id: "forbid_dest_marker".to_owned(),
            source: r#"forbid(principal, action == Guanxi::Action::"dest.check", resource) when { Guanxi::Resource::"marker".restricted };"#
                .to_owned(),
        },
    ]
}

fn standard_candidate(version: &str, sequence: u64) -> PolicyBundleCandidate {
    let candidate = PolicyBundleCandidate {
        bundle_version: version.to_owned(),
        bundle_sequence: sequence,
        issuer: "guanxi-test-issuer".to_owned(),
        key_id: "key-1".to_owned(),
        issued_at_ms: NOW_MS - 1_000,
        expires_at_ms: NOW_MS + ONE_HOUR_MS,
        schema_version: "v1".to_owned(),
        schema_format: SchemaFormat::CedarSchema,
        schema_source: TEST_CEDAR_SCHEMA.to_owned(),
        scopes: vec!["files".to_owned(), "email".to_owned(), "dest".to_owned()],
        policies: standard_policies(),
        global_forbid_policy_ids: vec![],
        required_context_fields: vec!["taint".to_owned(), "effective_taint".to_owned()],
        base_entities_json: base_entities(),
        examples: vec![
            PolicyExample {
                id: "allow_read".to_owned(),
                principal_type: "Guanxi::Agent".to_owned(),
                principal_id: "agent-1".to_owned(),
                action_type: "Guanxi::Action".to_owned(),
                action_id: "file.read".to_owned(),
                resource_type: "Guanxi::Resource".to_owned(),
                resource_id: "doc-1".to_owned(),
                context_json: example_ctx(false, "local_only", 0, 0),
                entities_json: None,
                expected_decision: ExpectedDecision::Allow,
                expected_reason_policy_ids: vec!["permit_all_agent".to_owned()],
            },
            PolicyExample {
                id: "deny_tainted_email".to_owned(),
                principal_type: "Guanxi::Agent".to_owned(),
                principal_id: "agent-1".to_owned(),
                action_type: "Guanxi::Action".to_owned(),
                action_id: "email.send".to_owned(),
                resource_type: "Guanxi::Resource".to_owned(),
                resource_id: "doc-1".to_owned(),
                context_json: example_ctx(true, "allowlisted_external", 10, 5),
                entities_json: None,
                expected_decision: ExpectedDecision::Deny,
                expected_reason_policy_ids: vec!["forbid_tainted_egress".to_owned()],
            },
            PolicyExample {
                id: "deny_email_limit".to_owned(),
                principal_type: "Guanxi::Agent".to_owned(),
                principal_id: "agent-1".to_owned(),
                action_type: "Guanxi::Action".to_owned(),
                action_id: "email.send".to_owned(),
                resource_type: "Guanxi::Resource".to_owned(),
                resource_id: "doc-1".to_owned(),
                context_json: example_ctx(false, "allowlisted_external", 80, 30),
                entities_json: None,
                expected_decision: ExpectedDecision::Deny,
                expected_reason_policy_ids: vec!["forbid_email_overflow_limit".to_owned()],
            },
        ],
        declared_sha256: String::new(),
        origin_signature_hex: String::new(),
    };
    sign_candidate(candidate, &test_secret())
}

fn eval_request(scope: &str, action_id: &str, amount: i64, bonus: i64) -> PolicyEvalRequest {
    let mut extra = serde_json::Map::new();
    extra.insert("amount".to_owned(), serde_json::json!(amount));
    extra.insert("bonus".to_owned(), serde_json::json!(bonus));
    PolicyEvalRequest {
        envelope: ActionEnvelope {
            action_id: action_id.to_owned(),
            task_id: TaskId::new("task-1").expect("valid task id"),
            action_class: if action_id == "file.read" {
                ActionClass::ReadOnly
            } else {
                ActionClass::ExternalWrite
            },
            required_trust: if action_id == "file.read" {
                TrustLevel::L0
            } else {
                TrustLevel::L3
            },
            target_resource: "/workspace/doc.txt".to_owned(),
            vault_refs: vec![],
            context: PolicyRequestContext {
                grant_id: Some("grant-1".to_owned()),
                web_tainted: false,
                taint_level: TaintLevel::CleanUserIntent,
                egress_zone: if action_id == "file.read" {
                    EgressZone::LocalOnly
                } else {
                    EgressZone::AllowlistedExternal
                },
                worktree_path: None,
                canonical_target_path: None,
                peer_id: None,
                target_origin: None,
                sensitivity_class: None,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: "a".repeat(64),
        },
        scope: scope.to_owned(),
        principal_type: "Guanxi::Agent".to_owned(),
        principal_id: "agent-1".to_owned(),
        action_type: "Guanxi::Action".to_owned(),
        action_id: action_id.to_owned(),
        resource_type: "Guanxi::Resource".to_owned(),
        resource_id: "doc-1".to_owned(),
        extra_context: extra,
        entities_json: None,
        taint_fact_present: true,
        expected_generation: None,
        deadline_ms: None,
        mode: AuthorizationMode::Standard,
        effect_state: EffectState::NotStarted,
        human_approved: false,
        model_vote_allow: false,
    }
}

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "guanxi-policy-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn raw_uid(ty: &str, id: &str) -> EntityUid {
    let parsed_ty = EntityTypeName::from_str(ty).expect("valid entity type");
    EntityUid::from_type_name_and_id(parsed_ty, EntityId::new(id))
}

#[test]
fn isolated_cedar_probe_covers_allow_with_error_implicit_deny_explicit_forbid_and_double_reason() {
    let authorizer = Authorizer::new();
    let entities = Entities::empty();
    let req = Request::new(
        raw_uid("Guanxi::Agent", "agent-1"),
        raw_uid("Guanxi::Action", "email.send"),
        raw_uid("Guanxi::Resource", "doc-1"),
        Context::empty(),
        None,
    )
    .expect("valid schemaless request");

    // 1. permit + forbid when { context.taint } with empty context:
    //    real Cedar returns Allow + 1 error + 1 reason; wrapper MUST fail closed!
    let mut allow_with_err_set = PolicySet::new();
    allow_with_err_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all")),
                "permit(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    allow_with_err_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_taint")),
                "forbid(principal, action, resource) when { context.taint };",
            )
            .unwrap(),
        )
        .unwrap();
    let raw_resp = authorizer.is_authorized(&req, &allow_with_err_set, &entities);
    assert_eq!(raw_resp.decision(), Decision::Allow);
    assert_eq!(raw_resp.diagnostics().errors().count(), 1);
    assert_eq!(raw_resp.diagnostics().reason().count(), 1);

    let known: BTreeSet<String> = ["permit_all", "forbid_taint"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let classified = classify_cedar_response(&raw_resp, &known);
    assert_eq!(classified.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(classified.raw_decision, RawDecisionKind::Allow);
    assert_eq!(
        classified.matched_policy_id.as_deref(),
        Some("forbid_taint")
    );
    assert_eq!(
        classified.error_class,
        Some(PolicyErrorClass::MissingAttribute)
    );
    assert_eq!(classified.error_count, 1);
    assert!(!classified.allow_execution);
    let exec = TestExecutor::new();
    if classified.allow_execution {
        exec.calls.fetch_add(1, Ordering::SeqCst);
    }
    assert_eq!(exec.count(), 0);

    // 2. Empty PolicySet -> ImplicitDeny (distinct code, zero errors).
    let empty_set = PolicySet::new();
    let implicit = classify_cedar_response(
        &authorizer.is_authorized(&req, &empty_set, &entities),
        &BTreeSet::new(),
    );
    assert_eq!(implicit.code, PolicyOutcomeCode::ImplicitDeny);
    assert_eq!(implicit.error_count, 0);
    assert!(!implicit.allow_execution);

    // 3. permit + unconditional forbid -> ExplicitForbid (distinct code, zero errors).
    let mut forbid_set = PolicySet::new();
    forbid_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all")),
                "permit(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    forbid_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_hard")),
                "forbid(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    let forbid_known: BTreeSet<String> = ["permit_all", "forbid_hard"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let explicit = classify_cedar_response(
        &authorizer.is_authorized(&req, &forbid_set, &entities),
        &forbid_known,
    );
    assert_eq!(explicit.code, PolicyOutcomeCode::ExplicitForbid);
    assert_eq!(explicit.matched_policy_id.as_deref(), Some("forbid_hard"));
    assert_eq!(explicit.error_count, 0);
    assert!(!explicit.allow_execution);

    // 4. Deny + explicit forbid + diagnostic error preserves BOTH reasons without leakage.
    let mut double_set = PolicySet::new();
    double_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all")),
                "permit(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    double_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_explicit")),
                "forbid(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    double_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_err")),
                "forbid(principal, action, resource) when { context.CANARY_SECRET_ATTR };",
            )
            .unwrap(),
        )
        .unwrap();
    let double_known: BTreeSet<String> = ["permit_all", "forbid_explicit", "forbid_err"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let double = classify_cedar_response(
        &authorizer.is_authorized(&req, &double_set, &entities),
        &double_known,
    );
    assert_eq!(double.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(double.raw_decision, RawDecisionKind::Deny);
    assert_eq!(double.secondary_reason.as_deref(), Some("explicit_forbid"));
    assert_eq!(double.error_count, 1);
    assert!(!double.allow_execution);
    let dbg_double = format!("{double:?}");
    assert!(!dbg_double.contains("CANARY_SECRET_ATTR"));

    // 5. Implicit deny + diagnostic error preserves "implicit_deny".
    let mut implicit_err_set = PolicySet::new();
    implicit_err_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_err")),
                "forbid(principal, action, resource) when { context.taint };",
            )
            .unwrap(),
        )
        .unwrap();
    let implicit_err_known: BTreeSet<String> =
        ["forbid_err"].into_iter().map(str::to_owned).collect();
    let implicit_err = classify_cedar_response(
        &authorizer.is_authorized(&req, &implicit_err_set, &entities),
        &implicit_err_known,
    );
    assert_eq!(implicit_err.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(implicit_err.raw_decision, RawDecisionKind::Deny);
    assert_eq!(
        implicit_err.secondary_reason.as_deref(),
        Some("implicit_deny")
    );

    // 6. Confirm Cedar returns Allow with 0 errors for `context has taint && context.taint` on
    //    empty context (which is why mandatory pre-Cedar fact checks are required).
    let mut has_taint_set = PolicySet::new();
    has_taint_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all")),
                "permit(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    has_taint_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_has_taint")),
                "forbid(principal, action, resource) when { context has taint && context.taint };",
            )
            .unwrap(),
        )
        .unwrap();
    let has_taint_resp = authorizer.is_authorized(&req, &has_taint_set, &entities);
    assert_eq!(has_taint_resp.decision(), Decision::Allow);
    assert_eq!(has_taint_resp.diagnostics().errors().count(), 0);
}

#[test]
fn cedar_error_classification_ignores_policy_id_substrings_and_never_blames_reason_rules() {
    let authorizer = Authorizer::new();
    let entities = Entities::empty();
    let req = Request::new(
        raw_uid("Guanxi::Agent", "agent-1"),
        raw_uid("Guanxi::Action", "email.send"),
        raw_uid("Guanxi::Resource", "doc-1"),
        Context::empty(),
        None,
    )
    .expect("valid schemaless request");

    // 1. MissingEntity inside a policy whose ID contains "overflow" MUST classify as
    //    MissingEntity (not IntegerOverflow) and attribute to that policy (not permit_all_agent).
    let mut missing_ent_set = PolicySet::new();
    missing_ent_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all_agent")),
                r#"permit(principal == Guanxi::Agent::"agent-1", action, resource);"#,
            )
            .unwrap(),
        )
        .unwrap();
    missing_ent_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_email_overflow_limit")),
                r#"forbid(principal, action, resource) when { Guanxi::Resource::"overflow_marker".restricted };"#,
            )
            .unwrap(),
        )
        .unwrap();
    let raw_missing_ent = authorizer.is_authorized(&req, &missing_ent_set, &entities);
    assert_eq!(raw_missing_ent.decision(), Decision::Allow);
    assert_eq!(raw_missing_ent.diagnostics().errors().count(), 1);

    let known_all: BTreeSet<String> = ["permit_all_agent", "forbid_email_overflow_limit"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let classified_ent = classify_cedar_response(&raw_missing_ent, &known_all);
    assert_eq!(classified_ent.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        classified_ent.error_class,
        Some(PolicyErrorClass::MissingEntity)
    );
    assert_eq!(
        classified_ent.matched_policy_id.as_deref(),
        Some("forbid_email_overflow_limit")
    );
    assert!(!classified_ent.allow_execution);

    // 2. When the faulting policy ID is unrecognized, Allow+error MUST NOT blame permit_all_agent.
    let only_permit: BTreeSet<String> = ["permit_all_agent"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let unattributed_allow = classify_cedar_response(&raw_missing_ent, &only_permit);
    assert_eq!(unattributed_allow.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        unattributed_allow.error_class,
        Some(PolicyErrorClass::MissingEntity)
    );
    assert_eq!(unattributed_allow.matched_policy_id, None);

    // 3. ExplicitForbid + error with unrecognized faulting policy ID MUST NOT blame healthy forbid.
    let mut forbid_plus_err = missing_ent_set.clone();
    forbid_plus_err
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_explicit")),
                "forbid(principal, action, resource);",
            )
            .unwrap(),
        )
        .unwrap();
    let raw_forbid_err = authorizer.is_authorized(&req, &forbid_plus_err, &entities);
    assert_eq!(raw_forbid_err.decision(), Decision::Deny);
    let known_without_err: BTreeSet<String> = ["permit_all_agent", "forbid_explicit"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let unattributed_forbid = classify_cedar_response(&raw_forbid_err, &known_without_err);
    assert_eq!(unattributed_forbid.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        unattributed_forbid.secondary_reason.as_deref(),
        Some("explicit_forbid")
    );
    assert_eq!(unattributed_forbid.matched_policy_id, None);

    // 4. Missing attribute whose name contains "overflow" inside a policy named "*overflow*"
    //    MUST classify as MissingAttribute (not IntegerOverflow).
    let mut missing_attr_set = PolicySet::new();
    missing_attr_set
        .add(
            Policy::parse(
                Some(PolicyId::new("permit_all_agent")),
                r#"permit(principal == Guanxi::Agent::"agent-1", action, resource);"#,
            )
            .unwrap(),
        )
        .unwrap();
    missing_attr_set
        .add(
            Policy::parse(
                Some(PolicyId::new("forbid_email_overflow_limit")),
                "forbid(principal, action, resource) when { context.overflow_flag };",
            )
            .unwrap(),
        )
        .unwrap();
    let raw_missing_attr = authorizer.is_authorized(&req, &missing_attr_set, &entities);
    let classified_attr = classify_cedar_response(&raw_missing_attr, &known_all);
    assert_eq!(classified_attr.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        classified_attr.error_class,
        Some(PolicyErrorClass::MissingAttribute)
    );
    assert_eq!(
        classified_attr.matched_policy_id.as_deref(),
        Some("forbid_email_overflow_limit")
    );
}

#[test]
fn stage_and_validate_rejects_integrity_origin_schema_syntax_forbid_and_example_failures() {
    let cfg = trusted_config(NOW_MS);
    let valid = standard_candidate("v1", 1);
    assert!(stage_and_validate(&cfg, valid.clone()).is_ok());

    // Tampered hash
    let mut bad_hash = valid.clone();
    bad_hash.declared_sha256 = "0".repeat(64);
    assert_eq!(
        stage_and_validate(&cfg, bad_hash).unwrap_err(),
        BundleLoadError::IntegrityMismatch
    );

    // Tampered policy content without re-hashing
    let mut tampered = valid.clone();
    tampered.policies[0].source = "permit(principal, action, resource);".to_owned();
    assert_eq!(
        stage_and_validate(&cfg, tampered).unwrap_err(),
        BundleLoadError::IntegrityMismatch
    );

    // Tampered origin signature
    let mut bad_sig = valid.clone();
    bad_sig.origin_signature_hex = "f".repeat(64);
    assert_eq!(
        stage_and_validate(&cfg, bad_sig).unwrap_err(),
        BundleLoadError::OriginVerificationFailed
    );

    // Wrong signing key
    let wrong_key = SecretKey::new(b"wrong-signing-key-not-in-trust!!".to_vec()).unwrap();
    let wrong_signed = sign_candidate(valid.clone(), &wrong_key);
    assert_eq!(
        stage_and_validate(&cfg, wrong_signed).unwrap_err(),
        BundleLoadError::OriginVerificationFailed
    );

    // Unknown key ID
    let mut unknown_key = valid.clone();
    unknown_key.key_id = "untrusted-key".to_owned();
    unknown_key = sign_candidate(unknown_key, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, unknown_key).unwrap_err(),
        BundleLoadError::UnknownTrustedKey
    );

    // Inactive key window
    let expired_key_cfg = TrustedPolicyConfig::new(["v1".to_owned()], 24 * ONE_HOUR_MS, NOW_MS)
        .with_trusted_key(TrustedKey {
            key_id: "key-1".to_owned(),
            issuer: "guanxi-test-issuer".to_owned(),
            secret: test_secret(),
            not_before_ms: Some(NOW_MS - 2 * ONE_HOUR_MS),
            expires_at_ms: Some(NOW_MS - 1),
        });
    assert_eq!(
        stage_and_validate(&expired_key_cfg, valid.clone()).unwrap_err(),
        BundleLoadError::OriginKeyInactive
    );

    // Incompatible schema version
    let mut bad_schema_ver = valid.clone();
    bad_schema_ver.schema_version = "v99".to_owned();
    bad_schema_ver = sign_candidate(bad_schema_ver, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, bad_schema_ver).unwrap_err(),
        BundleLoadError::IncompatibleSchemaVersion
    );

    // Broken forbid syntax MUST reject the entire bundle (never auto-drop forbid!)
    let mut broken_forbid = valid.clone();
    broken_forbid.policies[1].source =
        "forbid(principal, action, resource) when { ??? };".to_owned();
    broken_forbid = sign_candidate(broken_forbid, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, broken_forbid),
        Err(BundleLoadError::PolicyParseFailed { ref policy_id }) if policy_id == "forbid_tainted_egress"
    ));

    // Mandatory forbid downgraded to permit MUST fail
    let mut downgraded = valid.clone();
    downgraded.policies[1].source =
        r#"permit(principal, action == Guanxi::Action::"email.send", resource) when { context.taint };"#
            .to_owned();
    downgraded = sign_candidate(downgraded, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, downgraded),
        Err(BundleLoadError::MissingMandatoryForbid { ref policy_id }) if policy_id == "forbid_tainted_egress"
    ));

    // Strict validation failure (referencing unknown context attribute)
    let mut bad_strict = valid.clone();
    bad_strict.policies.push(PolicyDocument {
        id: "forbid_unknown_attr".to_owned(),
        source: r#"forbid(principal, action == Guanxi::Action::"email.send", resource) when { context.nonexistent_flag };"#
            .to_owned(),
    });
    bad_strict = sign_candidate(bad_strict, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, bad_strict),
        Err(BundleLoadError::StrictValidationFailed { error_count, .. }) if error_count >= 1
    ));

    // Missing negative example
    let mut only_allow = valid.clone();
    only_allow
        .examples
        .retain(|e| e.expected_decision == ExpectedDecision::Allow);
    only_allow = sign_candidate(only_allow, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, only_allow).unwrap_err(),
        BundleLoadError::InsufficientExamples
    );

    // Example decision mismatch
    let mut mismatch = valid.clone();
    mismatch.examples[1].expected_decision = ExpectedDecision::Allow;
    mismatch = sign_candidate(mismatch, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, mismatch),
        Err(BundleLoadError::ExampleDecisionMismatch { .. })
    ));

    // Duplicate policy ID
    let mut dup_policy = valid.clone();
    let first = dup_policy.policies[0].clone();
    dup_policy.policies.push(first);
    dup_policy = sign_candidate(dup_policy, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, dup_policy).unwrap_err(),
        BundleLoadError::DuplicatePolicyId
    );

    // Too many examples returns TooManyExamples (not InsufficientExamples)
    let mut too_many_examples = valid.clone();
    let sample_ex = too_many_examples.examples[0].clone();
    too_many_examples.examples = (0..=MAX_EXAMPLES_PER_BUNDLE)
        .map(|i| {
            let mut ex = sample_ex.clone();
            ex.id = format!("ex_{i}");
            ex
        })
        .collect();
    too_many_examples = sign_candidate(too_many_examples, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, too_many_examples).unwrap_err(),
        BundleLoadError::TooManyExamples
    );

    // Untrusted issuer rejected
    let mut bad_issuer = valid.clone();
    bad_issuer.issuer = "other-issuer".to_owned();
    bad_issuer = sign_candidate(bad_issuer, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, bad_issuer).unwrap_err(),
        BundleLoadError::UntrustedIssuer
    );

    // Non-forbid policy listed in global_forbid_policy_ids rejected
    let mut bad_global = valid.clone();
    bad_global
        .global_forbid_policy_ids
        .push("permit_all_agent".to_owned());
    bad_global = sign_candidate(bad_global, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, bad_global),
        Err(BundleLoadError::InvalidGlobalForbid { ref policy_id })
            if policy_id == "permit_all_agent"
    ));

    // Invalid validity window (already expired at staging time)
    let mut expired_win = valid.clone();
    expired_win.expires_at_ms = NOW_MS;
    expired_win = sign_candidate(expired_win, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, expired_win),
        Err(BundleLoadError::InvalidWindow(_))
    ));

    // Example causing runtime Cedar evaluation error (integer overflow) rejects bundle
    let mut err_ex = valid.clone();
    err_ex.examples.push(PolicyExample {
        id: "err_overflow".to_owned(),
        principal_type: "Guanxi::Agent".to_owned(),
        principal_id: "agent-1".to_owned(),
        action_type: "Guanxi::Action".to_owned(),
        action_id: "email.send".to_owned(),
        resource_type: "Guanxi::Resource".to_owned(),
        resource_id: "doc-1".to_owned(),
        context_json: example_ctx(false, "allowlisted_external", i64::MAX, 1),
        entities_json: None,
        expected_decision: ExpectedDecision::Allow,
        expected_reason_policy_ids: vec![],
    });
    err_ex = sign_candidate(err_ex, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, err_ex),
        Err(BundleLoadError::ExampleEvaluationError {
            ref example_id,
            error_count
        }) if example_id == "err_overflow" && error_count == 1
    ));

    // Example reason policy ID mismatch rejects bundle
    let mut reason_mismatch = valid.clone();
    reason_mismatch.examples[1].expected_reason_policy_ids =
        vec!["forbid_email_overflow_limit".to_owned()];
    reason_mismatch = sign_candidate(reason_mismatch, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, reason_mismatch),
        Err(BundleLoadError::ExampleReasonMismatch { ref example_id })
            if example_id == "deny_tainted_email"
    ));
}

#[test]
fn json_schema_bundle_validates_evaluates_and_rejects_malformed_json() {
    let json_schema = serde_json::json!({
        "Guanxi": {
            "commonTypes": {
                "ActionContext": {
                    "type": "Record",
                    "attributes": {
                        "effective_taint": { "type": "String" },
                        "taint": { "type": "Boolean" },
                        "full_access": { "type": "Boolean" },
                        "trust_level": { "type": "String" },
                        "action_class": { "type": "String" },
                        "egress_zone": { "type": "String" },
                        "target_resource": { "type": "String" },
                        "amount": { "type": "Long" },
                        "bonus": { "type": "Long" },
                        "grant_id": { "type": "String", "required": false },
                        "peer_id": { "type": "String", "required": false },
                        "worktree_path": { "type": "String", "required": false },
                        "canonical_target_path": { "type": "String", "required": false },
                        "target_origin": { "type": "String", "required": false },
                        "sensitivity_class": { "type": "String", "required": false }
                    }
                }
            },
            "entityTypes": {
                "Agent": {
                    "shape": {
                        "type": "Record",
                        "attributes": {
                            "role": { "type": "String" }
                        }
                    }
                },
                "Resource": {
                    "shape": {
                        "type": "Record",
                        "attributes": {
                            "restricted": { "type": "Boolean" }
                        }
                    }
                }
            },
            "actions": {
                "file.read": {
                    "appliesTo": {
                        "principalTypes": ["Agent"],
                        "resourceTypes": ["Resource"],
                        "context": { "type": "ActionContext" }
                    }
                },
                "email.send": {
                    "appliesTo": {
                        "principalTypes": ["Agent"],
                        "resourceTypes": ["Resource"],
                        "context": { "type": "ActionContext" }
                    }
                },
                "dest.check": {
                    "appliesTo": {
                        "principalTypes": ["Agent"],
                        "resourceTypes": ["Resource"],
                        "context": { "type": "ActionContext" }
                    }
                }
            }
        }
    })
    .to_string();

    let cfg = trusted_config(NOW_MS);
    let mut candidate = standard_candidate("v1-json", 1);
    candidate.schema_format = SchemaFormat::Json;
    candidate.schema_source = json_schema;
    candidate = sign_candidate(candidate, &test_secret());

    let store = Arc::new(PolicyStore::new_in_memory());
    let auth = CedarAuthorizer::new(Arc::clone(&store), Arc::new(InMemoryAuditSink::new(16)));
    let validated = stage_and_validate(&cfg, candidate.clone()).expect("valid JSON schema bundle");
    store
        .publish(validated, NOW_MS)
        .expect("publish JSON bundle");

    let ok_read = auth.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    assert_eq!(ok_read.code, PolicyOutcomeCode::Allow);
    assert!(ok_read.allow_execution);

    let mut tainted_email = eval_request("email", "email.send", 1, 1);
    tainted_email.envelope.context.web_tainted = true;
    let denied = auth.evaluate(&tainted_email, NOW_MS);
    assert_eq!(denied.code, PolicyOutcomeCode::ExplicitForbid);
    assert!(!denied.allow_execution);

    let mut bad_json = candidate;
    bad_json.schema_source = "{invalid-json-schema".to_owned();
    bad_json = sign_candidate(bad_json, &test_secret());
    assert_eq!(
        stage_and_validate(&cfg, bad_json).unwrap_err(),
        BundleLoadError::SchemaParseFailed { warning_count: 0 }
    );
}

#[test]
fn runtime_matrix_overflow_missing_entity_conflict_and_scope_isolation() {
    let cfg = trusted_config(NOW_MS);
    let store = Arc::new(PolicyStore::new_in_memory());
    let sink = Arc::new(InMemoryAuditSink::new(64));
    let authorizer = CedarAuthorizer::new(Arc::clone(&store), sink.clone());
    let exec = TestExecutor::new();

    // First boot without valid policy blocks protected action
    let boot_out = authorizer.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    exec.maybe_execute(&boot_out);
    assert_eq!(boot_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(boot_out.error_class, Some(PolicyErrorClass::NoActivePolicy));
    assert_eq!(exec.count(), 0);

    // Publish validated v1
    let bundle = stage_and_validate(&cfg, standard_candidate("v1", 1)).expect("valid bundle");
    store.publish(bundle, NOW_MS).expect("publish v1");

    // Independent file.read succeeds
    let read_out = authorizer.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    exec.maybe_execute(&read_out);
    assert_eq!(read_out.code, PolicyOutcomeCode::Allow);
    assert!(read_out.allow_execution);
    assert_eq!(exec.count(), 1);

    // Runtime integer overflow on valid strict-validated email.send policy
    let overflow_out =
        authorizer.evaluate(&eval_request("email", "email.send", i64::MAX, 1), NOW_MS);
    exec.maybe_execute(&overflow_out);
    assert_eq!(overflow_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        overflow_out.error_class,
        Some(PolicyErrorClass::IntegerOverflow)
    );
    assert_eq!(
        overflow_out.cedar_raw_decision,
        Some(RawDecisionKind::Allow)
    );
    assert!(!overflow_out.allow_execution);
    assert_eq!(exec.count(), 1);
    assert!(overflow_out
        .client_message
        .starts_with("Отправка остановлена."));
    assert!(overflow_out.client_message.contains("Событие "));
    assert!(overflow_out.audit_event.is_some());
    assert!(overflow_out.warning_queued_us.is_some());

    // Runtime missing entity on dest.check does NOT block independent file.read
    let missing_ent = authorizer.evaluate(&eval_request("dest", "dest.check", 0, 0), NOW_MS);
    exec.maybe_execute(&missing_ent);
    assert_eq!(missing_ent.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        missing_ent.error_class,
        Some(PolicyErrorClass::MissingEntity)
    );
    assert_eq!(exec.count(), 1);

    let read_still_ok = authorizer.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    exec.maybe_execute(&read_still_ok);
    assert_eq!(read_still_ok.code, PolicyOutcomeCode::Allow);
    assert_eq!(exec.count(), 2);

    // Conflict permit + forbid (no error) -> ExplicitForbid
    let conflict = authorizer.evaluate(&eval_request("email", "email.send", 80, 30), NOW_MS);
    exec.maybe_execute(&conflict);
    assert_eq!(conflict.code, PolicyOutcomeCode::ExplicitForbid);
    assert_eq!(conflict.error_count, 0);
    assert_eq!(exec.count(), 2);

    // After fix (providing marker entity with restricted=false & safe integers), fresh eval allows
    let mut fixed_dest = eval_request("dest", "dest.check", 0, 0);
    fixed_dest.entities_json = Some(serde_json::json!([
        {
            "uid": { "type": "Guanxi::Resource", "id": "marker" },
            "attrs": { "restricted": false },
            "parents": []
        }
    ]));
    let fixed_out = authorizer.evaluate(&fixed_dest, NOW_MS);
    exec.maybe_execute(&fixed_out);
    assert_eq!(fixed_out.code, PolicyOutcomeCode::Allow);
    assert_eq!(exec.count(), 3);
}

#[test]
fn global_forbid_runtime_fault_stops_all_affected_actions_until_fixed() {
    let cfg = trusted_config(NOW_MS);
    let mut candidate = standard_candidate("v1-global", 1);
    candidate.policies.push(PolicyDocument {
        id: "global_guard_forbid".to_owned(),
        source: r#"forbid(principal, action, resource) when { Guanxi::Resource::"global_guard".restricted };"#
            .to_owned(),
    });
    candidate
        .global_forbid_policy_ids
        .push("global_guard_forbid".to_owned());
    let guard_entity = serde_json::json!([
        {
            "uid": { "type": "Guanxi::Resource", "id": "global_guard" },
            "attrs": { "restricted": false },
            "parents": []
        }
    ]);
    for ex in &mut candidate.examples {
        ex.entities_json = Some(guard_entity.clone());
    }
    candidate = sign_candidate(candidate, &test_secret());

    let store = Arc::new(PolicyStore::new_in_memory());
    let sink = Arc::new(InMemoryAuditSink::new(64));
    let authorizer = CedarAuthorizer::new(Arc::clone(&store), sink);
    let exec = TestExecutor::new();
    store
        .publish(
            stage_and_validate(&cfg, candidate).expect("valid global bundle"),
            NOW_MS,
        )
        .expect("publish");

    // Without global_guard entity, BOTH file.read and email.send stop with MissingEntity
    let read_out = authorizer.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    let send_out = authorizer.evaluate(&eval_request("email", "email.send", 1, 1), NOW_MS);
    exec.maybe_execute(&read_out);
    exec.maybe_execute(&send_out);
    assert_eq!(read_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(read_out.error_class, Some(PolicyErrorClass::MissingEntity));
    assert_eq!(send_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(send_out.error_class, Some(PolicyErrorClass::MissingEntity));
    assert_eq!(exec.count(), 0);

    // With global_guard entity restricted=false, both pass
    let mut fixed_read = eval_request("files", "file.read", 0, 0);
    fixed_read.entities_json = Some(guard_entity.clone());
    let mut fixed_send = eval_request("email", "email.send", 1, 1);
    fixed_send.entities_json = Some(guard_entity);
    let r2 = authorizer.evaluate(&fixed_read, NOW_MS);
    let s2 = authorizer.evaluate(&fixed_send, NOW_MS);
    exec.maybe_execute(&r2);
    exec.maybe_execute(&s2);
    assert_eq!(r2.code, PolicyOutcomeCode::Allow);
    assert_eq!(s2.code, PolicyOutcomeCode::Allow);
    assert_eq!(exec.count(), 2);
}

#[test]
fn mandatory_taint_fact_n_minus_1_and_override_defenses_block_execution() {
    let cfg = trusted_config(NOW_MS);
    let store = Arc::new(PolicyStore::new_in_memory());
    let sink = Arc::new(InMemoryAuditSink::new(64));
    let authorizer = CedarAuthorizer::new(Arc::clone(&store), sink);
    store
        .publish(
            stage_and_validate(&cfg, standard_candidate("v1", 1)).unwrap(),
            NOW_MS,
        )
        .unwrap();

    // Missing taint fact (even though policy reads context.taint) stops BEFORE Cedar
    let mut missing_taint = eval_request("email", "email.send", 1, 1);
    missing_taint.taint_fact_present = false;
    let out = authorizer.evaluate(&missing_taint, NOW_MS);
    assert_eq!(out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(out.error_class, Some(PolicyErrorClass::MissingRequiredFact));
    assert!(!out.allow_execution);

    // N-1 contradictory taint: web_tainted=true + CleanUserIntent -> effective_taint() = UntrustedWeb -> ExplicitForbid
    let mut n_minus_1 = eval_request("email", "email.send", 1, 1);
    n_minus_1.envelope.context.web_tainted = true;
    n_minus_1.envelope.context.taint_level = TaintLevel::CleanUserIntent;
    let n_out = authorizer.evaluate(&n_minus_1, NOW_MS);
    assert_eq!(n_out.code, PolicyOutcomeCode::ExplicitForbid);
    assert!(!n_out.allow_execution);

    // Trying to override protected context key via extra_context is rejected
    let mut spoof_ctx = eval_request("email", "email.send", 1, 1);
    spoof_ctx
        .extra_context
        .insert("taint".to_owned(), serde_json::json!(false));
    let spoof_out = authorizer.evaluate(&spoof_ctx, NOW_MS);
    assert_eq!(spoof_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        spoof_out.error_class,
        Some(PolicyErrorClass::InvalidRequest)
    );

    // Trying to shadow a trusted base entity UID in request entities_json is rejected
    let mut shadow_ent = eval_request("files", "file.read", 0, 0);
    shadow_ent.entities_json = Some(serde_json::json!([
        {
            "uid": { "type": "Guanxi::Agent", "id": "agent-1" },
            "attrs": { "role": "admin" },
            "parents": []
        }
    ]));
    let shadow_out = authorizer.evaluate(&shadow_ent, NOW_MS);
    assert_eq!(shadow_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        shadow_out.error_class,
        Some(PolicyErrorClass::InvalidRequest)
    );
}

#[test]
fn in_flight_swap_revocation_aborted_update_rollback_and_restart_preserve_invariants() {
    let cfg = trusted_config(NOW_MS);
    let failing_store_backend = Arc::new(FailingPersistence::new());
    let (store_mem, init_res) = PolicyStore::open(failing_store_backend.clone());
    assert!(init_res.is_ok());
    let store_mem = Arc::new(store_mem);
    let sink = Arc::new(InMemoryAuditSink::new(64));
    let auth = CedarAuthorizer::new(Arc::clone(&store_mem), sink.clone());
    let exec = TestExecutor::new();

    // Publish v1 -> gen 1
    let g1 = store_mem
        .publish(
            stage_and_validate(&cfg, standard_candidate("v1", 1)).unwrap(),
            NOW_MS,
        )
        .unwrap();
    assert_eq!(g1.generation, 1);

    // Swap generation v1 -> v2 mid-evaluation: in-flight answer MUST be discarded
    let v2_bundle = stage_and_validate(&cfg, standard_candidate("v2", 2)).unwrap();
    let store_for_hook = Arc::clone(&store_mem);
    let stale_out = auth.evaluate_with_hook(
        &eval_request("files", "file.read", 0, 0),
        || NOW_MS,
        move || {
            let g2 = store_for_hook
                .publish(v2_bundle, NOW_MS)
                .expect("publish v2");
            assert_eq!(g2.generation, 2);
        },
    );
    exec.maybe_execute(&stale_out);
    assert_eq!(stale_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        stale_out.error_class,
        Some(PolicyErrorClass::StaleGeneration)
    );
    assert_eq!(exec.count(), 0);

    // Aborted update (persistence write fails): gen 2 remains active while still fresh
    failing_store_backend.set_fail_saves(true);
    let v3_bundle = stage_and_validate(&cfg, standard_candidate("v3", 3)).unwrap();
    assert!(matches!(
        store_mem.publish(v3_bundle, NOW_MS),
        Err(StoreError::Persistence(PersistenceError::IoFailed))
    ));
    failing_store_backend.set_fail_saves(false);
    let active_after_abort = store_mem.active_snapshot(NOW_MS).unwrap();
    assert_eq!(active_after_abort.generation.generation, 2);
    assert_eq!(active_after_abort.generation.bundle_version, "v2");

    // In-flight revocation mid-evaluation discards answer
    let store_for_rev = Arc::clone(&store_mem);
    let rev_in_flight = auth.evaluate_with_hook(
        &eval_request("files", "file.read", 0, 0),
        || NOW_MS,
        move || {
            let epoch = store_for_rev
                .revoke(RevocationTarget::Grant("grant-1".to_owned()))
                .expect("revoke grant-1");
            assert_eq!(epoch, 1);
        },
    );
    exec.maybe_execute(&rev_in_flight);
    assert_eq!(rev_in_flight.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        rev_in_flight.error_class,
        Some(PolicyErrorClass::RevokedScope)
    );
    assert_eq!(exec.count(), 0);

    // Rollback v2 -> v1 produces monotonic gen 3 AND does NOT un-revoke grant-1!
    assert_eq!(store_mem.revocation_state().unwrap().min_bundle_sequence, 2);
    let replay_v1 = stage_and_validate(&cfg, standard_candidate("v1-replay", 1)).unwrap();
    assert_eq!(
        store_mem.publish(replay_v1, NOW_MS).unwrap_err(),
        StoreError::SequenceRollback
    );
    let g3 = store_mem
        .rollback_to_previous(NOW_MS)
        .expect("rollback to v1");
    assert_eq!(g3.generation, 3);
    assert_eq!(g3.bundle_version, "v1");
    assert_eq!(store_mem.revocation_state().unwrap().min_bundle_sequence, 2);
    let replay_v1_after =
        stage_and_validate(&cfg, standard_candidate("v1-replay-after", 1)).unwrap();
    assert_eq!(
        store_mem.publish(replay_v1_after, NOW_MS).unwrap_err(),
        StoreError::SequenceRollback
    );

    let revoked_after_rollback = auth.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    exec.maybe_execute(&revoked_after_rollback);
    assert_eq!(
        revoked_after_rollback.code,
        PolicyOutcomeCode::EvaluationFault
    );
    assert_eq!(
        revoked_after_rollback.error_class,
        Some(PolicyErrorClass::RevokedScope)
    );
    assert_eq!(exec.count(), 0);

    // Independent grant-2 continues working under gen 3
    let mut g2_req = eval_request("files", "file.read", 0, 0);
    g2_req.envelope.context.grant_id = Some("grant-2".to_owned());
    let g2_ok = auth.evaluate(&g2_req, NOW_MS);
    exec.maybe_execute(&g2_ok);
    assert_eq!(g2_ok.code, PolicyOutcomeCode::Allow);
    assert_eq!(exec.count(), 1);

    // Expiry blocks active generation
    let expired_out = auth.evaluate(&g2_req, NOW_MS + ONE_HOUR_MS + 10);
    assert_eq!(expired_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        expired_out.error_class,
        Some(PolicyErrorClass::PolicyExpired)
    );

    // Real file persistence across restart, plus fail-closed on corruption and deletion
    let dir = make_temp_dir("restart");
    let rev_path = dir.join("revocations.json");
    {
        let (store, res) = PolicyStore::open(Arc::new(FileRevocationPersistence::new(
            rev_path.clone(),
            false,
        )));
        assert!(res.is_ok());
        let g = store
            .publish(
                stage_and_validate(&cfg, standard_candidate("v1", 1)).unwrap(),
                NOW_MS,
            )
            .unwrap();
        assert_eq!(g.generation, 1);
        store
            .revoke(RevocationTarget::Grant("grant-1".to_owned()))
            .unwrap();
    }
    // Equal bundle_sequence with a DIFFERENT bundle digest MUST be rejected; reloading the exact
    // same bundle (matching bundle_sha256) at equal min_bundle_sequence succeeds after restart.
    let mut substituted_v2 = standard_candidate("v2", 2);
    substituted_v2.scopes.push("extra_scope".to_owned());
    substituted_v2 = sign_candidate(substituted_v2, &test_secret());
    assert_eq!(
        store_mem
            .publish(stage_and_validate(&cfg, substituted_v2).unwrap(), NOW_MS)
            .unwrap_err(),
        StoreError::SequenceRollback
    );
    let reload_same_v2 = store_mem
        .publish(
            stage_and_validate(&cfg, standard_candidate("v2", 2)).unwrap(),
            NOW_MS,
        )
        .expect("reloading identical bundle at min_bundle_sequence succeeds");
    assert_eq!(reload_same_v2.generation, 4);
    assert_eq!(reload_same_v2.bundle_version, "v2");

    // Idempotent reload of the same v2 must NOT overwrite retained previous (v1).
    let reload_same_v2_again = store_mem
        .publish(
            stage_and_validate(&cfg, standard_candidate("v2", 2)).unwrap(),
            NOW_MS,
        )
        .expect("idempotent reload of identical v2 succeeds");
    assert_eq!(reload_same_v2_again.generation, 5);
    let rollback_after_idempotent = store_mem
        .rollback_to_previous(NOW_MS)
        .expect("rollback after idempotent publish still returns v1");
    assert_eq!(rollback_after_idempotent.generation, 6);
    assert_eq!(rollback_after_idempotent.bundle_version, "v1");

    // Restart with require_existing=true preserves epoch, max_seen_generation, and revoked grant
    {
        let (restarted, res) = PolicyStore::open(Arc::new(FileRevocationPersistence::new(
            rev_path.clone(),
            true,
        )));
        assert!(res.is_ok());
        let restarted = Arc::new(restarted);
        let auth_r =
            CedarAuthorizer::new(Arc::clone(&restarted), Arc::new(InMemoryAuditSink::new(16)));
        // No active bundle loaded yet after restart -> blocked
        assert_eq!(
            auth_r
                .evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS)
                .error_class,
            Some(PolicyErrorClass::NoActivePolicy)
        );
        let next_gen = restarted
            .publish(
                stage_and_validate(&cfg, standard_candidate("v2", 2)).unwrap(),
                NOW_MS,
            )
            .unwrap();
        assert_eq!(next_gen.generation, 2);
        assert_eq!(
            auth_r
                .evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS)
                .error_class,
            Some(PolicyErrorClass::RevokedScope)
        );
        // FileRevocationPersistence::save MUST reject downgrades against on-disk state.
        let disk_backend = FileRevocationPersistence::new(rev_path.clone(), true);
        let current_disk = disk_backend
            .load()
            .unwrap()
            .expect("existing revocation state");
        assert_eq!(current_disk.min_bundle_sequence, 2);

        let mut downgraded_epoch = current_disk.clone();
        downgraded_epoch.revocation_epoch -= 1;
        downgraded_epoch.reseal();
        assert_eq!(
            disk_backend.save(&downgraded_epoch).unwrap_err(),
            PersistenceError::Corrupted
        );

        let mut downgraded_gen = current_disk.clone();
        downgraded_gen.max_seen_generation -= 1;
        downgraded_gen.reseal();
        assert_eq!(
            disk_backend.save(&downgraded_gen).unwrap_err(),
            PersistenceError::Corrupted
        );

        let mut downgraded_seq = current_disk.clone();
        downgraded_seq.min_bundle_sequence -= 1;
        downgraded_seq.reseal();
        assert_eq!(
            disk_backend.save(&downgraded_seq).unwrap_err(),
            PersistenceError::Corrupted
        );

        let mut dropped_grant = current_disk.clone();
        dropped_grant.revoked_grants.clear();
        dropped_grant.reseal();
        assert_eq!(
            disk_backend.save(&dropped_grant).unwrap_err(),
            PersistenceError::Corrupted
        );
    }
    // Symlinks (broken and valid) and unreadable paths MUST fail closed even when
    // require_existing == false (never silently reset to empty RevocationState).
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let broken_link = dir.join("broken_revocations.json");
        symlink(dir.join("does_not_exist.json"), &broken_link).expect("create broken symlink");
        let (broken_store, broken_res) =
            PolicyStore::open(Arc::new(FileRevocationPersistence::new(broken_link, false)));
        assert_eq!(broken_res.unwrap_err(), PersistenceError::Corrupted);
        assert!(!broken_store.is_freshness_confirmed());

        let valid_link = dir.join("valid_link_revocations.json");
        symlink(&rev_path, &valid_link).expect("create valid symlink");
        let (link_store, link_res) =
            PolicyStore::open(Arc::new(FileRevocationPersistence::new(valid_link, false)));
        assert_eq!(link_res.unwrap_err(), PersistenceError::Corrupted);
        assert!(!link_store.is_freshness_confirmed());

        let unreadable_dir = dir.join("unreadable_dir");
        fs::create_dir_all(&unreadable_dir).expect("create unreadable dir");
        let unreadable_path = unreadable_dir.join("revocations.json");
        let orig_perms = fs::metadata(&unreadable_dir).unwrap().permissions();
        fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        if fs::symlink_metadata(&unreadable_path).is_err() {
            let (perm_store, perm_res) = PolicyStore::open(Arc::new(
                FileRevocationPersistence::new(unreadable_path, false),
            ));
            assert_eq!(perm_res.unwrap_err(), PersistenceError::IoFailed);
            assert!(!perm_store.is_freshness_confirmed());
        }
        fs::set_permissions(&unreadable_dir, orig_perms).expect("restore dir perms");

        let regular_parent = dir.join("regular_parent_file");
        fs::write(&regular_parent, b"not a directory").expect("create regular file");
        let (not_dir_store, not_dir_res) = PolicyStore::open(Arc::new(
            FileRevocationPersistence::new(regular_parent.join("revocations.json"), false),
        ));
        assert_eq!(not_dir_res.unwrap_err(), PersistenceError::IoFailed);
        assert!(!not_dir_store.is_freshness_confirmed());
    }
    // Corrupt file -> fail-closed FreshnessUnconfirmed
    fs::write(&rev_path, "{corrupted").expect("corrupt file");
    {
        let (corrupt_store, res) = PolicyStore::open(Arc::new(FileRevocationPersistence::new(
            rev_path.clone(),
            true,
        )));
        assert_eq!(res.unwrap_err(), PersistenceError::Corrupted);
        assert!(!corrupt_store.is_freshness_confirmed());
        let auth_c = CedarAuthorizer::new(
            Arc::new(corrupt_store),
            Arc::new(InMemoryAuditSink::new(16)),
        );
        assert_eq!(
            auth_c
                .evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS)
                .error_class,
            Some(PolicyErrorClass::FreshnessUnconfirmed)
        );
    }
    // Missing required file -> fail-closed FreshnessUnconfirmed
    fs::remove_file(&rev_path).expect("remove file");
    {
        let (missing_store, res) =
            PolicyStore::open(Arc::new(FileRevocationPersistence::new(rev_path, true)));
        assert_eq!(res.unwrap_err(), PersistenceError::MissingRequiredState);
        assert!(!missing_store.is_freshness_confirmed());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rollback_guards_file_load_limits_and_staging_bounds_fail_closed() {
    let cfg = trusted_config(NOW_MS);
    let store = Arc::new(PolicyStore::new_in_memory());

    // 1. rollback_to_previous rejects expired previous generation.
    let mut soon_expiring = standard_candidate("v1-exp", 1);
    soon_expiring.expires_at_ms = NOW_MS + 100;
    soon_expiring = sign_candidate(soon_expiring, &test_secret());
    store
        .publish(stage_and_validate(&cfg, soon_expiring).unwrap(), NOW_MS)
        .unwrap();
    store
        .publish(
            stage_and_validate(&cfg, standard_candidate("v2-fresh", 2)).unwrap(),
            NOW_MS,
        )
        .unwrap();
    assert_eq!(
        store.rollback_to_previous(NOW_MS + 200).unwrap_err(),
        StoreError::BundleExpired
    );

    // 2. rollback_to_previous rejects revoked previous generation.
    store
        .revoke(RevocationTarget::Bundle("v1-exp".to_owned()))
        .unwrap();
    assert_eq!(
        store.rollback_to_previous(NOW_MS).unwrap_err(),
        StoreError::BundleRevoked
    );

    // 3. rollback_to_previous rejects when freshness_confirmed == false.
    store.mark_freshness_unconfirmed();
    assert_eq!(
        store.rollback_to_previous(NOW_MS).unwrap_err(),
        StoreError::FreshnessUnconfirmed
    );

    // 4. FileRevocationPersistence::load rejects directories and oversized files (> 4 MiB).
    let dir = make_temp_dir("limits");
    let sub_dir = dir.join("as_dir");
    fs::create_dir_all(&sub_dir).expect("create subdir");
    let (dir_store, dir_res) =
        PolicyStore::open(Arc::new(FileRevocationPersistence::new(sub_dir, false)));
    assert_eq!(dir_res.unwrap_err(), PersistenceError::Corrupted);
    assert!(!dir_store.is_freshness_confirmed());

    let big_path = dir.join("oversized.json");
    let big_file = fs::File::create(&big_path).expect("create oversized file");
    big_file
        .set_len(4 * 1024 * 1024 + 1)
        .expect("extend oversized file");
    drop(big_file);
    let (big_store, big_res) =
        PolicyStore::open(Arc::new(FileRevocationPersistence::new(big_path, false)));
    assert_eq!(big_res.unwrap_err(), PersistenceError::Oversized);
    assert!(!big_store.is_freshness_confirmed());
    let _ = fs::remove_dir_all(&dir);

    // 5. Optional schema attribute listed in required_context_fields must be present in examples.
    let mut missing_opt_req = standard_candidate("v1-opt-req", 1);
    missing_opt_req
        .required_context_fields
        .push("grant_id".to_owned());
    missing_opt_req = sign_candidate(missing_opt_req, &test_secret());
    assert!(matches!(
        stage_and_validate(&cfg, missing_opt_req),
        Err(BundleLoadError::ExampleInvalid { .. })
    ));

    // 6. Oversized per-request entities_json (> 1024 items) fails closed with InvalidRequest.
    let clean_store = Arc::new(PolicyStore::new_in_memory());
    clean_store
        .publish(
            stage_and_validate(&cfg, standard_candidate("v1", 1)).unwrap(),
            NOW_MS,
        )
        .unwrap();
    let auth = CedarAuthorizer::new(clean_store, Arc::new(InMemoryAuditSink::new(16)));
    let mut huge_entities = eval_request("files", "file.read", 0, 0);
    let items: Vec<serde_json::Value> = (0..1_025)
        .map(|i| {
            serde_json::json!({
                "uid": { "type": "Guanxi::Resource", "id": format!("extra-{i}") },
                "attrs": { "restricted": false },
                "parents": []
            })
        })
        .collect();
    huge_entities.entities_json = Some(serde_json::Value::Array(items));
    let huge_out = auth.evaluate(&huge_entities, NOW_MS);
    assert_eq!(huge_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(huge_out.error_class, Some(PolicyErrorClass::InvalidRequest));
    assert!(!huge_out.allow_execution);
}

#[test]
fn full_access_reconciliation_deadline_repeat_grouping_and_canary_redaction() {
    let cfg = trusted_config(NOW_MS);
    let store = Arc::new(PolicyStore::new_in_memory());
    let sink = Arc::new(InMemoryAuditSink::with_start_id(42, 64));
    let auth = CedarAuthorizer::new(Arc::clone(&store), sink.clone());
    let exec = TestExecutor::new();
    store
        .publish(
            stage_and_validate(&cfg, standard_candidate("v1", 1)).unwrap(),
            NOW_MS,
        )
        .unwrap();

    // FullAccess + human_approved + model_vote_allow do NOT override EvaluationFault
    let mut full = eval_request("email", "email.send", i64::MAX, 1);
    full.mode = AuthorizationMode::FullAccess;
    full.human_approved = true;
    full.model_vote_allow = true;
    let canary = "CANARY_SECRET_TOKEN_987654";
    full.envelope.context.input_text_preview = Some(canary.to_owned());
    full.envelope.target_resource = format!("/secret/{canary}");
    full.principal_id = canary.to_owned();
    full.resource_id = canary.to_owned();

    // Repeat identical fault 3 times: grouped with repeat_count == 3, event_id == 42, zero silent Allow
    let mut last_out = None;
    for expected_repeat in 1..=3u64 {
        let out = auth.evaluate(&full, NOW_MS);
        exec.maybe_execute(&out);
        assert_eq!(out.code, PolicyOutcomeCode::EvaluationFault);
        assert!(!out.allow_execution);
        let ev = out.audit_event.as_ref().expect("audit event");
        assert_eq!(ev.event_id, 42);
        assert_eq!(ev.repeat_count, expected_repeat);
        assert_eq!(ev.action_type, "email.send");
        assert_eq!(ev.bundle_version, "v1");
        assert_eq!(ev.error_class, PolicyErrorClass::IntegerOverflow);
        assert!(out.client_message.contains("Отправка остановлена."));
        assert!(out.client_message.contains("Событие 42."));
        last_out = Some(out);
    }
    assert_eq!(exec.count(), 0);
    assert_eq!(sink.events().len(), 1);
    assert_eq!(sink.total_occurrences(), 3);

    // Ensure secret canary never appears in response, decision, PortError, or audit JSON
    let out = last_out.unwrap();
    let stored_events = sink.events();
    let out_ev = out.audit_event.as_ref().expect("audit event");
    assert!(out_ev.warning_queued_us >= out_ev.duration_us);
    assert_eq!(out.warning_queued_us, Some(out_ev.warning_queued_us));
    assert_eq!(stored_events[0].warning_queued_us, out_ev.warning_queued_us);
    let audit_json = serde_json::to_string(&stored_events).unwrap();
    assert!(!out.client_message.contains(canary));
    assert!(!format!("{:?}", out.decision).contains(canary));
    assert!(!audit_json.contains(canary));
    if let Some(ref pe) = out.port_error {
        assert!(!pe.message.contains(canary));
        assert!(!format!("{pe:?}").contains(canary));
        assert!(!format!("{pe}").contains(canary));
        assert!(!serde_json::to_string(&pe.data).unwrap().contains(canary));
    }

    // Canary stuffed into an unknown action_id must NOT leak into audit action_type either
    let mut canary_action = eval_request("files", canary, 0, 0);
    canary_action.envelope.action_id = canary.to_owned();
    let ca_out = auth.evaluate(&canary_action, NOW_MS);
    assert_eq!(ca_out.code, PolicyOutcomeCode::EvaluationFault);
    let ca_ev = ca_out.audit_event.unwrap();
    assert!(!ca_ev.action_type.contains(canary));
    assert_eq!(ca_ev.action_type, "external_write");

    // Canary stuffed into an unknown scope (both ScopeNotCovered and pre-snapshot PossiblySent)
    // must NOT leak into audit events, client messages, or PortError.
    let canary_scope_req = eval_request(canary, "file.read", 0, 0);
    let cs_out = auth.evaluate(&canary_scope_req, NOW_MS);
    assert_eq!(cs_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(cs_out.error_class, Some(PolicyErrorClass::ScopeNotCovered));
    assert_eq!(cs_out.audit_event.as_ref().unwrap().scope, "redacted_scope");
    assert!(!serde_json::to_string(&sink.events())
        .unwrap()
        .contains(canary));
    assert!(!cs_out.client_message.contains(canary));
    assert!(
        !serde_json::to_string(&cs_out.port_error.as_ref().unwrap().data)
            .unwrap()
            .contains(canary)
    );

    let mut canary_scope_rec = eval_request(canary, "file.read", 0, 0);
    canary_scope_rec.effect_state = EffectState::PossiblySent;
    let csr_out = auth.evaluate(&canary_scope_rec, NOW_MS);
    assert_eq!(
        csr_out.error_class,
        Some(PolicyErrorClass::ReconciliationRequired)
    );
    assert_eq!(csr_out.audit_event.as_ref().unwrap().scope, "unknown_scope");
    assert!(!serde_json::to_string(&sink.events())
        .unwrap()
        .contains(canary));

    // Envelope/request action_id mismatch MUST fail closed with InvalidRequest.
    let mut mismatch_action = eval_request("files", "file.read", 0, 0);
    mismatch_action.envelope.action_id = "email.send".to_owned();
    let ma_out = auth.evaluate(&mismatch_action, NOW_MS);
    exec.maybe_execute(&ma_out);
    assert_eq!(ma_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(ma_out.error_class, Some(PolicyErrorClass::InvalidRequest));
    assert!(!ma_out.allow_execution);
    assert_eq!(exec.count(), 0);

    // extra_context type mismatch classifies as TypeError (not MissingRequiredFact), while missing
    // schema-required context field classifies as MissingRequiredFact.
    let mut bad_type = eval_request("files", "file.read", 0, 0);
    bad_type
        .extra_context
        .insert("amount".to_owned(), serde_json::json!("not-an-integer"));
    let bt_out = auth.evaluate(&bad_type, NOW_MS);
    assert_eq!(bt_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(bt_out.error_class, Some(PolicyErrorClass::TypeError));

    let mut missing_amount = eval_request("files", "file.read", 0, 0);
    missing_amount.extra_context.remove("amount");
    let mamt_out = auth.evaluate(&missing_amount, NOW_MS);
    assert_eq!(mamt_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        mamt_out.error_class,
        Some(PolicyErrorClass::MissingRequiredFact)
    );

    // PossiblySent requires reconciliation even with FullAccess + human approval + valid policy
    let mut possibly_sent = eval_request("files", "file.read", 0, 0);
    possibly_sent.mode = AuthorizationMode::FullAccess;
    possibly_sent.human_approved = true;
    possibly_sent.effect_state = EffectState::PossiblySent;
    let rec_out = auth.evaluate(&possibly_sent, NOW_MS);
    exec.maybe_execute(&rec_out);
    assert_eq!(rec_out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        rec_out.error_class,
        Some(PolicyErrorClass::ReconciliationRequired)
    );
    assert!(rec_out.requires_reconciliation);
    assert!(!rec_out.allow_execution);
    assert_eq!(exec.count(), 0);

    // Late answer after deadline is discarded
    let mut bounded = eval_request("files", "file.read", 0, 0);
    bounded.deadline_ms = Some(NOW_MS + 10);
    let tick = AtomicU64::new(NOW_MS);
    let late = auth.evaluate_with_hook(
        &bounded,
        || tick.load(Ordering::SeqCst),
        || tick.store(NOW_MS + 11, Ordering::SeqCst),
    );
    exec.maybe_execute(&late);
    assert_eq!(late.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        late.error_class,
        Some(PolicyErrorClass::TimeoutOrLateResult)
    );
    assert!(!late.allow_execution);
    assert_eq!(exec.count(), 0);
}

#[test]
fn revocation_and_identifier_hygiene_block_padded_and_control_char_ids() {
    let cfg = trusted_config(NOW_MS);
    let store = Arc::new(PolicyStore::new_in_memory());
    let auth = CedarAuthorizer::new(Arc::clone(&store), Arc::new(InMemoryAuditSink::new(64)));
    let exec = TestExecutor::new();
    store
        .publish(
            stage_and_validate(&cfg, standard_candidate("v1", 1)).unwrap(),
            NOW_MS,
        )
        .unwrap();

    store
        .revoke(RevocationTarget::Grant("grant-1".to_owned()))
        .expect("revoke grant-1");
    store
        .revoke(RevocationTarget::Peer("peer-1".to_owned()))
        .expect("revoke peer-1");
    store
        .revoke(RevocationTarget::Scope("files".to_owned()))
        .expect("revoke files scope");

    // Revoked grant/peer/scope with surrounding whitespace or trailing newline MUST stay blocked.
    let revoked_cases = [
        ("dest", Some(" grant-1 "), None),
        ("dest", Some("grant-2"), Some(" peer-1 ")),
        ("dest", Some("grant-2"), Some("peer-1\n")),
        (" files ", Some("grant-2"), None),
    ];
    for (scope, grant_id, peer_id) in revoked_cases {
        let mut req = eval_request(scope, "dest.check", 0, 0);
        req.envelope.context.grant_id = grant_id.map(str::to_owned);
        req.envelope.context.peer_id = peer_id.map(str::to_owned);
        req.entities_json = Some(serde_json::json!([
            {
                "uid": { "type": "Guanxi::Resource", "id": "marker" },
                "attrs": { "restricted": false },
                "parents": []
            }
        ]));
        let out = auth.evaluate(&req, NOW_MS);
        exec.maybe_execute(&out);
        assert_eq!(out.code, PolicyOutcomeCode::EvaluationFault);
        assert_eq!(out.error_class, Some(PolicyErrorClass::RevokedScope));
        assert!(!out.allow_execution);
    }

    // Unrevoked whitespace-padded or control-char grant/peer IDs MUST be rejected as InvalidRequest.
    let dirty_cases = [
        (Some(" grant-2 "), None),
        (Some("grant-2"), Some(" peer-2 ")),
        (Some("grant-2"), Some("peer-2\n")),
        (Some("grant-1\0"), None),
    ];
    for (grant_id, peer_id) in dirty_cases {
        let mut req = eval_request("dest", "dest.check", 0, 0);
        req.envelope.context.grant_id = grant_id.map(str::to_owned);
        req.envelope.context.peer_id = peer_id.map(str::to_owned);
        req.entities_json = Some(serde_json::json!([
            {
                "uid": { "type": "Guanxi::Resource", "id": "marker" },
                "attrs": { "restricted": false },
                "parents": []
            }
        ]));
        let out = auth.evaluate(&req, NOW_MS);
        exec.maybe_execute(&out);
        assert_eq!(out.code, PolicyOutcomeCode::EvaluationFault);
        assert_eq!(out.error_class, Some(PolicyErrorClass::InvalidRequest));
        assert!(!out.allow_execution);
    }
    assert_eq!(exec.count(), 0);
}

#[test]
fn literal_none_bundle_version_and_clock_skew_consistency_work() {
    let mut cfg = trusted_config(NOW_MS);
    cfg.max_clock_skew_ms = 5_000;
    let mut candidate = standard_candidate("none", 1);
    candidate.issued_at_ms = NOW_MS + 2_000;
    candidate.expires_at_ms = NOW_MS + ONE_HOUR_MS;
    candidate = sign_candidate(candidate, &test_secret());

    let store = Arc::new(PolicyStore::new_in_memory());
    let auth = CedarAuthorizer::new(Arc::clone(&store), Arc::new(InMemoryAuditSink::new(16)));
    let validated =
        stage_and_validate(&cfg, candidate).expect("bundle within max_clock_skew_ms stages");
    store
        .publish(validated, NOW_MS)
        .expect("publish honors max_clock_skew_ms");

    let ok = auth.evaluate(&eval_request("files", "file.read", 0, 0), NOW_MS);
    assert_eq!(ok.code, PolicyOutcomeCode::Allow);
    assert_eq!(ok.bundle_version.as_deref(), Some("none"));
    assert!(ok.allow_execution);

    let fault = auth.evaluate(&eval_request("email", "email.send", i64::MAX, 1), NOW_MS);
    assert_eq!(fault.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(fault.bundle_version.as_deref(), Some("none"));
    assert_eq!(fault.audit_event.as_ref().unwrap().bundle_version, "none");
}
