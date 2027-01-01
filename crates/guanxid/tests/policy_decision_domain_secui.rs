//! Integration tests for `#85` post-`Allow` `SecUiApproval` parameter binding and strict
//! outbound domain dispatch checks beyond `DomainTrustBinding::matches_origin_and_class`.

#[path = "policy_decision_common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};

use guanxi_contract::policy::{ActionClass, EgressZone, PolicyEffect, TaintLevel, TrustLevel};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultRef};
use guanxi_contract::BANK_CARD_DENY;
use guanxid::authorization::{
    compute_input_binding_sha256, compute_secui_binding_sha256, stage_and_validate,
    standard_policy_bundle_candidate, standard_trusted_policy_config, CedarAuthorizer,
    DecisionPolicyEvaluator, InMemoryAuditSink, PolicyErrorClass, PolicyOutcomeCode, PolicyStore,
    RevocationTarget, SecUiApprovalProvider, SecUiApprovalRecord, SecUiBindingParams,
    TrustedActionFacts,
};

use common::{
    basic_facts, domain_binding_record, domain_dispatch_facts, grant_record, make_envelope,
    owner_local, sample_budget, secui_record, test_secret, FixedClock, MapDomainProvider,
    MapGrantProvider, MapIdentityProvider, SingleFactsProvider, TestExecutor, TestHarness, NOW_MS,
    ONE_HOUR_MS, TEST_ISSUER, TEST_KEY_ID,
};

#[test]
fn secui_approval_fires_only_after_clean_allow_and_binds_params_generation_and_epoch() {
    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![],
        Some(NOW_MS + ONE_HOUR_MS),
    ));

    let base_env = make_envelope(
        "crit-1",
        ActionClass::CriticalBiometric,
        TrustLevel::L4,
        "op://delete-account",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    let mut facts = TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::CriticalBiometric),
        trusted_egress_zone: Some(EgressZone::ZeroEgress),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        taint_fact_present: true,
        ..TrustedActionFacts::default()
    };
    harness.facts.set(Some(facts.clone()));

    // 1. Clean L4 without approval -> RequireSecUiApproval (after clean Cedar Allow), 0 exec calls.
    let calls_before_prompt = harness.secui.call_count();
    let prompt = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(prompt.outcome.code, PolicyOutcomeCode::Allow);
    assert_eq!(prompt.decision.effect, PolicyEffect::RequireSecUiApproval);
    assert!(!prompt.outcome.allow_execution);
    assert!(prompt.verified_target.is_none());
    assert_eq!(harness.secui.call_count(), calls_before_prompt);
    exec.run_if_allowed(&prompt);

    // 2. Bind approval to exact parameters, gen=1, rev_epoch=0.
    let target_desc = "action:critical.op:op://delete-account";
    let digest = compute_secui_binding_sha256(&SecUiBindingParams {
        user_id: "user-alice",
        profile_id: "profile-main",
        project_id: Some("proj-1"),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
        grant_id: "grant-1",
        action_id: "crit-1",
        action_class: ActionClass::CriticalBiometric,
        required_trust: TrustLevel::L4,
        egress_zone: EgressZone::ZeroEgress,
        effective_taint: TaintLevel::CleanUserIntent,
        target_descriptor: target_desc,
        sensitivity_class: None,
        vault_refs: &[],
        request_budget: None,
        input_binding_sha256: None,
        generation: harness.active_generation,
        revocation_epoch: 0,
        policy_bundle_sha256: &harness.active_bundle_sha256,
    });
    harness.secui.insert(secui_record(
        "appr-1",
        &digest,
        target_desc,
        harness.active_generation,
        0,
        true,
        NOW_MS + 60_000,
    ));
    let mut approved_env = base_env.clone();
    approved_env.action_sha256 = digest.clone();
    facts.approval_id = Some("appr-1".to_owned());
    harness.facts.set(Some(facts.clone()));

    let ok = harness.evaluator.evaluate_action(&approved_env);
    assert_eq!(ok.decision.effect, PolicyEffect::Allow);
    assert!(ok.outcome.allow_execution);

    // 3. Parameter substitution (different target) invalidates approval.
    let mut sub_env = approved_env.clone();
    sub_env.target_resource = "op://delete-other".to_owned();
    let sub_res = harness.evaluator.evaluate_action(&sub_env);
    assert_eq!(sub_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
    assert_eq!(sub_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(sub_res.decision.reason_code, "SECUI_APPROVAL_INVALID");
    exec.run_if_allowed(&sub_res);

    // 3b. OwnerContext changes before evaluate_action invalidate the old approval digest;
    //     non-local principal is rejected even earlier in Cedar with 0 SecUI calls.
    let mut rev_changed = owner_local();
    rev_changed.membership_revision = 2;
    let mut peer_changed = owner_local();
    peer_changed.peer_id = Some("peer-2".to_owned());
    for changed_owner in [rev_changed, peer_changed] {
        harness.identity.insert("task-1", changed_owner);
        let owner_res = harness.evaluator.evaluate_action(&approved_env);
        assert_eq!(owner_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(owner_res.decision.effect, PolicyEffect::Deny);
        assert_eq!(owner_res.decision.reason_code, "SECUI_APPROVAL_INVALID");
        exec.run_if_allowed(&owner_res);
    }
    let non_local_digest = compute_secui_binding_sha256(&SecUiBindingParams {
        user_id: "user-alice",
        profile_id: "profile-main",
        project_id: Some("proj-1"),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: false,
        grant_id: "grant-1",
        action_id: "crit-1",
        action_class: ActionClass::CriticalBiometric,
        required_trust: TrustLevel::L4,
        egress_zone: EgressZone::ZeroEgress,
        effective_taint: TaintLevel::CleanUserIntent,
        target_descriptor: target_desc,
        sensitivity_class: None,
        vault_refs: &[],
        request_budget: None,
        input_binding_sha256: None,
        generation: harness.active_generation,
        revocation_epoch: 0,
        policy_bundle_sha256: &harness.active_bundle_sha256,
    });
    assert_ne!(non_local_digest, digest);
    let calls_before_non_local = harness.secui.call_count();
    let mut non_local = owner_local();
    non_local.is_owner_local = false;
    harness.identity.insert("task-1", non_local);
    let non_local_res = harness.evaluator.evaluate_action(&approved_env);
    assert_eq!(
        non_local_res.outcome.code,
        PolicyOutcomeCode::ExplicitForbid
    );
    assert_eq!(non_local_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(non_local_res.decision.reason_code, "CEDAR_EXPLICIT_FORBID");
    assert_eq!(harness.secui.call_count(), calls_before_non_local);
    exec.run_if_allowed(&non_local_res);
    harness.identity.insert("task-1", owner_local());

    // 4. Denied / unapproved / expired / future-dated approvals never allow execution.
    harness.secui.insert(secui_record(
        "appr-denied",
        &digest,
        target_desc,
        harness.active_generation,
        0,
        false,
        NOW_MS + 60_000,
    ));
    let mut denied_facts = facts.clone();
    denied_facts.approval_id = Some("appr-denied".to_owned());
    harness.facts.set(Some(denied_facts));
    let denied_res = harness.evaluator.evaluate_action(&approved_env);
    assert_eq!(denied_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
    assert_eq!(denied_res.decision.effect, PolicyEffect::Deny);
    harness.secui.insert(secui_record(
        "appr-exp",
        &digest,
        target_desc,
        harness.active_generation,
        0,
        true,
        NOW_MS,
    ));
    let mut exp_facts = facts.clone();
    exp_facts.approval_id = Some("appr-exp".to_owned());
    harness.facts.set(Some(exp_facts));
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&approved_env)
            .decision
            .effect,
        PolicyEffect::Deny
    );
    let mut future_rec = secui_record(
        "appr-future",
        &digest,
        target_desc,
        harness.active_generation,
        0,
        true,
        NOW_MS + 60_000,
    );
    future_rec.approval.decided_at_ms = NOW_MS + 1;
    harness.secui.insert(future_rec);
    let mut future_facts = facts.clone();
    future_facts.approval_id = Some("appr-future".to_owned());
    harness.facts.set(Some(future_facts));
    let future_res = harness.evaluator.evaluate_action(&approved_env);
    assert_eq!(future_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
    assert_eq!(future_res.decision.reason_code, "SECUI_APPROVAL_INVALID");

    // 5. ExplicitForbid (UntrustedWeb + L4) and EvaluationFault (missing taint) never ask SecUI.
    let calls_before_deny_fault = harness.secui.call_count();
    harness.facts.set(Some(TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::CriticalBiometric),
        trusted_egress_zone: Some(EgressZone::ZeroEgress),
        trusted_taint_level: Some(TaintLevel::UntrustedWeb),
        taint_fact_present: true,
        approval_id: Some("appr-1".to_owned()),
        ..TrustedActionFacts::default()
    }));
    let forbid_res = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(forbid_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
    assert_eq!(forbid_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(harness.secui.call_count(), calls_before_deny_fault);

    harness.facts.set(Some(TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::CriticalBiometric),
        trusted_egress_zone: Some(EgressZone::ZeroEgress),
        taint_fact_present: false,
        approval_id: Some("appr-1".to_owned()),
        ..TrustedActionFacts::default()
    }));
    let fault_res = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(fault_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(fault_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(harness.secui.call_count(), calls_before_deny_fault);

    // 6. Policy generation bump and A->B->A rollback invalidate gen=1 approval.
    harness.facts.set(Some(facts.clone()));
    let (_gen2, _sha2) = harness.publish_next("decision-v2", 2);
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&approved_env)
            .decision
            .effect,
        PolicyEffect::Deny
    );
    let gen3 = harness
        .store
        .rollback_to_previous(NOW_MS)
        .expect("rollback A->B->A");
    assert_eq!(gen3.generation, 3);
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&approved_env)
            .decision
            .effect,
        PolicyEffect::Deny
    );

    // 7. Re-approved for gen=3, then unrelated revocation bumps epoch -> old approval denied.
    let digest_g3 = compute_secui_binding_sha256(&SecUiBindingParams {
        user_id: "user-alice",
        profile_id: "profile-main",
        project_id: Some("proj-1"),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
        grant_id: "grant-1",
        action_id: "crit-1",
        action_class: ActionClass::CriticalBiometric,
        required_trust: TrustLevel::L4,
        egress_zone: EgressZone::ZeroEgress,
        effective_taint: TaintLevel::CleanUserIntent,
        target_descriptor: target_desc,
        sensitivity_class: None,
        vault_refs: &[],
        request_budget: None,
        input_binding_sha256: None,
        generation: 3,
        revocation_epoch: 0,
        policy_bundle_sha256: &gen3.bundle_sha256,
    });
    harness.secui.insert(secui_record(
        "appr-g3",
        &digest_g3,
        target_desc,
        3,
        0,
        true,
        NOW_MS + 60_000,
    ));
    let mut env_g3 = base_env;
    env_g3.action_sha256 = digest_g3;
    let mut facts_g3 = facts;
    facts_g3.approval_id = Some("appr-g3".to_owned());
    harness.facts.set(Some(facts_g3));
    assert_eq!(
        harness.evaluator.evaluate_action(&env_g3).decision.effect,
        PolicyEffect::Allow
    );
    harness
        .store
        .revoke(RevocationTarget::Grant("unrelated-grant".to_owned()))
        .expect("bump revocation epoch");
    assert_eq!(
        harness.evaluator.evaluate_action(&env_g3).decision.effect,
        PolicyEffect::Deny
    );
    assert_eq!(exec.count(), 0);
}

#[test]
fn domain_dispatch_allows_exact_binding_and_blocks_every_single_violation() {
    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L3,
        vec![],
        Some(NOW_MS + ONE_HOUR_MS),
    ));

    let sha = harness.active_bundle_sha256.clone();
    let base_binding = domain_binding_record(&sha);
    let base_dispatch = domain_dispatch_facts(&sha);
    let mut base_env = make_envelope(
        "send-1",
        ActionClass::ExternalWrite,
        TrustLevel::L3,
        "https://shop.example.com/checkout/pay",
        EgressZone::AllowlistedExternal,
        TaintLevel::CleanUserIntent,
        false,
    );
    base_env.context.target_origin = Some("https://shop.example.com".to_owned());
    base_env.context.sensitivity_class = Some(DataSensitivityClass::SecretCredential);

    let base_facts = TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::ExternalWrite),
        trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        trusted_sensitivity_class: Some(DataSensitivityClass::SecretCredential),
        trusted_target_origin: Some("https://shop.example.com".to_owned()),
        domain_dispatch: Some(base_dispatch.clone()),
        taint_fact_present: true,
        ..TrustedActionFacts::default()
    };

    // Positive exact match.
    harness.domains.insert(base_binding.clone());
    harness.facts.set(Some(base_facts.clone()));
    let pos = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(pos.decision.effect, PolicyEffect::Allow);
    assert!(pos.outcome.allow_execution);

    // Negative 1: Method changed (and empty N-1 allowed_methods).
    let mut bad_method = base_facts.clone();
    bad_method.domain_dispatch.as_mut().unwrap().method = "GET".to_owned();
    harness.facts.set(Some(bad_method));
    let r = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(r.decision.reason_code, "DOMAIN_METHOD_DENIED");
    exec.run_if_allowed(&r);

    let mut empty_methods = base_binding.clone();
    empty_methods.binding.allowed_methods.clear();
    harness.domains.insert(empty_methods);
    harness.facts.set(Some(base_facts.clone()));
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&base_env)
            .decision
            .reason_code,
        "DOMAIN_METHOD_DENIED"
    );

    // Negative 2: Path boundary / traversal / percent-encoding bypasses.
    harness.domains.insert(base_binding.clone());
    for bad_path in [
        "/checkout-evil/pay",
        "/checkout/../admin",
        "/checkout/%2e%2e/admin",
        "/checkout/%2E%2E/admin",
        "/checkout%2fadmin",
        "/checkout//",
        "/checkout/pay//",
        "/checkout//pay",
        "/checkout/..;/admin",
        "/checkout/..%3B/admin",
        "/checkout/..%3b/admin",
        "/checkout/p\u{00e9}y",
        "/",
        "/checkout?x=1",
        "/checkout#frag",
    ] {
        let mut f = base_facts.clone();
        f.domain_dispatch.as_mut().unwrap().path = bad_path.to_owned();
        harness.facts.set(Some(f));
        let r = harness.evaluator.evaluate_action(&base_env);
        assert_eq!(
            r.decision.reason_code, "DOMAIN_PATH_DENIED",
            "path={bad_path}"
        );
        exec.run_if_allowed(&r);
    }

    // Negative 3: Sensitivity class mismatch.
    let mut bad_cls_facts = base_facts.clone();
    bad_cls_facts.trusted_sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
    bad_cls_facts
        .domain_dispatch
        .as_mut()
        .unwrap()
        .sensitivity_class = DataSensitivityClass::GovIdDocument;
    let mut bad_cls_env = base_env.clone();
    bad_cls_env.context.sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
    harness.facts.set(Some(bad_cls_facts));
    let r = harness.evaluator.evaluate_action(&bad_cls_env);
    assert_eq!(r.decision.reason_code, "DOMAIN_CLASS_DENIED");
    exec.run_if_allowed(&r);

    let mut dup_cls_binding = base_binding.clone();
    dup_cls_binding.binding.allowed_classes = vec![
        DataSensitivityClass::SecretCredential,
        DataSensitivityClass::SecretCredential,
    ];
    harness.domains.insert(dup_cls_binding);
    harness.facts.set(Some(base_facts.clone()));
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&base_env)
            .decision
            .reason_code,
        "DOMAIN_CLASS_DENIED"
    );
    harness.domains.insert(base_binding.clone());

    // Negative 4: Origin changed / non-HTTPS.
    let mut bad_orig_facts = base_facts.clone();
    bad_orig_facts.trusted_target_origin = Some("https://evil.example.com".to_owned());
    bad_orig_facts
        .domain_dispatch
        .as_mut()
        .unwrap()
        .target_origin = "https://evil.example.com".to_owned();
    let mut bad_orig_env = base_env.clone();
    bad_orig_env.context.target_origin = Some("https://evil.example.com".to_owned());
    harness.facts.set(Some(bad_orig_facts));
    let r = harness.evaluator.evaluate_action(&bad_orig_env);
    assert_eq!(r.decision.effect, PolicyEffect::Deny);
    exec.run_if_allowed(&r);

    let mut http_facts = base_facts.clone();
    http_facts.trusted_target_origin = Some("http://shop.example.com".to_owned());
    http_facts.domain_dispatch.as_mut().unwrap().target_origin =
        "http://shop.example.com".to_owned();
    let mut http_env = base_env.clone();
    http_env.context.target_origin = Some("http://shop.example.com".to_owned());
    harness.facts.set(Some(http_facts));
    assert_eq!(
        harness.evaluator.evaluate_action(&http_env).decision.effect,
        PolicyEffect::Deny
    );

    // Negative 5: Single-request budget exceeded.
    let mut bad_single = base_facts.clone();
    bad_single.domain_dispatch.as_mut().unwrap().request_budget = sample_budget(1_000_001, 1, 1, 1);
    harness.facts.set(Some(bad_single));
    let r = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(r.decision.reason_code, "DOMAIN_SINGLE_BUDGET_EXCEEDED");
    exec.run_if_allowed(&r);

    // Negative 6: Cumulative budget exceeded (and overflow).
    let mut bad_cum = base_facts.clone();
    bad_cum.domain_dispatch.as_mut().unwrap().request_budget = sample_budget(700_000, 1, 1, 1);
    harness.facts.set(Some(bad_cum));
    let r = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(r.decision.reason_code, "DOMAIN_CUMULATIVE_BUDGET_EXCEEDED");
    exec.run_if_allowed(&r);

    let mut overflow_binding = base_binding.clone();
    overflow_binding.cumulative_spent.max_usd_micros = u64::MAX;
    harness.domains.insert(overflow_binding);
    harness.facts.set(Some(base_facts.clone()));
    assert_eq!(
        harness.evaluator.evaluate_action(&base_env).decision.effect,
        PolicyEffect::Deny
    );

    // Negative 7: Guest peer / foreign owner / mismatched profile rejected.
    harness.domains.insert(base_binding.clone());
    let mut guest = owner_local();
    guest.is_owner_local = false;
    guest.peer_id = Some("guest-peer-1".to_owned());
    harness.identity.insert("task-1", guest);
    let r = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(r.decision.reason_code, "DOMAIN_OWNER_MISMATCH");
    exec.run_if_allowed(&r);
    harness.identity.insert("task-1", owner_local());

    let mut foreign_owner_binding = base_binding.clone();
    foreign_owner_binding.owner_user_id = "user-bob".to_owned();
    harness.domains.insert(foreign_owner_binding);
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&base_env)
            .decision
            .reason_code,
        "DOMAIN_OWNER_MISMATCH"
    );

    // Negative 8: policy_sha256 mismatch / TTL expired / revoked binding.
    let mut bad_sha_binding = base_binding.clone();
    bad_sha_binding.binding.policy_sha256 = Some("b".repeat(64));
    harness.domains.insert(bad_sha_binding);
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&base_env)
            .decision
            .reason_code,
        "DOMAIN_POLICY_SHA_MISMATCH"
    );

    let mut expired_binding = base_binding.clone();
    expired_binding.binding.expires_at_ms = Some(NOW_MS);
    harness.domains.insert(expired_binding);
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&base_env)
            .decision
            .reason_code,
        "DOMAIN_TTL_DENIED"
    );

    let mut revoked_binding = base_binding.clone();
    revoked_binding.binding.revoked = true;
    harness.domains.insert(revoked_binding);
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&base_env)
            .decision
            .reason_code,
        "DOMAIN_BINDING_REVOKED"
    );

    // Negative 9: Missing DomainDispatchFacts (matches_origin_and_class alone is insufficient).
    harness.domains.insert(base_binding.clone());
    let mut no_dispatch = base_facts.clone();
    no_dispatch.domain_dispatch = None;
    harness.facts.set(Some(no_dispatch));
    assert_eq!(
        harness.evaluator.evaluate_action(&base_env).decision.effect,
        PolicyEffect::Deny
    );

    // Negative 10: Spoofed ZeroEgress/PublicWeb/SecretVault, ReadOnly+dispatch, PAN in path,
    // and UntrustedWeb on domain.send.
    for zone in [
        EgressZone::ZeroEgress,
        EgressZone::PublicWeb,
        EgressZone::SecretVault,
    ] {
        let mut bad_zone_facts = base_facts.clone();
        bad_zone_facts.trusted_egress_zone = Some(zone);
        let mut bad_zone_env = base_env.clone();
        bad_zone_env.context.egress_zone = zone;
        harness.facts.set(Some(bad_zone_facts));
        let r = harness.evaluator.evaluate_action(&bad_zone_env);
        assert_eq!(r.decision.effect, PolicyEffect::Deny, "zone={zone:?}");
        assert_eq!(r.decision.reason_code, "DOMAIN_ORIGIN_DENIED");
        exec.run_if_allowed(&r);
    }

    let mut readonly_dispatch_facts = base_facts.clone();
    readonly_dispatch_facts.trusted_action_class = Some(ActionClass::ReadOnly);
    let mut readonly_dispatch_env = base_env.clone();
    readonly_dispatch_env.action_class = ActionClass::ReadOnly;
    harness.facts.set(Some(readonly_dispatch_facts));
    let ro_res = harness.evaluator.evaluate_action(&readonly_dispatch_env);
    assert_eq!(ro_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        ro_res.outcome.error_class,
        Some(PolicyErrorClass::InvalidRequest)
    );
    exec.run_if_allowed(&ro_res);

    let mut pan_path_facts = base_facts.clone();
    pan_path_facts.domain_dispatch.as_mut().unwrap().path = "/pay/4111111111111111".to_owned();
    let mut neutral_env = base_env.clone();
    neutral_env.target_resource = "neutral-target".to_owned();
    harness.facts.set(Some(pan_path_facts));
    let pan_path_res = harness.evaluator.evaluate_action(&neutral_env);
    assert_eq!(pan_path_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(pan_path_res.decision.reason_code, BANK_CARD_DENY);
    exec.run_if_allowed(&pan_path_res);

    let mut tainted_send = base_facts;
    tainted_send.trusted_taint_level = Some(TaintLevel::UntrustedWeb);
    harness.facts.set(Some(tainted_send));
    assert_eq!(
        harness.evaluator.evaluate_action(&base_env).decision.effect,
        PolicyEffect::Deny
    );

    // Negative 11: BankCard blind-inject requires CleanUserIntent + AllowlistedExternal + binding;
    // raw card preview is unconditionally blocked by BANK_CARD_DENY even on clean domain.send.
    let mut card_binding = base_binding;
    card_binding.binding.allowed_classes = vec![DataSensitivityClass::BankCard];
    harness.domains.insert(card_binding);
    let mut card_env = base_env.clone();
    card_env.context.sensitivity_class = Some(DataSensitivityClass::BankCard);
    let mut card_dispatch = base_dispatch;
    card_dispatch.sensitivity_class = DataSensitivityClass::BankCard;
    let mut card_facts = TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::ExternalWrite),
        trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        trusted_sensitivity_class: Some(DataSensitivityClass::BankCard),
        trusted_target_origin: Some("https://shop.example.com".to_owned()),
        domain_dispatch: Some(card_dispatch),
        taint_fact_present: true,
        ..TrustedActionFacts::default()
    };
    harness.facts.set(Some(card_facts.clone()));
    assert_eq!(
        harness.evaluator.evaluate_action(&card_env).decision.effect,
        PolicyEffect::Allow
    );

    card_env.context.input_text_preview = Some("4111 1111 1111 1111".to_owned());
    let raw_card_res = harness.evaluator.evaluate_action(&card_env);
    assert_eq!(raw_card_res.decision.reason_code, BANK_CARD_DENY);
    exec.run_if_allowed(&raw_card_res);

    card_env.context.input_text_preview = None;
    card_facts.trusted_taint_level = Some(TaintLevel::UntrustedWeb);
    harness.facts.set(Some(card_facts));
    assert_eq!(
        harness.evaluator.evaluate_action(&card_env).decision.effect,
        PolicyEffect::Deny
    );

    assert_eq!(exec.count(), 0);
}

#[test]
fn post_hook_domain_binding_expiry_is_rejected() {
    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L3,
        vec![],
        Some(NOW_MS + ONE_HOUR_MS),
    ));
    let sha = harness.active_bundle_sha256.clone();
    let mut binding = domain_binding_record(&sha);
    binding.binding.expires_at_ms = Some(NOW_MS + 10_000);
    harness.domains.insert(binding);

    let mut env = make_envelope(
        "send-expiring",
        ActionClass::ExternalWrite,
        TrustLevel::L3,
        "https://shop.example.com/checkout/pay",
        EgressZone::AllowlistedExternal,
        TaintLevel::CleanUserIntent,
        false,
    );
    env.context.target_origin = Some("https://shop.example.com".to_owned());
    env.context.sensitivity_class = Some(DataSensitivityClass::SecretCredential);
    harness.facts.set(Some(TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::ExternalWrite),
        trusted_egress_zone: Some(EgressZone::AllowlistedExternal),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        trusted_sensitivity_class: Some(DataSensitivityClass::SecretCredential),
        trusted_target_origin: Some("https://shop.example.com".to_owned()),
        domain_dispatch: Some(domain_dispatch_facts(&sha)),
        taint_fact_present: true,
        ..TrustedActionFacts::default()
    }));

    let res = harness.evaluator.evaluate_action_with_hook(&env, || {
        harness.clock.set(NOW_MS + 10_000);
    });
    assert_eq!(res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        res.outcome.error_class,
        Some(PolicyErrorClass::PolicyExpired)
    );
    assert!(!res.outcome.allow_execution);
    exec.run_if_allowed(&res);
    assert_eq!(exec.count(), 0);
}

struct HookSecUiProvider {
    record: SecUiApprovalRecord,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl SecUiApprovalProvider for HookSecUiProvider {
    fn get_approval(&self, approval_id: &str) -> Option<SecUiApprovalRecord> {
        if let Some(cb) = self.hook.lock().expect("lock").take() {
            cb();
        }
        if self.record.approval.approval_id == approval_id {
            Some(self.record.clone())
        } else {
            None
        }
    }
}

fn run_secui_race_case(
    grant_ttl_ms: u64,
    deadline_ms: Option<u64>,
    hook_fn: impl FnOnce(Arc<PolicyStore>, Arc<FixedClock>) + Send + 'static,
) -> PolicyErrorClass {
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
    let validated = stage_and_validate(&cfg, candidate).expect("bundle validates");
    let gen = store.publish(validated, NOW_MS).expect("publish v1");
    let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&store), audit.clone()));
    let identity = Arc::new(MapIdentityProvider::default());
    let grants = Arc::new(MapGrantProvider::default());
    let domains = Arc::new(MapDomainProvider::default());
    let facts = Arc::new(SingleFactsProvider::default());
    let clock = Arc::new(FixedClock::new(NOW_MS));
    identity.insert("task-1", owner_local());
    grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![],
        Some(grant_ttl_ms),
    ));

    let target_desc = "action:critical.op:op://delete-account";
    let digest = compute_secui_binding_sha256(&SecUiBindingParams {
        user_id: "user-alice",
        profile_id: "profile-main",
        project_id: Some("proj-1"),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
        grant_id: "grant-1",
        action_id: "crit-race",
        action_class: ActionClass::CriticalBiometric,
        required_trust: TrustLevel::L4,
        egress_zone: EgressZone::ZeroEgress,
        effective_taint: TaintLevel::CleanUserIntent,
        target_descriptor: target_desc,
        sensitivity_class: None,
        vault_refs: &[],
        request_budget: None,
        input_binding_sha256: None,
        generation: gen.generation,
        revocation_epoch: 0,
        policy_bundle_sha256: &gen.bundle_sha256,
    });
    let record = secui_record(
        "appr-race",
        &digest,
        target_desc,
        gen.generation,
        0,
        true,
        NOW_MS + 2 * ONE_HOUR_MS,
    );
    let store_for_hook = Arc::clone(&store);
    let clock_for_hook = Arc::clone(&clock);
    let secui = Arc::new(HookSecUiProvider {
        record,
        hook: Mutex::new(Some(Box::new(move || {
            hook_fn(store_for_hook, clock_for_hook);
        }))),
    });
    let evaluator = DecisionPolicyEvaluator::with_clock(
        Arc::clone(&authorizer),
        identity.clone(),
        grants.clone(),
        domains.clone(),
        secui.clone(),
        facts.clone(),
        clock.clone(),
    );
    facts.set(Some(TrustedActionFacts {
        trusted_grant_id: Some("grant-1".to_owned()),
        trusted_action_class: Some(ActionClass::CriticalBiometric),
        trusted_egress_zone: Some(EgressZone::ZeroEgress),
        trusted_taint_level: Some(TaintLevel::CleanUserIntent),
        taint_fact_present: true,
        approval_id: Some("appr-race".to_owned()),
        deadline_ms,
        ..TrustedActionFacts::default()
    }));
    let mut env = make_envelope(
        "crit-race",
        ActionClass::CriticalBiometric,
        TrustLevel::L4,
        "op://delete-account",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    env.action_sha256 = digest;
    let res = evaluator.evaluate_action(&env);
    assert_eq!(res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(res.decision.effect, PolicyEffect::Deny);
    assert!(!res.outcome.allow_execution);
    assert!(res.verified_target.is_none());
    res.outcome.error_class.expect("error class")
}

#[test]
fn secui_get_approval_races_fail_closed() {
    let err = run_secui_race_case(NOW_MS + ONE_HOUR_MS, None, |store, _| {
        store
            .revoke(RevocationTarget::Grant("unrelated-grant".to_owned()))
            .expect("revoke");
    });
    assert_eq!(err, PolicyErrorClass::RevokedScope);

    let err = run_secui_race_case(NOW_MS + ONE_HOUR_MS, None, |store, _| {
        let candidate = standard_policy_bundle_candidate(
            "decision-v2",
            2,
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
        let validated = stage_and_validate(&cfg, candidate).expect("bundle v2");
        store.publish(validated, NOW_MS).expect("publish v2");
    });
    assert_eq!(err, PolicyErrorClass::StaleGeneration);

    let err = run_secui_race_case(NOW_MS + 2 * ONE_HOUR_MS, None, |_, clock| {
        clock.set(NOW_MS + ONE_HOUR_MS);
    });
    assert_eq!(err, PolicyErrorClass::PolicyExpired);

    let err = run_secui_race_case(NOW_MS + 10_000, None, |_, clock| {
        clock.set(NOW_MS + 10_000);
    });
    assert_eq!(err, PolicyErrorClass::PolicyExpired);

    let err = run_secui_race_case(NOW_MS + ONE_HOUR_MS, Some(NOW_MS + 5_000), |_, clock| {
        clock.set(NOW_MS + 5_000);
    });
    assert_eq!(err, PolicyErrorClass::TimeoutOrLateResult);
}

#[test]
fn critical_biometric_rejects_egress_protected_data_and_non_local_owner() {
    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![],
        Some(NOW_MS + ONE_HOUR_MS),
    ));
    let calls_before = harness.secui.call_count();

    // Non-ZeroEgress on clean L4 CriticalBiometric without domain_dispatch -> Deny, 0 SecUI calls.
    for zone in [
        EgressZone::LocalOnly,
        EgressZone::SecretVault,
        EgressZone::AllowlistedExternal,
        EgressZone::PublicWeb,
    ] {
        let mut facts = basic_facts(ActionClass::CriticalBiometric, zone, None);
        facts.approval_id = Some("appr-unused".to_owned());
        harness.facts.set(Some(facts));
        let env = make_envelope(
            "crit-egress",
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            "op://delete-account",
            zone,
            TaintLevel::CleanUserIntent,
            false,
        );
        let res = harness.evaluator.evaluate_action(&env);
        assert_eq!(res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(res.decision.effect, PolicyEffect::Deny, "zone={zone:?}");
        assert!(!res.outcome.allow_execution);
        assert!(res.verified_target.is_none());
        exec.run_if_allowed(&res);
    }

    // Protected sensitivity_class, vault_refs, or target_origin route through domain.send and fail
    // closed without verified domain_dispatch, for CriticalBiometric AND other classes.
    for (cls, trust, zone) in [
        (
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            EgressZone::ZeroEgress,
        ),
        (
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::ReversibleWorktree,
            TrustLevel::L3,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::ReadOnly,
            TrustLevel::L3,
            EgressZone::AllowlistedExternal,
        ),
    ] {
        // sensitivity_class
        let mut sens_facts = basic_facts(cls, zone, None);
        sens_facts.trusted_sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
        sens_facts.approval_id = Some("appr-unused".to_owned());
        harness.facts.set(Some(sens_facts));
        let mut sens_env = make_envelope(
            "protected-sens",
            cls,
            trust,
            "op://protected",
            zone,
            TaintLevel::CleanUserIntent,
            false,
        );
        sens_env.context.sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
        let sens_res = harness.evaluator.evaluate_action(&sens_env);
        assert_eq!(sens_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(sens_res.decision.effect, PolicyEffect::Deny);
        exec.run_if_allowed(&sens_res);

        // vault_refs
        let mut vault_facts = basic_facts(cls, zone, None);
        vault_facts.approval_id = Some("appr-unused".to_owned());
        harness.facts.set(Some(vault_facts));
        let mut vault_env = make_envelope(
            "protected-vault",
            cls,
            trust,
            "op://protected",
            zone,
            TaintLevel::CleanUserIntent,
            false,
        );
        vault_env.vault_refs = vec![VaultRef::parse("vault://github/pat").expect("ref")];
        let vault_res = harness.evaluator.evaluate_action(&vault_env);
        assert_eq!(vault_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(vault_res.decision.effect, PolicyEffect::Deny);
        exec.run_if_allowed(&vault_res);

        // target_origin
        let mut orig_facts = basic_facts(cls, zone, None);
        orig_facts.trusted_target_origin = Some("https://shop.example.com".to_owned());
        orig_facts.approval_id = Some("appr-unused".to_owned());
        harness.facts.set(Some(orig_facts));
        let mut orig_env = make_envelope(
            "protected-origin",
            cls,
            trust,
            "op://protected",
            zone,
            TaintLevel::CleanUserIntent,
            false,
        );
        orig_env.context.target_origin = Some("https://shop.example.com".to_owned());
        let orig_res = harness.evaluator.evaluate_action(&orig_env);
        assert_eq!(orig_res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(orig_res.decision.effect, PolicyEffect::Deny);
        exec.run_if_allowed(&orig_res);
    }

    // Non-owner-local principal on clean L4 CriticalBiometric -> Deny, 0 SecUI calls.
    let mut non_local = owner_local();
    non_local.is_owner_local = false;
    harness.identity.insert("task-1", non_local);
    let mut local_facts = basic_facts(ActionClass::CriticalBiometric, EgressZone::ZeroEgress, None);
    local_facts.approval_id = Some("appr-unused".to_owned());
    harness.facts.set(Some(local_facts));
    let non_local_env = make_envelope(
        "crit-non-local",
        ActionClass::CriticalBiometric,
        TrustLevel::L4,
        "op://delete-account",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    let non_local_res = harness.evaluator.evaluate_action(&non_local_env);
    assert_eq!(
        non_local_res.outcome.code,
        PolicyOutcomeCode::ExplicitForbid
    );
    assert_eq!(non_local_res.decision.effect, PolicyEffect::Deny);
    assert!(non_local_res.verified_target.is_none());
    exec.run_if_allowed(&non_local_res);

    assert_eq!(harness.secui.call_count(), calls_before);
    assert_eq!(exec.count(), 0);
}

#[test]
fn secui_approval_binds_browser_input_hints_and_previews_without_plaintext_leak() {
    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![],
        Some(NOW_MS + ONE_HOUR_MS),
    ));

    let hint = "shipping_note";
    let preview = "leave package at reception";
    let mut base_env = make_envelope(
        "browser-l4",
        ActionClass::BrowserInput,
        TrustLevel::L4,
        "browser://form",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    base_env.context.input_field_hint = Some(hint.to_owned());
    base_env.context.input_text_preview = Some(preview.to_owned());

    let mut base_facts = basic_facts(ActionClass::BrowserInput, EgressZone::ZeroEgress, None);
    base_facts.trusted_input_field_hint = Some(hint.to_owned());
    base_facts.trusted_input_text_preview = Some(preview.to_owned());
    harness.facts.set(Some(base_facts.clone()));

    let prompt = harness.evaluator.evaluate_action(&base_env);
    assert_eq!(prompt.decision.effect, PolicyEffect::RequireSecUiApproval);
    assert_eq!(harness.secui.call_count(), 0);

    let input_sha =
        compute_input_binding_sha256(Some(hint), Some(preview), Some(hint), Some(preview));
    let target_desc = "action:browser.input:browser://form";
    let digest = compute_secui_binding_sha256(&SecUiBindingParams {
        user_id: "user-alice",
        profile_id: "profile-main",
        project_id: Some("proj-1"),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
        grant_id: "grant-1",
        action_id: "browser-l4",
        action_class: ActionClass::BrowserInput,
        required_trust: TrustLevel::L4,
        egress_zone: EgressZone::ZeroEgress,
        effective_taint: TaintLevel::CleanUserIntent,
        target_descriptor: target_desc,
        sensitivity_class: None,
        vault_refs: &[],
        request_budget: None,
        input_binding_sha256: Some(&input_sha),
        generation: harness.active_generation,
        revocation_epoch: 0,
        policy_bundle_sha256: &harness.active_bundle_sha256,
    });
    harness.secui.insert(secui_record(
        "appr-browser",
        &digest,
        target_desc,
        harness.active_generation,
        0,
        true,
        NOW_MS + 60_000,
    ));

    let mut approved_env = base_env.clone();
    approved_env.action_sha256 = digest.clone();
    let mut approved_facts = base_facts.clone();
    approved_facts.approval_id = Some("appr-browser".to_owned());
    harness.facts.set(Some(approved_facts.clone()));

    let ok = harness.evaluator.evaluate_action(&approved_env);
    assert_eq!(ok.decision.effect, PolicyEffect::Allow);
    assert!(ok.outcome.allow_execution);
    let audit_dbg = format!("{:?}", harness.audit.events());
    assert!(!audit_dbg.contains(hint));
    assert!(!audit_dbg.contains(preview));
    assert!(!target_desc.contains(hint));
    assert!(!target_desc.contains(preview));

    // Mutating any client or trusted input hint/preview invalidates the approval.
    let mut swapped_hint = approved_env.clone();
    swapped_hint.context.input_field_hint = Some("recipient_email".to_owned());
    let mut swapped_preview = approved_env.clone();
    swapped_preview.context.input_text_preview = Some("redirect elsewhere".to_owned());
    let mut cleared_preview = approved_env.clone();
    cleared_preview.context.input_text_preview = None;
    for tampered_env in [swapped_hint, swapped_preview, cleared_preview] {
        harness.facts.set(Some(approved_facts.clone()));
        let res = harness.evaluator.evaluate_action(&tampered_env);
        assert_eq!(res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(res.decision.effect, PolicyEffect::Deny);
        assert_eq!(res.decision.reason_code, "SECUI_APPROVAL_INVALID");
        exec.run_if_allowed(&res);
    }

    let mut swapped_trusted_hint = approved_facts.clone();
    swapped_trusted_hint.trusted_input_field_hint = Some("recipient_email".to_owned());
    let mut swapped_trusted_preview = approved_facts;
    swapped_trusted_preview.trusted_input_text_preview = Some("redirect elsewhere".to_owned());
    for tampered_facts in [swapped_trusted_hint, swapped_trusted_preview] {
        harness.facts.set(Some(tampered_facts));
        let res = harness.evaluator.evaluate_action(&approved_env);
        assert_eq!(res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(res.decision.effect, PolicyEffect::Deny);
        assert_eq!(res.decision.reason_code, "SECUI_APPROVAL_INVALID");
        exec.run_if_allowed(&res);
    }

    // Adding an unapproved input hint/preview to an approved CriticalBiometric also invalidates it.
    let crit_target = "action:critical.op:op://delete-account";
    let crit_digest = compute_secui_binding_sha256(&SecUiBindingParams {
        user_id: "user-alice",
        profile_id: "profile-main",
        project_id: Some("proj-1"),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
        grant_id: "grant-1",
        action_id: "crit-input",
        action_class: ActionClass::CriticalBiometric,
        required_trust: TrustLevel::L4,
        egress_zone: EgressZone::ZeroEgress,
        effective_taint: TaintLevel::CleanUserIntent,
        target_descriptor: crit_target,
        sensitivity_class: None,
        vault_refs: &[],
        request_budget: None,
        input_binding_sha256: None,
        generation: harness.active_generation,
        revocation_epoch: 0,
        policy_bundle_sha256: &harness.active_bundle_sha256,
    });
    harness.secui.insert(secui_record(
        "appr-crit",
        &crit_digest,
        crit_target,
        harness.active_generation,
        0,
        true,
        NOW_MS + 60_000,
    ));
    let mut crit_facts = basic_facts(ActionClass::CriticalBiometric, EgressZone::ZeroEgress, None);
    crit_facts.approval_id = Some("appr-crit".to_owned());
    harness.facts.set(Some(crit_facts));
    let mut crit_env = make_envelope(
        "crit-input",
        ActionClass::CriticalBiometric,
        TrustLevel::L4,
        "op://delete-account",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    crit_env.action_sha256 = crit_digest;
    assert_eq!(
        harness.evaluator.evaluate_action(&crit_env).decision.effect,
        PolicyEffect::Allow
    );
    crit_env.context.input_text_preview = Some("unexpected note".to_owned());
    let crit_tampered = harness.evaluator.evaluate_action(&crit_env);
    assert_eq!(
        crit_tampered.outcome.code,
        PolicyOutcomeCode::ExplicitForbid
    );
    assert_eq!(crit_tampered.decision.effect, PolicyEffect::Deny);
    assert_eq!(crit_tampered.decision.reason_code, "SECUI_APPROVAL_INVALID");
    exec.run_if_allowed(&crit_tampered);

    assert_eq!(exec.count(), 0);
}
