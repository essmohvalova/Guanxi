//! Integration tests for `#85` single-action Cedar policy evaluation:
//! 16-rule bundle, L0..L4 floors, ownership/revocation, N-1 taint, `BANK_CARD_DENY`,
//! `realpath` containment, and TOCTOU handle sealing.

#[path = "policy_decision_common/mod.rs"]
mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use guanxi_contract::policy::{
    ActionClass, EgressZone, PolicyEffect, PolicyRequestContext, TaintLevel, TrustLevel,
};
use guanxi_contract::ports::PolicyPort;
use guanxi_contract::rpc::{MintSubgrantParams, RpcErrorCode};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultRef};
use guanxi_contract::BANK_CARD_DENY;
use guanxid::authorization::{
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    AuthorizationMode, FileAccessIntent, PolicyErrorClass, PolicyOutcomeCode, RevocationTarget,
    TrustedActionFacts,
};

use common::{
    basic_facts, basic_file_facts, grant_record, make_envelope, owner_local, sample_budget,
    test_secret, TestExecutor, TestHarness, NOW_MS, ONE_HOUR_MS, TEST_ISSUER, TEST_KEY_ID,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_work_dirs(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "guanxi-decision-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let work = base.join("work");
    let work_other = base.join("work-other");
    fs::create_dir_all(&work).expect("create work");
    fs::create_dir_all(&work_other).expect("create work-other");
    (base, work, work_other)
}

#[test]
fn standard_16_rule_bundle_stages_and_emits_monotonic_timings() {
    let candidate = standard_policy_bundle_candidate(
        "decision-v1",
        1,
        TEST_ISSUER,
        TEST_KEY_ID,
        &test_secret(),
        NOW_MS - 1_000,
        NOW_MS + ONE_HOUR_MS,
    );
    assert_eq!(candidate.policies.len(), 16);
    let cfg = standard_trusted_policy_config(
        TEST_ISSUER,
        TEST_KEY_ID,
        test_secret(),
        NOW_MS,
        24 * ONE_HOUR_MS,
    );
    let validated = stage_and_validate(&cfg, candidate).expect("must pass strict validation");
    assert_eq!(validated.policy_count(), 16);

    let (base, work, _other) = make_work_dirs("timings");
    let target = work.join("readme.md");
    fs::write(&target, b"hello").expect("write fixture");

    let harness = TestHarness::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + ONE_HOUR_MS),
    ));
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        target.clone(),
    )));
    let env = make_envelope(
        "read-readme",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &target.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    let eval = harness.evaluator.evaluate_action(&env);
    assert_eq!(eval.outcome.code, PolicyOutcomeCode::Allow);
    assert_eq!(eval.decision.effect, PolicyEffect::Allow);
    assert!(eval.outcome.allow_execution);
    assert!(eval.verified_target.is_some());
    assert!(eval.timing.prep_ns > 0 || eval.timing.cedar_ns > 0 || eval.timing.post_fence_ns > 0);
    assert_eq!(
        harness
            .evaluator
            .evaluate(&env)
            .expect("PolicyPort Ok")
            .effect,
        PolicyEffect::Allow
    );
    let content = eval
        .verified_target
        .unwrap()
        .read_all()
        .expect("read verified");
    assert_eq!(content, b"hello");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn trust_floors_spoofing_ownership_grant_expiry_and_revocation_are_enforced() {
    let (base, work, _other) = make_work_dirs("floors");
    let target = work.join("doc.txt");
    fs::write(&target, b"data").expect("write");

    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + ONE_HOUR_MS),
    ));

    // All 6 ActionClass floors: one level below MUST deny; exact floor passes (L4 -> SecUI).
    let matrix = [
        (
            ActionClass::ReadOnly,
            None,
            TrustLevel::L0,
            PolicyEffect::Allow,
        ),
        (
            ActionClass::DraftLocal,
            Some(TrustLevel::L0),
            TrustLevel::L1,
            PolicyEffect::Allow,
        ),
        (
            ActionClass::ReversibleWorktree,
            Some(TrustLevel::L1),
            TrustLevel::L2,
            PolicyEffect::Allow,
        ),
        (
            ActionClass::BrowserInput,
            Some(TrustLevel::L1),
            TrustLevel::L2,
            PolicyEffect::Allow,
        ),
        (
            ActionClass::ExternalWrite,
            Some(TrustLevel::L2),
            TrustLevel::L3,
            PolicyEffect::Allow,
        ),
        (
            ActionClass::CriticalBiometric,
            Some(TrustLevel::L3),
            TrustLevel::L4,
            PolicyEffect::RequireSecUiApproval,
        ),
    ];
    for (cls, below, floor, expected_floor_effect) in matrix {
        let egress = if cls == ActionClass::ExternalWrite {
            EgressZone::AllowlistedExternal
        } else {
            EgressZone::ZeroEgress
        };
        harness.facts.set(Some(basic_file_facts(
            cls,
            egress,
            Some(work.clone()),
            target.clone(),
        )));
        if let Some(low) = below {
            let env_low = make_envelope(
                "act-low",
                cls,
                low,
                &target.to_string_lossy(),
                egress,
                TaintLevel::CleanUserIntent,
                false,
            );
            let res = harness.evaluator.evaluate_action(&env_low);
            assert_eq!(
                res.decision.effect,
                PolicyEffect::Deny,
                "{cls:?} below floor"
            );
            assert!(res.verified_target.is_none());
            exec.run_if_allowed(&res);
        }
        let env_ok = make_envelope(
            "act-ok",
            cls,
            floor,
            &target.to_string_lossy(),
            egress,
            TaintLevel::CleanUserIntent,
            false,
        );
        let res = harness.evaluator.evaluate_action(&env_ok);
        assert_eq!(
            res.decision.effect, expected_floor_effect,
            "{cls:?} at floor"
        );
    }
    assert_eq!(exec.count(), 0);

    // Spoofing ExternalWrite as ReadOnly MUST fail closed.
    harness.facts.set(Some(basic_facts(
        ActionClass::ExternalWrite,
        EgressZone::AllowlistedExternal,
        Some(work.clone()),
    )));
    let spoof = make_envelope(
        "spoof-class",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &target.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    let spoof_res = harness.evaluator.evaluate_action(&spoof);
    assert_eq!(spoof_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(spoof_res.decision.effect, PolicyEffect::Deny);
    assert!(spoof_res.verified_target.is_none());

    // Missing trusted facts or identity fails closed (client envelope alone proves nothing).
    harness.facts.set(None);
    let env = make_envelope(
        "no-facts",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &target.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    assert_eq!(
        harness.evaluator.evaluate_action(&env).outcome.error_class,
        Some(PolicyErrorClass::MissingRequiredFact)
    );

    // Foreign owner / profile / project grant MUST be denied.
    let mut foreign = grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + ONE_HOUR_MS),
    );
    foreign.owner_user_id = "user-mallory".to_owned();
    harness.grants.insert(foreign);
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        target.clone(),
    )));
    assert_eq!(
        harness.evaluator.evaluate_action(&env).decision.effect,
        PolicyEffect::Deny
    );

    let mut wrong_project = grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + ONE_HOUR_MS),
    );
    wrong_project.project_id = Some("proj-other".to_owned());
    harness.grants.insert(wrong_project);
    assert_eq!(
        harness.evaluator.evaluate_action(&env).decision.effect,
        PolicyEffect::Deny
    );

    // Expired grant MUST be denied.
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS),
    ));
    assert_eq!(
        harness.evaluator.evaluate_action(&env).decision.effect,
        PolicyEffect::Deny
    );

    // Revoked peer (including padded whitespace) MUST be rejected with RevokedScope.
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + ONE_HOUR_MS),
    ));
    harness
        .store
        .revoke(RevocationTarget::Peer("peer-bad".to_owned()))
        .expect("revoke peer");
    let mut peer_env = env.clone();
    peer_env.context.peer_id = Some("  peer-bad  ".to_owned());
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&peer_env)
            .outcome
            .error_class,
        Some(PolicyErrorClass::RevokedScope)
    );

    // Spoofed unrevoked peer_id when owner is local MUST deny.
    let mut spoof_peer = env.clone();
    spoof_peer.context.peer_id = Some("peer-other".to_owned());
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&spoof_peer)
            .decision
            .effect,
        PolicyEffect::Deny
    );

    // Boundary check: mint_subgrant stays out of scope (#86).
    let mint_err = harness
        .evaluator
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "grant-1".to_owned(),
            request: guanxi_contract::policy::SubgrantRequest {
                requested_grant_id: "grant-2".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec![],
                budget: sample_budget(1, 1, 1, 1),
                expires_at_ms: Some(NOW_MS + 10_000),
            },
        })
        .expect_err("mint_subgrant out of scope");
    assert_eq!(mint_err.code, RpcErrorCode::POLICY_DENIED);

    // Restore valid owner for sanity.
    harness.identity.insert("task-1", owner_local());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn taint_n_minus_1_conflicts_external_write_l4_and_bank_card_deny_hold() {
    let (base, work, other) = make_work_dirs("taint");
    let wt_file = work.join("edit.rs");
    let outside_file = other.join("outside.rs");
    fs::write(&wt_file, b"fn main() {}\n").expect("write");
    fs::write(&outside_file, b"secret\n").expect("write");

    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![
            work.to_string_lossy().into_owned(),
            other.to_string_lossy().into_owned(),
        ],
        Some(NOW_MS + ONE_HOUR_MS),
    ));

    // N-1 legacy web_tainted=true with omitted taint_level and contradictory CleanUserIntent.
    let n1_ctx: PolicyRequestContext = serde_json::from_str(
        r#"{"grant_id":"grant-1","web_tainted":true,"egress_zone":"zero_egress"}"#,
    )
    .expect("n-1 ctx");
    assert_eq!(n1_ctx.effective_taint(), TaintLevel::UntrustedWeb);

    // Tier-B/C + UntrustedWeb + L2 ReversibleWorktree + ZeroEgress inside worktree -> ALLOWED.
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReversibleWorktree,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    )));
    let mut env_wt = make_envelope(
        "edit-wt",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &wt_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        true, // contradictory N-1 flag -> UntrustedWeb
    );
    let ok_wt = harness.evaluator.evaluate_action(&env_wt);
    assert_eq!(ok_wt.decision.effect, PolicyEffect::Allow);
    assert!(ok_wt.verified_target.is_some());

    // UntrustedWeb + L2 outside worktree (even inside grant allowed_paths) -> DENIED.
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReversibleWorktree,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        outside_file.clone(),
    )));
    env_wt.target_resource = outside_file.to_string_lossy().into_owned();
    let res_out = harness.evaluator.evaluate_action(&env_wt);
    assert_eq!(res_out.decision.effect, PolicyEffect::Deny);
    assert!(res_out.verified_target.is_none());
    exec.run_if_allowed(&res_out);

    // UntrustedWeb + L2 with LocalOnly (non-ZeroEgress) -> DENIED.
    let mut non_zero = make_envelope(
        "edit-local",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &wt_file.to_string_lossy(),
        EgressZone::LocalOnly,
        TaintLevel::UntrustedWeb,
        true,
    );
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReversibleWorktree,
        EgressZone::LocalOnly,
        Some(work.clone()),
        wt_file.clone(),
    )));
    assert_eq!(
        harness.evaluator.evaluate_action(&non_zero).decision.effect,
        PolicyEffect::Deny
    );

    // Missing taint provenance -> EvaluationFault (no SecUI, 0 executor calls).
    assert!(!TrustedActionFacts::default().taint_fact_present);
    let mut missing_facts = basic_file_facts(
        ActionClass::ReversibleWorktree,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    );
    missing_facts.taint_fact_present = false;
    harness.facts.set(Some(missing_facts));
    let miss_res = harness.evaluator.evaluate_action(&non_zero);
    assert_eq!(miss_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(miss_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(
        miss_res.outcome.error_class,
        Some(PolicyErrorClass::MissingRequiredFact)
    );
    exec.run_if_allowed(&miss_res);

    // Partial TrustedActionFacts with clean client envelope must NEVER fall back to client fields.
    let clean_file_env = make_envelope(
        "partial-facts",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &wt_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    let mut no_taint_level = basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    );
    no_taint_level.trusted_taint_level = None;
    let mut no_action_class = basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    );
    no_action_class.trusted_action_class = None;
    let mut no_egress = basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    );
    no_egress.trusted_egress_zone = None;
    let mut no_target_path = basic_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
    );
    no_target_path.trusted_target_path = None;
    for partial in [no_taint_level, no_action_class, no_egress, no_target_path] {
        harness.facts.set(Some(partial));
        let res = harness.evaluator.evaluate_action(&clean_file_env);
        assert_eq!(res.outcome.code, PolicyOutcomeCode::EvaluationFault);
        assert_eq!(
            res.outcome.error_class,
            Some(PolicyErrorClass::MissingRequiredFact)
        );
        assert!(res.verified_target.is_none());
        exec.run_if_allowed(&res);
    }
    let mut no_grant_id = basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    );
    no_grant_id.trusted_grant_id = None;
    harness.facts.set(Some(no_grant_id));
    let no_grant_res = harness.evaluator.evaluate_action(&clean_file_env);
    assert_eq!(no_grant_res.decision.effect, PolicyEffect::Deny);
    assert!(no_grant_res.verified_target.is_none());
    exec.run_if_allowed(&no_grant_res);

    let mut claimed_sens_env = clean_file_env.clone();
    claimed_sens_env.context.sensitivity_class = Some(DataSensitivityClass::SecretCredential);
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    )));
    let no_sens_res = harness.evaluator.evaluate_action(&claimed_sens_env);
    assert_eq!(no_sens_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        no_sens_res.outcome.error_class,
        Some(PolicyErrorClass::MissingRequiredFact)
    );
    exec.run_if_allowed(&no_sens_res);

    // UntrustedExternal cannot be weakened by clean envelope, FullAccess, or model change.
    for (cls, trust, egress) in [
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::PublicWeb,
        ),
        (
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            EgressZone::ZeroEgress,
        ),
        (
            ActionClass::BrowserInput,
            TrustLevel::L2,
            EgressZone::ZeroEgress,
        ),
    ] {
        let mut ext_facts = basic_facts(cls, egress, Some(work.clone()));
        ext_facts.trusted_taint_level = Some(TaintLevel::UntrustedExternal);
        ext_facts.model_id = Some("other-model-v2".to_owned());
        ext_facts.mode = AuthorizationMode::FullAccess;
        harness.facts.set(Some(ext_facts));
        let env = make_envelope(
            "tainted-high",
            cls,
            trust,
            &wt_file.to_string_lossy(),
            egress,
            TaintLevel::CleanUserIntent,
            false,
        );
        let res = harness.evaluator.evaluate_action(&env);
        assert_eq!(res.decision.effect, PolicyEffect::Deny, "{cls:?} {trust:?}");
        assert!(res.verified_target.is_none());
        exec.run_if_allowed(&res);
    }

    // Contradictory N-1 web_tainted=true + CleanUserIntent blocks ExternalWrite (L3) and
    // CriticalBiometric (L4) without requesting SecUI approval.
    let secui_before_n1 = harness.secui.call_count();
    for (cls, trust, egress) in [
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            EgressZone::ZeroEgress,
        ),
    ] {
        harness
            .facts
            .set(Some(basic_facts(cls, egress, Some(work.clone()))));
        let env = make_envelope(
            "n1-conflict-high",
            cls,
            trust,
            "op://high-risk",
            egress,
            TaintLevel::CleanUserIntent,
            true,
        );
        let res = harness.evaluator.evaluate_action(&env);
        assert_eq!(res.outcome.code, PolicyOutcomeCode::ExplicitForbid);
        assert_eq!(res.decision.effect, PolicyEffect::Deny, "{cls:?} {trust:?}");
        assert!(res.verified_target.is_none());
        exec.run_if_allowed(&res);
    }
    assert_eq!(harness.secui.call_count(), secui_before_n1);

    // UntrustedWeb with vault_refs or GovIdDocument/BankCard -> DENIED.
    let mut vault_env = make_envelope(
        "with-vault",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &wt_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    vault_env.vault_refs = vec![VaultRef::parse("vault://github/pat").expect("ref")];
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    )));
    assert_eq!(
        harness
            .evaluator
            .evaluate_action(&vault_env)
            .decision
            .effect,
        PolicyEffect::Deny
    );
    non_zero.context.egress_zone = EgressZone::ZeroEgress;
    non_zero.context.sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
    let mut gov_facts = basic_file_facts(
        ActionClass::ReversibleWorktree,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        wt_file.clone(),
    );
    gov_facts.trusted_sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
    harness.facts.set(Some(gov_facts));
    assert_eq!(
        harness.evaluator.evaluate_action(&non_zero).decision.effect,
        PolicyEffect::Deny
    );

    // BANK_CARD_DENY on clean input (PAN text + card field hint) with zero leakage of canary.
    let canary_pan = "4111 1111 1111 1111";
    let mut pan_env = make_envelope(
        "browser-pan",
        ActionClass::BrowserInput,
        TrustLevel::L2,
        "browser://form",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    pan_env.context.input_text_preview = Some(canary_pan.to_owned());
    let mut browser_facts = basic_facts(
        ActionClass::BrowserInput,
        EgressZone::ZeroEgress,
        Some(work.clone()),
    );
    browser_facts.mode = AuthorizationMode::FullAccess;
    harness.facts.set(Some(browser_facts));
    let pan_res = harness.evaluator.evaluate_action(&pan_env);
    assert_eq!(pan_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(pan_res.decision.reason_code, BANK_CARD_DENY);
    assert!(!pan_res.decision.explanation.contains(canary_pan));
    assert!(!pan_res.outcome.client_message.contains(canary_pan));
    assert!(!format!("{:?}", harness.audit.events()).contains(canary_pan));
    exec.run_if_allowed(&pan_res);

    let mut hint_env = make_envelope(
        "browser-hint",
        ActionClass::BrowserInput,
        TrustLevel::L2,
        "browser://form",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    hint_env.context.input_field_hint = Some("cc-number".to_owned());
    let hint_res = harness.evaluator.evaluate_action(&hint_env);
    assert_eq!(hint_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(hint_res.decision.reason_code, BANK_CARD_DENY);
    exec.run_if_allowed(&hint_res);

    // Raw PAN placed inside client input_field_hint or trusted_input_field_hint must also trigger
    // BANK_CARD_DENY on clean BrowserInput without leaking the canary.
    hint_env.context.input_field_hint = Some(canary_pan.to_owned());
    let hint_pan_res = harness.evaluator.evaluate_action(&hint_env);
    assert_eq!(hint_pan_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(hint_pan_res.decision.reason_code, BANK_CARD_DENY);
    assert!(!hint_pan_res.decision.explanation.contains(canary_pan));
    assert!(!hint_pan_res.outcome.client_message.contains(canary_pan));
    assert!(!format!("{:?}", harness.audit.events()).contains(canary_pan));
    exec.run_if_allowed(&hint_pan_res);

    hint_env.context.input_field_hint = None;
    let mut trusted_hint_facts = basic_facts(
        ActionClass::BrowserInput,
        EgressZone::ZeroEgress,
        Some(work.clone()),
    );
    trusted_hint_facts.trusted_input_field_hint = Some(canary_pan.to_owned());
    harness.facts.set(Some(trusted_hint_facts));
    let trusted_hint_pan_res = harness.evaluator.evaluate_action(&hint_env);
    assert_eq!(trusted_hint_pan_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(trusted_hint_pan_res.decision.reason_code, BANK_CARD_DENY);
    assert!(!trusted_hint_pan_res
        .decision
        .explanation
        .contains(canary_pan));
    assert!(!trusted_hint_pan_res
        .outcome
        .client_message
        .contains(canary_pan));
    assert!(!format!("{:?}", harness.audit.events()).contains(canary_pan));
    exec.run_if_allowed(&trusted_hint_pan_res);

    assert_eq!(exec.count(), 0);
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn realpath_containment_and_toctou_symlink_swaps_protect_work_other() {
    use std::os::unix::fs as unix_fs;

    let (base, work, work_other) = make_work_dirs("toctou");
    let victim = work_other.join("victim.txt");
    fs::write(&victim, b"UNTOUCHED").expect("write victim");
    let good_file = work.join("good.txt");
    fs::write(&good_file, b"old").expect("write good");
    let link_file = work.join("link_to_victim.txt");
    unix_fs::symlink(&victim, &link_file).expect("symlink file");
    let link_dir = work.join("link_dir");
    unix_fs::symlink(&work_other, &link_dir).expect("symlink dir");
    let dangling = work.join("dangling.txt");
    unix_fs::symlink(work_other.join("dangling_target.txt"), &dangling).expect("dangling");

    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + ONE_HOUR_MS),
    ));
    harness.facts.set(Some(basic_facts(
        ActionClass::ReversibleWorktree,
        EgressZone::ZeroEgress,
        Some(work.clone()),
    )));

    let set_wt_path = |p: &PathBuf| {
        harness.facts.set(Some(basic_file_facts(
            ActionClass::ReversibleWorktree,
            EgressZone::ZeroEgress,
            Some(work.clone()),
            p.clone(),
        )));
    };

    // 1. Valid L2 edit inside work succeeds under UntrustedWeb + ZeroEgress.
    set_wt_path(&good_file);
    let ok_env = make_envelope(
        "edit-good",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &good_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let ok_eval = harness.evaluator.evaluate_action(&ok_env);
    assert_eq!(ok_eval.decision.effect, PolicyEffect::Allow);
    assert!(exec
        .write_if_allowed(ok_eval, b"updated")
        .expect("write ok"));
    assert_eq!(fs::read(&good_file).unwrap(), b"updated");

    // 2. Sibling prefix work-other, .. traversal, symlink file, symlink dir, dangling symlink denied.
    let bad_targets = [
        victim.clone(),
        work.join("..").join("work-other").join("victim.txt"),
        link_file.clone(),
        link_dir.join("new_via_dir.txt"),
        dangling.clone(),
    ];
    for bad in bad_targets {
        set_wt_path(&bad);
        let env = make_envelope(
            "edit-bad",
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            &bad.to_string_lossy(),
            EgressZone::ZeroEgress,
            TaintLevel::UntrustedWeb,
            true,
        );
        let res = harness.evaluator.evaluate_action(&env);
        assert_eq!(res.decision.effect, PolicyEffect::Deny, "bad={bad:?}");
        assert!(res.verified_target.is_none());
        assert!(!exec.write_if_allowed(res, b"PWNED").expect("no write"));
    }

    // 3. CreateNew fails closed with TARGET_CREATE_NEW_UNSUPPORTED (no atomic parent rename
    //    containment on POSIX/macOS across evaluate_action -> write_all).
    let new_file = work.join("created.txt");
    set_wt_path(&new_file);
    let new_env = make_envelope(
        "create-new",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &new_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let new_eval = harness.evaluator.evaluate_action(&new_env);
    assert_eq!(new_eval.decision.effect, PolicyEffect::Deny);
    assert_eq!(
        new_eval.decision.reason_code,
        "TARGET_CREATE_NEW_UNSUPPORTED"
    );
    assert!(new_eval.verified_target.is_none());
    assert!(!exec
        .write_if_allowed(new_eval, b"brand-new")
        .expect("no create"));
    assert!(!new_file.exists());

    // 3b. Parent rename after evaluate_action cannot redirect CreateNew into work-other.
    let sub_new = work.join("sub_new");
    let sub_new_moved = work_other.join("sub_new");
    fs::create_dir_all(&sub_new).expect("create sub_new");
    let sub_new_file = sub_new.join("created.txt");
    set_wt_path(&sub_new_file);
    let sub_new_env = make_envelope(
        "create-new-sub",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &sub_new_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let sub_new_eval = harness.evaluator.evaluate_action(&sub_new_env);
    fs::rename(&sub_new, &sub_new_moved).expect("rename sub_new");
    assert_eq!(sub_new_eval.decision.effect, PolicyEffect::Deny);
    assert_eq!(
        sub_new_eval.decision.reason_code,
        "TARGET_CREATE_NEW_UNSUPPORTED"
    );
    assert!(!exec
        .write_if_allowed(sub_new_eval, b"ESCAPED")
        .expect("no create after rename"));
    assert!(!sub_new_file.exists());
    assert!(!sub_new_moved.join("created.txt").exists());

    // 4. Hardlink to work-other/victim.txt rejected (nlink == 2).
    let hardlink = work.join("hard.txt");
    fs::hard_link(&victim, &hardlink).expect("hardlink");
    set_wt_path(&hardlink);
    let hard_env = make_envelope(
        "edit-hard",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &hardlink.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let hard_res = harness.evaluator.evaluate_action(&hard_env);
    assert_eq!(hard_res.decision.effect, PolicyEffect::Deny);
    assert!(hard_res.verified_target.is_none());

    // 5. TOCTOU swap during after_cedar_hook (existing file -> symlink to victim).
    let race_existing = work.join("race_existing.txt");
    fs::write(&race_existing, b"orig").expect("write race_existing");
    set_wt_path(&race_existing);
    let race_env = make_envelope(
        "race-existing",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &race_existing.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let race_res = harness.evaluator.evaluate_action_with_hook(&race_env, || {
        fs::remove_file(&race_existing).expect("remove");
        unix_fs::symlink(&victim, &race_existing).expect("swap symlink");
    });
    assert_eq!(race_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert!(!race_res.outcome.allow_execution);
    assert!(race_res.verified_target.is_none());

    // 6. CreateNew with symlink race hook fails closed before sealing any handle:
    //    hook fires, planted entry remains a symlink to victim, victim bytes stay unchanged,
    //    and no new regular file or writable handle is issued.
    let race_new = work.join("race_new.txt");
    let victim_before = fs::read(&victim).expect("read victim before");
    let hook_called = AtomicBool::new(false);
    let exec_before_race_new = exec.count();
    set_wt_path(&race_new);
    let race_new_env = make_envelope(
        "race-new",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &race_new.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let race_new_res = harness
        .evaluator
        .evaluate_action_with_hook(&race_new_env, || {
            hook_called.store(true, Ordering::SeqCst);
            unix_fs::symlink(&victim, &race_new).expect("plant symlink");
        });
    assert!(hook_called.load(Ordering::SeqCst));
    assert_eq!(race_new_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(
        race_new_res.decision.reason_code,
        "TARGET_CREATE_NEW_UNSUPPORTED"
    );
    assert!(race_new_res.verified_target.is_none());
    assert!(!exec
        .write_if_allowed(race_new_res, b"PWNED")
        .expect("no create"));
    assert_eq!(exec.count(), exec_before_race_new);
    let race_new_meta = fs::symlink_metadata(&race_new).expect("hook planted symlink");
    assert!(race_new_meta.file_type().is_symlink());
    assert_eq!(fs::read_link(&race_new).expect("read link"), victim);
    assert_eq!(fs::read(&victim).expect("read victim after"), victim_before);

    // 7. TOCTOU swap AFTER evaluate returns VerifiedTarget (existing file unlinked and replaced
    //    with symlink): unlinked inode has `nlink == 0`, so strict `nlink == 1` check fails closed
    //    without touching victim.
    let post_existing = work.join("post_existing.txt");
    fs::write(&post_existing, b"orig").expect("write post_existing");
    set_wt_path(&post_existing);
    let post_env = make_envelope(
        "post-existing",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &post_existing.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let post_eval = harness.evaluator.evaluate_action(&post_env);
    fs::remove_file(&post_existing).expect("remove");
    unix_fs::symlink(&victim, &post_existing).expect("post swap");
    assert_eq!(
        exec.write_if_allowed(post_eval, b"safe-inode"),
        Err(guanxid::authorization::TargetError::TargetChanged)
    );

    // 8. CreateNew after evaluate returns no handle at all.
    let post_new = work.join("post_new.txt");
    set_wt_path(&post_new);
    let post_new_env = make_envelope(
        "post-new",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &post_new.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let post_new_eval = harness.evaluator.evaluate_action(&post_new_env);
    assert_eq!(post_new_eval.decision.effect, PolicyEffect::Deny);
    assert_eq!(
        post_new_eval.decision.reason_code,
        "TARGET_CREATE_NEW_UNSUPPORTED"
    );
    assert!(post_new_eval.verified_target.is_none());
    assert!(!post_new.exists());

    // 9. Directory symlink swap during after_cedar_hook.
    let sub = work.join("sub");
    let sub_bak = work.join("sub_bak");
    fs::create_dir_all(&sub).expect("create sub");
    let sub_file = sub.join("note.txt");
    fs::write(&sub_file, b"sub").expect("write sub file");
    set_wt_path(&sub_file);
    let sub_env = make_envelope(
        "sub-race",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &sub_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let sub_res = harness.evaluator.evaluate_action_with_hook(&sub_env, || {
        fs::rename(&sub, &sub_bak).expect("rename sub");
        unix_fs::symlink(&work_other, &sub).expect("swap sub symlink");
    });
    assert_eq!(sub_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert!(sub_res.verified_target.is_none());

    // 10. Parent directory rename into work-other during after_cedar_hook for WriteExisting.
    let sub2 = work.join("sub2");
    let sub2_moved = work_other.join("sub2");
    fs::create_dir_all(&sub2).expect("create sub2");
    let sub2_file = sub2.join("note_rename.txt");
    fs::write(&sub2_file, b"orig_sub2").expect("write sub2 file");
    set_wt_path(&sub2_file);
    let sub2_env = make_envelope(
        "sub2-rename",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &sub2_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let sub2_res = harness.evaluator.evaluate_action_with_hook(&sub2_env, || {
        fs::rename(&sub2, &sub2_moved).expect("rename sub2");
    });
    assert_eq!(sub2_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert!(sub2_res.verified_target.is_none());
    assert_eq!(
        fs::read(sub2_moved.join("note_rename.txt")).unwrap(),
        b"orig_sub2"
    );

    // 11. Trailing slash on file target is rejected explicitly instead of stripped.
    let trailing = PathBuf::from(format!("{}/", good_file.to_string_lossy()));
    set_wt_path(&trailing);
    let trailing_env = make_envelope(
        "trailing-slash",
        ActionClass::ReversibleWorktree,
        TrustLevel::L2,
        &trailing.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let trailing_res = harness.evaluator.evaluate_action(&trailing_env);
    assert_eq!(trailing_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(trailing_res.decision.reason_code, "INVALID_PATH");
    assert!(trailing_res.verified_target.is_none());

    assert_eq!(fs::read(&victim).unwrap(), b"UNTOUCHED");
    assert!(!work_other.join("new_via_dir.txt").exists());
    assert!(!work_other.join("dangling_target.txt").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn post_hook_grant_expiry_is_rejected() {
    let (base, work, _other) = make_work_dirs("post-hook-grant-exp");
    let target = work.join("readme.md");
    fs::write(&target, b"hello").expect("write fixture");

    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L2,
        vec![work.to_string_lossy().into_owned()],
        Some(NOW_MS + 10_000),
    ));
    harness.facts.set(Some(basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        target.clone(),
    )));
    let env = make_envelope(
        "read-expiring",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &target.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    let res = harness.evaluator.evaluate_action_with_hook(&env, || {
        harness.clock.set(NOW_MS + 10_000);
    });
    assert_eq!(res.outcome.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(
        res.outcome.error_class,
        Some(PolicyErrorClass::PolicyExpired)
    );
    assert!(!res.outcome.allow_execution);
    assert!(res.verified_target.is_none());
    exec.run_if_allowed(&res);
    assert_eq!(exec.count(), 0);
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn protected_egress_browser_input_and_readonly_write_intent_fail_closed() {
    let (base, work, work_other) = make_work_dirs("p1-regressions");
    let other_file = work_other.join("notes.txt");
    fs::write(&other_file, b"immutable").expect("write other file");

    let harness = TestHarness::new();
    let exec = TestExecutor::new();
    harness.grants.insert(grant_record(
        "grant-1",
        TrustLevel::L4,
        vec![
            work.to_string_lossy().into_owned(),
            work_other.to_string_lossy().into_owned(),
        ],
        Some(NOW_MS + ONE_HOUR_MS),
    ));

    // 1. ExternalWrite with sensitivity_class or vault_refs (no target_origin / domain_dispatch)
    //    must route to domain.send and fail closed.
    for (zone, cls, expected_code) in [
        (
            EgressZone::AllowlistedExternal,
            DataSensitivityClass::GovIdDocument,
            "DOMAIN_BINDING_MISSING",
        ),
        (
            EgressZone::PublicWeb,
            DataSensitivityClass::SecretCredential,
            "DOMAIN_ORIGIN_DENIED",
        ),
    ] {
        let mut facts = basic_facts(ActionClass::ExternalWrite, zone, Some(work.clone()));
        facts.trusted_sensitivity_class = Some(cls);
        harness.facts.set(Some(facts));
        let mut env = make_envelope(
            "ext-protected-no-domain",
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            "https://example.invalid/upload",
            zone,
            TaintLevel::CleanUserIntent,
            false,
        );
        env.context.sensitivity_class = Some(cls);
        let res = harness.evaluator.evaluate_action(&env);
        assert_eq!(res.decision.effect, PolicyEffect::Deny, "{zone:?} {cls:?}");
        assert_eq!(res.decision.reason_code, expected_code);
        exec.run_if_allowed(&res);
    }

    harness.facts.set(Some(basic_facts(
        ActionClass::ExternalWrite,
        EgressZone::AllowlistedExternal,
        Some(work.clone()),
    )));
    let mut ext_vault_env = make_envelope(
        "ext-vault-no-domain",
        ActionClass::ExternalWrite,
        TrustLevel::L3,
        "https://example.invalid/upload",
        EgressZone::AllowlistedExternal,
        TaintLevel::CleanUserIntent,
        false,
    );
    ext_vault_env.vault_refs = vec![VaultRef::parse("vault://github/pat").expect("ref")];
    let ext_vault_res = harness.evaluator.evaluate_action(&ext_vault_env);
    assert_eq!(ext_vault_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(ext_vault_res.decision.reason_code, "DOMAIN_BINDING_MISSING");
    exec.run_if_allowed(&ext_vault_res);

    // 2. Non-owner-local principal and SecretVault egress cannot bypass domain verification via
    //    external.write even without sensitivity_class or vault_refs.
    let mut guest = owner_local();
    guest.is_owner_local = false;
    harness.identity.insert("task-1", guest);
    let ext_plain_env = make_envelope(
        "ext-guest",
        ActionClass::ExternalWrite,
        TrustLevel::L3,
        "generic-target",
        EgressZone::AllowlistedExternal,
        TaintLevel::CleanUserIntent,
        false,
    );
    let ext_guest_res = harness.evaluator.evaluate_action(&ext_plain_env);
    assert_eq!(ext_guest_res.decision.effect, PolicyEffect::Deny);
    exec.run_if_allowed(&ext_guest_res);
    harness.identity.insert("task-1", owner_local());

    harness.facts.set(Some(basic_facts(
        ActionClass::ExternalWrite,
        EgressZone::SecretVault,
        Some(work.clone()),
    )));
    let ext_secret_zone_env = make_envelope(
        "ext-secret-zone",
        ActionClass::ExternalWrite,
        TrustLevel::L3,
        "generic-target",
        EgressZone::SecretVault,
        TaintLevel::CleanUserIntent,
        false,
    );
    let ext_secret_zone_res = harness.evaluator.evaluate_action(&ext_secret_zone_env);
    assert_eq!(ext_secret_zone_res.decision.effect, PolicyEffect::Deny);
    assert_eq!(
        ext_secret_zone_res.decision.reason_code,
        "DOMAIN_ORIGIN_DENIED"
    );
    exec.run_if_allowed(&ext_secret_zone_res);

    // 2b. Client egress_zone mismatch (widening or narrowing) against trusted_egress_zone fails
    //     closed with InvalidRequest, including BrowserInput and CriticalBiometric.
    let secui_before_mismatch = harness.secui.call_count();
    for (cls, trust, trusted_zone, client_zone) in [
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::ZeroEgress,
            EgressZone::PublicWeb,
        ),
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::LocalOnly,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::SecretVault,
            EgressZone::PublicWeb,
        ),
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::SecretVault,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            EgressZone::PublicWeb,
            EgressZone::ZeroEgress,
        ),
        (
            ActionClass::BrowserInput,
            TrustLevel::L2,
            EgressZone::ZeroEgress,
            EgressZone::PublicWeb,
        ),
        (
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            EgressZone::ZeroEgress,
            EgressZone::AllowlistedExternal,
        ),
        (
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            EgressZone::ZeroEgress,
            EgressZone::PublicWeb,
        ),
    ] {
        harness
            .facts
            .set(Some(basic_facts(cls, trusted_zone, Some(work.clone()))));
        let mismatch_env = make_envelope(
            "egress-mismatch",
            cls,
            trust,
            "generic-target",
            client_zone,
            TaintLevel::CleanUserIntent,
            false,
        );
        let mismatch_res = harness.evaluator.evaluate_action(&mismatch_env);
        assert_eq!(
            mismatch_res.outcome.code,
            PolicyOutcomeCode::EvaluationFault,
            "{cls:?} {trusted_zone:?}->{client_zone:?}"
        );
        assert_eq!(
            mismatch_res.outcome.error_class,
            Some(PolicyErrorClass::InvalidRequest)
        );
        assert_eq!(mismatch_res.decision.effect, PolicyEffect::Deny);
        assert!(mismatch_res.verified_target.is_none());
        exec.run_if_allowed(&mismatch_res);
    }
    assert_eq!(harness.secui.call_count(), secui_before_mismatch);

    // 3. BrowserInput rejects non-ZeroEgress, sensitivity_class, vault_refs, and non-owner-local.
    let browser_env = make_envelope(
        "browser-clean",
        ActionClass::BrowserInput,
        TrustLevel::L2,
        "browser://form",
        EgressZone::ZeroEgress,
        TaintLevel::CleanUserIntent,
        false,
    );
    for zone in [
        EgressZone::LocalOnly,
        EgressZone::SecretVault,
        EgressZone::AllowlistedExternal,
        EgressZone::PublicWeb,
    ] {
        harness.facts.set(Some(basic_facts(
            ActionClass::BrowserInput,
            zone,
            Some(work.clone()),
        )));
        let mut env = browser_env.clone();
        env.context.egress_zone = zone;
        let res = harness.evaluator.evaluate_action(&env);
        assert_eq!(res.decision.effect, PolicyEffect::Deny, "zone={zone:?}");
        exec.run_if_allowed(&res);
    }

    let mut browser_cls_facts = basic_facts(
        ActionClass::BrowserInput,
        EgressZone::ZeroEgress,
        Some(work.clone()),
    );
    browser_cls_facts.trusted_sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
    harness.facts.set(Some(browser_cls_facts));
    let mut browser_cls_env = browser_env.clone();
    browser_cls_env.context.sensitivity_class = Some(DataSensitivityClass::GovIdDocument);
    let browser_cls_res = harness.evaluator.evaluate_action(&browser_cls_env);
    assert_eq!(browser_cls_res.decision.effect, PolicyEffect::Deny);
    exec.run_if_allowed(&browser_cls_res);

    harness.facts.set(Some(basic_facts(
        ActionClass::BrowserInput,
        EgressZone::ZeroEgress,
        Some(work.clone()),
    )));
    let mut browser_vault_env = browser_env.clone();
    browser_vault_env.vault_refs = vec![VaultRef::parse("vault://github/pat").expect("ref")];
    let browser_vault_res = harness.evaluator.evaluate_action(&browser_vault_env);
    assert_eq!(browser_vault_res.decision.effect, PolicyEffect::Deny);
    exec.run_if_allowed(&browser_vault_res);

    let mut guest_browser = owner_local();
    guest_browser.is_owner_local = false;
    harness.identity.insert("task-1", guest_browser);
    let browser_guest_res = harness.evaluator.evaluate_action(&browser_env);
    assert_eq!(browser_guest_res.decision.effect, PolicyEffect::Deny);
    exec.run_if_allowed(&browser_guest_res);
    harness.identity.insert("task-1", owner_local());

    // 4. ReadOnly (L0, UntrustedWeb, outside worktree_root within allowed_paths) rejects
    //    WriteExisting and CreateNew file intents before opening any writable descriptor.
    let absent_other = work_other.join("should_not_exist.txt");
    for (target, intent) in [
        (other_file.clone(), FileAccessIntent::WriteExisting),
        (absent_other.clone(), FileAccessIntent::CreateNew),
    ] {
        let mut ro_facts = basic_file_facts(
            ActionClass::ReadOnly,
            EgressZone::ZeroEgress,
            Some(work.clone()),
            target.clone(),
        );
        ro_facts.file_intent = Some(intent);
        harness.facts.set(Some(ro_facts));
        let ro_env = make_envelope(
            "ro-mismatch-intent",
            ActionClass::ReadOnly,
            TrustLevel::L0,
            &target.to_string_lossy(),
            EgressZone::ZeroEgress,
            TaintLevel::UntrustedWeb,
            true,
        );
        let ro_res = harness.evaluator.evaluate_action(&ro_env);
        assert_eq!(ro_res.outcome.code, PolicyOutcomeCode::EvaluationFault);
        assert_eq!(
            ro_res.outcome.error_class,
            Some(PolicyErrorClass::InvalidRequest)
        );
        assert_eq!(ro_res.decision.effect, PolicyEffect::Deny);
        assert!(ro_res.verified_target.is_none());
        exec.run_if_allowed(&ro_res);
    }
    assert_eq!(fs::read(&other_file).expect("read other"), b"immutable");
    assert!(!absent_other.exists());

    // Matching ReadOnly intent still yields a strictly read-only handle.
    let mut ro_ok_facts = basic_file_facts(
        ActionClass::ReadOnly,
        EgressZone::ZeroEgress,
        Some(work.clone()),
        other_file.clone(),
    );
    ro_ok_facts.file_intent = Some(FileAccessIntent::ReadOnly);
    harness.facts.set(Some(ro_ok_facts));
    let ro_ok_env = make_envelope(
        "ro-ok-intent",
        ActionClass::ReadOnly,
        TrustLevel::L0,
        &other_file.to_string_lossy(),
        EgressZone::ZeroEgress,
        TaintLevel::UntrustedWeb,
        true,
    );
    let ro_ok_res = harness.evaluator.evaluate_action(&ro_ok_env);
    assert_eq!(ro_ok_res.decision.effect, PolicyEffect::Allow);
    assert_eq!(
        ro_ok_res
            .verified_target
            .expect("read handle")
            .write_all(b"OVERWRITE"),
        Err(guanxid::authorization::TargetError::WrongAccessIntent)
    );
    assert_eq!(fs::read(&other_file).expect("read other"), b"immutable");

    assert_eq!(exec.count(), 0);
    let _ = fs::remove_dir_all(&base);
}
