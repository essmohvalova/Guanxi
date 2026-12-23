//! Read-only binding totals, coverage preflight, wall-time semantics, and versioned text
//! identifiers (`#105` stage 1).

use guanxid::storage::budgets::{
    AccountKind, CancelOutcome, CancelProof, ConfirmOutcome, DisputeReason, ReservationState,
    SendOutcome, TrustedBudgetContext,
};
use guanxid::storage::StorageError;

use super::support::*;

fn binding_ctx(
    profile_id: &str,
    operation_key: &str,
    task_id: &str,
    binding_id: &str,
    max_usd_micros: u64,
) -> TrustedBudgetContext {
    let big = limit_envelope(1_000_000, 100_000, 100);
    context_with(
        profile_id,
        operation_key,
        task_id,
        source("source-main", big, NOW, Some(NOW + WINDOW_MS)),
        vec![grant("grant-main", 1, big, NOW, Some(NOW + WINDOW_MS))],
        Some(binding(
            binding_id,
            1,
            limit_envelope(100_000, 10_000, 100),
            NOW,
            Some(NOW + WINDOW_MS),
        )),
        request_envelope(max_usd_micros),
    )
}

#[test]
fn binding_usage_excluding_self_sums_spent_and_active_per_binding() {
    let profile_id = "profile-binding-usage";
    let mut profile = TestProfile::create(profile_id);
    profile.ensure_schema().expect("schema");
    let zero = usage(0, 0, 0, 0);
    let a = binding_ctx(profile_id, "usage-a", "task-a", "binding-a", 60_000);
    let b_same = binding_ctx(profile_id, "usage-b-same", "task-b", "binding-a", 30_000);
    let b_other = binding_ctx(profile_id, "usage-b-other", "task-b", "binding-b", 30_000);

    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&a), "binding-a")
            .expect("zero before binding account exists"),
        zero
    );
    expect_reserved(
        profile
            .reserve(&reserve_request(&a, NOW))
            .expect("reserve a"),
    );
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&a), "binding-a")
            .expect("own active hold excluded"),
        zero
    );
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&b_same), "binding-a")
            .expect("foreign lookup sees a"),
        usage(60_000, 1_000, 0, 5)
    );
    expect_reserved(
        profile
            .reserve(&reserve_request(&b_other, NOW))
            .expect("reserve b on other binding"),
    );
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&a), "binding-b")
            .expect("foreign binding sees only b"),
        usage(30_000, 1_000, 0, 5)
    );
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&b_other), "binding-b")
            .expect("own hold on binding-b excluded"),
        zero
    );
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&b_same), "binding-a")
            .expect("other binding does not affect a"),
        usage(60_000, 1_000, 0, 5)
    );

    assert_eq!(
        profile
            .mark_send(&send_request(&a, NOW))
            .expect("mark a possible send"),
        SendOutcome::Marked
    );
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&a), "binding-a")
            .expect("possible-send own hold excluded"),
        zero
    );
    assert!(matches!(
        profile
            .confirm(&confirm_request(
                &a,
                "ack-usage-a",
                usage(60_000, 1_000, 30_000, 5),
                NOW + 1_000,
            ))
            .expect("settle a"),
        ConfirmOutcome::Settled(_)
    ));
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&a), "binding-a")
            .expect("spent is never subtracted"),
        usage(60_000, 1_000, 0, 5)
    );
    assert!(matches!(
        profile
            .cancel(&cancel_request(
                &b_other,
                CancelProof::BeforeSend,
                NOW + 1_000,
            ))
            .expect("cancel b_other"),
        CancelOutcome::Released(_)
    ));
    assert_eq!(
        profile
            .binding_usage_excluding_self(&lookup(&a), "binding-b")
            .expect("cancelled hold released"),
        zero
    );

    let mut wrong_profile = lookup(&a);
    wrong_profile.profile_id = "profile-other".to_owned();
    assert_eq!(
        profile
            .binding_usage_excluding_self(&wrong_profile, "binding-a")
            .expect_err("wrong profile"),
        StorageError::ProfileMismatch
    );
    assert!(profile
        .binding_usage_excluding_self(&lookup(&a), "")
        .is_err());
}

#[test]
fn binding_usage_and_coverage_reject_locked_accounts() {
    let profile_id = "profile-lock";
    let mut profile = TestProfile::create(profile_id);
    let a = binding_ctx(profile_id, "lock-a", "task-a", "binding-lock", 60_000);
    let b = binding_ctx(profile_id, "lock-b", "task-b", "binding-lock", 40_000);
    reserve_and_send(&mut profile, &a, NOW);
    expect_reserved(
        profile
            .reserve(&reserve_request(&b, NOW))
            .expect("reserve b"),
    );
    let overrun = profile
        .confirm(&confirm_request(
            &a,
            "ack-lock-overrun",
            usage(60_001, 1_000, 30_000, 5),
            NOW + 100,
        ))
        .expect("record overrun and lock");
    assert!(matches!(overrun, ConfirmOutcome::Disputed(_)));
    assert!(profile
        .binding_usage_excluding_self(&lookup(&b), "binding-lock")
        .is_err());
    assert!(profile
        .check_coverage(&send_request(&b, NOW + 200))
        .is_err());
}

#[test]
fn check_coverage_revalidates_context_and_is_read_only() {
    let profile_id = "profile-coverage";
    let mut profile = TestProfile::create(profile_id);
    let a = binding_ctx(profile_id, "cov-a", "task-a", "binding-cov", 60_000);
    let b = binding_ctx(profile_id, "cov-b", "task-b", "binding-cov", 30_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&a, NOW))
            .expect("reserve a"),
    );
    expect_reserved(
        profile
            .reserve(&reserve_request(&b, NOW))
            .expect("reserve b"),
    );
    let coverage = profile
        .check_coverage(&send_request(&a, NOW + 1_000))
        .expect("reserved coverage");
    assert_eq!(coverage.state, ReservationState::Reserved);
    assert_eq!(
        coverage.binding_usage_excluding_self,
        Some(usage(30_000, 1_000, 0, 5))
    );
    assert_eq!(coverage.binding_deadline_ms, Some(NOW + WINDOW_MS));

    let c = binding_ctx(profile_id, "cov-c", "task-c", "binding-cov", 1_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&c, NOW + 500))
            .expect("coverage must not advance the profile clock"),
    );
    assert_eq!(
        profile
            .mark_send(&send_request(&a, NOW + 1_000))
            .expect("mark a possible send"),
        SendOutcome::Marked
    );
    let repeated = profile
        .check_coverage(&send_request(&a, NOW + 1_000))
        .expect("possible-send coverage");
    assert_eq!(repeated.state, ReservationState::PossibleSend);
    assert_eq!(
        repeated.binding_usage_excluding_self,
        Some(usage(31_000, 2_000, 0, 10))
    );

    let mut revoked = a.clone();
    revoked.revoked = true;
    assert!(profile
        .check_coverage(&send_request(&revoked, NOW + 1_000))
        .is_err());
    let mut bad_chain = a.clone();
    bad_chain.action.chain_sha256[0] ^= 0xff;
    let mut bad_executor_version = a.clone();
    bad_executor_version.action.actor.executor_version = "2".to_owned();
    let mut bad_executor_id = a.clone();
    bad_executor_id.action.actor.executor_id = "executor-other".to_owned();
    let mut bad_limit = a.clone();
    bad_limit.binding.as_mut().expect("binding").limit = limit_envelope(90_000, 10_000, 100);
    for (label, substituted) in [
        ("chain", bad_chain),
        ("executor_version", bad_executor_version),
        ("executor_id", bad_executor_id),
        ("limit_snapshot", bad_limit),
    ] {
        assert!(
            profile
                .check_coverage(&send_request(&substituted, NOW + 1_500))
                .is_err(),
            "substitution of {label} must fail coverage"
        );
    }

    let mut changed_and_revoked = b.clone();
    changed_and_revoked.binding.as_mut().expect("binding").limit =
        limit_envelope(90_000, 10_000, 100);
    changed_and_revoked.revoked = true;
    let err = profile
        .mark_send(&send_request(&changed_and_revoked, NOW + 1_500))
        .expect_err("changed limit snapshot conflicts before revocation denial");
    assert!(matches!(
        err,
        StorageError::TransactionFailed(ref message)
            if message.contains("does not match reserved material")
    ));
}

#[test]
fn check_coverage_rejects_expiry_unknown_and_closed_reservations() {
    let profile_id = "profile-coverage-closed";
    let mut profile = TestProfile::create(profile_id);
    let reserved = simple_context(profile_id, "cov-reserved");
    expect_reserved(
        profile
            .reserve(&reserve_request(&reserved, NOW))
            .expect("reserve"),
    );
    let active = profile
        .check_coverage(&send_request(&reserved, NOW))
        .expect("active coverage");
    assert_eq!(active.state, ReservationState::Reserved);
    assert_eq!(active.binding_usage_excluding_self, None);
    assert_eq!(active.binding_deadline_ms, None);
    assert!(profile
        .check_coverage(&send_request(&reserved, NOW + REQUEST_WALL_MS + 1))
        .is_err());
    let unknown = simple_context(profile_id, "cov-unknown");
    assert!(profile
        .check_coverage(&send_request(&unknown, NOW))
        .is_err());

    let isolated = |operation_key: &str, source_id: &str, grant_id: &str| {
        context_with(
            profile_id,
            operation_key,
            "task-main",
            source(source_id, default_limit(), NOW, Some(NOW + WINDOW_MS)),
            vec![default_grant(grant_id)],
            None,
            request_envelope(100_000),
        )
    };
    let settled = isolated("cov-settled", "source-settled", "grant-settled");
    reserve_and_send(&mut profile, &settled, NOW);
    assert!(matches!(
        profile
            .confirm(&confirm_request(
                &settled,
                "ack-cov-settled",
                usage(60_000, 1_000, 30_000, 5),
                NOW + 1_000,
            ))
            .expect("settle"),
        ConfirmOutcome::Settled(_)
    ));
    assert!(profile
        .check_coverage(&send_request(&settled, NOW + 1_000))
        .is_err());

    let cancelled = isolated("cov-cancelled", "source-cancelled", "grant-cancelled");
    expect_reserved(
        profile
            .reserve(&reserve_request(&cancelled, NOW + 1_000))
            .expect("reserve cancelled"),
    );
    assert!(matches!(
        profile
            .cancel(&cancel_request(
                &cancelled,
                CancelProof::BeforeSend,
                NOW + 1_100,
            ))
            .expect("cancel"),
        CancelOutcome::Released(_)
    ));
    assert!(profile
        .check_coverage(&send_request(&cancelled, NOW + 1_100))
        .is_err());
}

#[test]
fn wall_time_is_deadline_not_cumulative_currency() {
    let profile_id = "profile-wall";
    let mut profile = TestProfile::create(profile_id);
    let big = envelope(1_000_000, 100_000, WINDOW_MS, 100);
    let make = |operation_key: &str| {
        context_with(
            profile_id,
            operation_key,
            "task-wall",
            source("source-main", big, NOW, Some(NOW + WINDOW_MS)),
            vec![grant("grant-main", 1, big, NOW, Some(NOW + WINDOW_MS))],
            None,
            request_envelope(40_000),
        )
    };
    let a = make("wall-a");
    let b = make("wall-b");
    expect_reserved(
        profile
            .reserve(&reserve_request(&a, NOW))
            .expect("reserve a"),
    );
    expect_reserved(
        profile
            .reserve(&reserve_request(&b, NOW))
            .expect("reserve b"),
    );
    let held = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source held");
    assert_eq!(held.reserved.wall_time_ms, 0);
    assert_eq!(held.available_usd_micros, 920_000);
    assert_eq!(
        profile.mark_send(&send_request(&a, NOW)).expect("mark a"),
        SendOutcome::Marked
    );
    assert_eq!(
        profile.mark_send(&send_request(&b, NOW)).expect("mark b"),
        SendOutcome::Marked
    );
    assert!(matches!(
        profile
            .confirm(&confirm_request(
                &a,
                "ack-wall-a",
                usage(40_000, 1_000, 60_000, 5),
                NOW + 1_000,
            ))
            .expect("settle a"),
        ConfirmOutcome::Settled(_)
    ));
    let after_a = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after a");
    assert_eq!(after_a.spent.wall_time_ms, 0);
    assert_eq!(after_a.reserved.wall_time_ms, 0);
    assert_eq!(after_a.spent.usd_micros, 40_000);
    assert_eq!(after_a.reserved.usd_micros, 40_000);
    let overrun = profile
        .confirm(&confirm_request(
            &b,
            "ack-wall-b",
            usage(40_000, 1_000, 60_001, 5),
            NOW + 2_000,
        ))
        .expect("per-operation wall overrun");
    assert!(matches!(
        overrun,
        ConfirmOutcome::Disputed(status)
            if status.dispute == Some(DisputeReason::Overrun)
                && status.actual == Some(usage(40_000, 1_000, 60_001, 5))
    ));
    let after_b = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after b");
    assert_eq!(after_b.spent.wall_time_ms, 0);
    assert!(after_b.locked);
}

#[test]
fn executor_version_is_validated_bounded_text_and_chain_change_conflicts() {
    let profile_id = "profile-exec-version";
    let mut profile = TestProfile::create(profile_id);
    let mut invalid = simple_context(profile_id, "exec-invalid");
    invalid.action.actor.executor_version = "bad\nversion".to_owned();
    assert!(profile.reserve(&reserve_request(&invalid, NOW)).is_err());
    let mut too_long = simple_context(profile_id, "exec-long");
    too_long.action.actor.executor_version = "x".repeat(257);
    assert!(profile.reserve(&reserve_request(&too_long, NOW)).is_err());
    let valid = simple_context(profile_id, "exec-valid");
    expect_reserved(
        profile
            .reserve(&reserve_request(&valid, NOW))
            .expect("valid text executor version"),
    );
    let mut changed_chain = valid.clone();
    changed_chain.action.chain_sha256[0] ^= 0xff;
    assert!(profile
        .reserve(&reserve_request(&changed_chain, NOW))
        .is_err());
}
