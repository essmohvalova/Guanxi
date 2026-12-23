//! State-machine, time-window, dispute, and checked-bound tests for local budget accounting.

use guanxi_contract::MAX_SAFE_JS_INT;
use guanxid::storage::budgets::{
    AccountKind, CancelOutcome, CancelProof, ConfirmOutcome, DisputeReason, ReservationState,
    SendDenyReason, SendOutcome, TrustedGrant, MAX_BUDGET_CHAIN_DEPTH,
};

use super::support::*;

#[test]
fn unknown_result_late_ack_after_revocation_and_expiry_settles_once() {
    let profile_id = "profile-late";
    let mut profile = TestProfile::create(profile_id);
    let receiver = profile.receiver();
    let context = simple_context(profile_id, "late-op");
    reserve_and_send(&mut profile, &context, NOW);
    assert!(receiver.apply("late-op", 60_000));
    profile.close();
    profile.reopen_existing();

    let late = NOW + WINDOW_MS + 10_000;
    assert_eq!(
        profile.status(&lookup(&context)).expect("status").state,
        ReservationState::PossibleSend
    );
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(balance.spent.usd_micros, 0);
    assert_eq!(balance.reserved.usd_micros, 100_000);
    assert_eq!(balance.available_usd_micros, 0);

    let held = profile
        .cancel(&cancel_request(&context, CancelProof::BeforeSend, late))
        .expect("cancel possible send before proof");
    assert!(matches!(
        held,
        CancelOutcome::HeldUnknown(status) if status.state == ReservationState::PossibleSend
    ));
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source after held cancel")
            .reserved
            .usd_micros,
        100_000
    );

    let mut revoked_same = context.clone();
    revoked_same.revoked = true;
    let replay = expect_replay(
        profile
            .reserve(&reserve_request(&revoked_same, late))
            .expect("known status after revoke"),
    );
    assert_eq!(replay.state, ReservationState::PossibleSend);
    let mut revoked_new = simple_context(profile_id, "revoked-new");
    revoked_new.revoked = true;
    assert!(profile
        .reserve(&reserve_request(&revoked_new, late))
        .is_err());
    let mut expired_new = simple_context(profile_id, "expired-new");
    expired_new.tariff.max_price = request_envelope(1_000);
    assert!(profile
        .reserve(&reserve_request(&expired_new, late))
        .is_err());

    let actual = usage(60_000, 1_000, 30_000, 5);
    let settled = profile
        .confirm(&confirm_request(&context, "ack-late", actual, late + 1))
        .expect("late ack after revoke and expiry");
    assert!(matches!(
        settled,
        ConfirmOutcome::Settled(status)
            if status.state == ReservationState::Settled && status.actual == Some(actual)
    ));
    let duplicate = profile
        .confirm(&confirm_request(&context, "ack-late", actual, late + 2))
        .expect("duplicate late ack");
    assert!(matches!(duplicate, ConfirmOutcome::AlreadySettled(_)));
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after late ack");
    assert_eq!(balance.spent.usd_micros, 60_000);
    assert_eq!(balance.reserved.usd_micros, 0);
    assert_eq!(balance.available_usd_micros, 40_000);
    assert_eq!(receiver.effect_count(), 1);
    assert_eq!(receiver.amount_for("late-op"), Some(60_000));

    let replay_settled = expect_replay(
        profile
            .reserve(&reserve_request(&revoked_same, late + 3))
            .expect("settled status after restart"),
    );
    assert_eq!(replay_settled.state, ReservationState::Settled);
    profile.reopen_existing();
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source after restart")
            .spent
            .usd_micros,
        60_000
    );
    assert_eq!(receiver.effect_count(), 1);
}

#[test]
fn cancel_before_send_releases_but_possible_send_holds_and_reconciled_absence_releases() {
    let profile_id = "profile-cancel";
    let mut profile = TestProfile::create(profile_id);
    let early = simple_context(profile_id, "cancel-early");
    expect_reserved(
        profile
            .reserve(&reserve_request(&early, NOW))
            .expect("reserve early"),
    );
    let released = profile
        .cancel(&cancel_request(&early, CancelProof::BeforeSend, NOW + 1))
        .expect("cancel before send");
    assert!(matches!(
        released,
        CancelOutcome::Released(status) if status.state == ReservationState::Cancelled
    ));
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(balance.spent.usd_micros, 0);
    assert_eq!(balance.reserved.usd_micros, 0);
    assert_eq!(balance.available_usd_micros, 100_000);
    let again = profile
        .cancel(&cancel_request(&early, CancelProof::BeforeSend, NOW + 2))
        .expect("repeat cancel");
    assert!(matches!(again, CancelOutcome::AlreadyReleased(_)));
    let send_after_cancel = profile
        .mark_send(&send_request(&early, NOW + 2))
        .expect("mark after cancel");
    assert_eq!(
        send_after_cancel,
        SendOutcome::Denied(SendDenyReason::NotReserved)
    );

    let late = simple_context(profile_id, "cancel-late");
    reserve_and_send(&mut profile, &late, NOW + 10);
    let held = profile
        .cancel(&cancel_request(&late, CancelProof::BeforeSend, NOW + 20))
        .expect("cancel possible send");
    assert!(matches!(
        held,
        CancelOutcome::HeldUnknown(status) if status.state == ReservationState::PossibleSend
    ));
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after held");
    assert_eq!(balance.reserved.usd_micros, 100_000);
    assert_eq!(balance.available_usd_micros, 0);

    let reconciled = profile
        .cancel(&cancel_request(
            &late,
            CancelProof::ReconciledNoEffect {
                evidence_id: "recv-absent-1".to_owned(),
            },
            NOW + 30,
        ))
        .expect("reconciled absence");
    assert!(matches!(
        reconciled,
        CancelOutcome::Released(status) if status.state == ReservationState::Cancelled
    ));
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after reconciled absence");
    assert_eq!(balance.spent.usd_micros, 0);
    assert_eq!(balance.reserved.usd_micros, 0);
    assert_eq!(balance.available_usd_micros, 100_000);
    let repeat = profile
        .cancel(&cancel_request(
            &late,
            CancelProof::ReconciledNoEffect {
                evidence_id: "recv-absent-1".to_owned(),
            },
            NOW + 31,
        ))
        .expect("repeat reconciled absence");
    assert!(matches!(repeat, CancelOutcome::AlreadyReleased(_)));
}

#[test]
fn possible_send_revalidates_fresh_context_deadline_and_revocation() {
    let profile_id = "profile-send-check";
    let mut profile = TestProfile::create(profile_id);
    let context = simple_context(profile_id, "send-op");
    expect_reserved(
        profile
            .reserve(&reserve_request(&context, NOW))
            .expect("reserve send op"),
    );

    let mut wrong_authority = context.clone();
    wrong_authority.authority_revision = 8;
    assert!(profile
        .mark_send(&send_request(&wrong_authority, NOW))
        .is_err());
    let mut revoked = context.clone();
    revoked.revoked = true;
    assert_eq!(
        profile
            .mark_send(&send_request(&revoked, NOW))
            .expect("revoked mark"),
        SendOutcome::Denied(SendDenyReason::Revoked)
    );
    let expired_now = NOW + REQUEST_WALL_MS + 1;
    assert_eq!(
        profile
            .mark_send(&send_request(&context, expired_now))
            .expect("expired mark"),
        SendOutcome::Denied(SendDenyReason::Expired)
    );
    assert_eq!(
        profile.status(&lookup(&context)).expect("status").state,
        ReservationState::Reserved
    );
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(balance.spent.usd_micros, 0);
    assert_eq!(balance.reserved.usd_micros, 100_000);

    assert_eq!(
        profile
            .mark_send(&send_request(&context, NOW))
            .expect("mark send"),
        SendOutcome::Marked
    );
    let late = NOW + WINDOW_MS + 5_000;
    assert_eq!(
        profile
            .mark_send(&send_request(&revoked, late))
            .expect("already marked"),
        SendOutcome::AlreadyMarked
    );
    let mut changed_target = context.clone();
    changed_target.action.target_digest = hex_digest("other-target");
    assert!(profile
        .mark_send(&send_request(&changed_target, late))
        .is_err());
    assert_eq!(
        profile.status(&lookup(&context)).expect("status").state,
        ReservationState::PossibleSend
    );
}

#[test]
fn fixed_ancestor_window_blocks_pause_sleep_new_child_and_fixed_times() {
    let profile_id = "profile-window";
    let mut profile = TestProfile::create(profile_id);
    let t0 = NOW;
    let window_limit = envelope(1_000_000, 10_000, 60_000, 100);
    let price = envelope(1_000, 1_000, 30_000, 5);
    let make_context = |operation_key: &str,
                        grants: Vec<TrustedGrant>,
                        source_started: u64,
                        source_expires: Option<u64>| {
        context_with(
            profile_id,
            operation_key,
            "task-window",
            source("source-main", window_limit, source_started, source_expires),
            grants,
            None,
            price,
        )
    };
    let parent_grant = |started: u64, expires: Option<u64>, wall: u64| {
        grant(
            "grant-parent",
            1,
            envelope(1_000_000, 10_000, wall, 100),
            started,
            expires,
        )
    };
    let base = make_context(
        "window-op",
        vec![parent_grant(t0, Some(t0 + 60_000), 60_000)],
        t0,
        Some(t0 + 60_000),
    );
    assert!(profile.reserve(&reserve_request(&base, t0 - 1)).is_err());
    expect_reserved(
        profile
            .reserve(&reserve_request(&base, t0))
            .expect("reserve at start"),
    );
    assert_eq!(
        profile
            .mark_send(&send_request(&base, t0 + 40_000))
            .expect("expired send transition"),
        SendOutcome::Denied(SendDenyReason::Expired)
    );
    let cancelled = profile
        .cancel(&cancel_request(&base, CancelProof::BeforeSend, t0 + 40_000))
        .expect("cancel base");
    assert!(matches!(cancelled, CancelOutcome::Released(_)));

    let fit_price = envelope(1_000, 1_000, 20_000, 5);
    let boundary_ctx = context_with(
        profile_id,
        "window-boundary-fit",
        "task-window",
        source("source-main", window_limit, t0, Some(t0 + 60_000)),
        vec![parent_grant(t0, Some(t0 + 60_000), 60_000)],
        None,
        fit_price,
    );
    let mut boundary_over = boundary_ctx.clone();
    boundary_over.tariff.max_price = envelope(1_000, 1_000, 20_001, 5);
    assert!(profile
        .reserve(&reserve_request(&boundary_over, t0 + 40_000))
        .is_err());
    expect_reserved(
        profile
            .reserve(&reserve_request(&boundary_ctx, t0 + 40_000))
            .expect("fit exactly to deadline"),
    );
    profile
        .cancel(&cancel_request(
            &boundary_ctx,
            CancelProof::BeforeSend,
            t0 + 40_000,
        ))
        .expect("release boundary reserve");

    profile.close();
    profile.reopen_existing();
    let sleep_ctx = context_with(
        profile_id,
        "window-after-sleep",
        "task-window",
        source("source-main", window_limit, t0, Some(t0 + 60_000)),
        vec![parent_grant(t0, Some(t0 + 60_000), 60_000)],
        None,
        envelope(1_000, 1_000, 0, 5),
    );
    assert!(profile
        .reserve(&reserve_request(&sleep_ctx, t0 + 60_000))
        .is_err());
    assert!(profile
        .reserve(&reserve_request(&sleep_ctx, t0 + 61_000))
        .is_err());
    let source_balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after sleep");
    assert_eq!(source_balance.wall_deadline_ms, t0 + 60_000);
    assert_eq!(source_balance.available_usd_micros, 1_000_000);

    let extending_child = make_context(
        "window-child-extends",
        vec![
            parent_grant(t0, Some(t0 + 60_000), 60_000),
            grant(
                "grant-child",
                1,
                envelope(1_000_000, 10_000, 60_000, 100),
                t0 + 10_000,
                None,
            ),
        ],
        t0,
        Some(t0 + 60_000),
    );
    assert!(profile
        .reserve(&reserve_request(&extending_child, t0 + 41_000))
        .is_err());
    let valid_child = make_context(
        "window-child-valid",
        vec![
            parent_grant(t0, Some(t0 + 60_000), 60_000),
            grant(
                "grant-child-valid",
                1,
                envelope(1_000_000, 10_000, 50_000, 100),
                t0 + 10_000,
                None,
            ),
        ],
        t0,
        Some(t0 + 60_000),
    );
    let mut child_price = valid_child.clone();
    child_price.tariff.max_price = envelope(1_000, 1_000, 10_000, 5);
    expect_reserved(
        profile
            .reserve(&reserve_request(&child_price, t0 + 41_000))
            .expect("child fits ancestor deadline"),
    );
    profile
        .cancel(&cancel_request(
            &child_price,
            CancelProof::BeforeSend,
            t0 + 41_000,
        ))
        .expect("release child reserve");
    let mut child_over = child_price.clone();
    update_scope(&mut child_over, "window-child-over");
    assert!(profile
        .reserve(&reserve_request(&child_over, t0 + 50_001))
        .is_err());

    let fixed_start = make_context(
        "window-fixed-start",
        vec![grant(
            "grant-parent",
            1,
            envelope(1_000_000, 10_000, 59_999, 100),
            t0 + 1,
            Some(t0 + 60_000),
        )],
        t0,
        Some(t0 + 60_000),
    );
    assert!(profile
        .reserve(&reserve_request(&fixed_start, t0 + 45_000))
        .is_err());
    let expiry_extension = make_context(
        "window-expiry-extension",
        vec![grant(
            "grant-parent",
            1,
            envelope(1_000_000, 10_000, 60_000, 100),
            t0,
            Some(t0 + 120_000),
        )],
        t0,
        Some(t0 + 60_000),
    );
    assert!(profile
        .reserve(&reserve_request(&expiry_extension, t0 + 45_000))
        .is_err());
    let deep_grants: Vec<TrustedGrant> = (0..=MAX_BUDGET_CHAIN_DEPTH)
        .map(|index| {
            grant(
                &format!("grant-deep-{index}"),
                1,
                envelope(1_000_000, 10_000, 60_000, 100),
                t0,
                Some(t0 + 60_000),
            )
        })
        .collect();
    let too_deep = make_context("window-too-deep", deep_grants, t0, Some(t0 + 60_000));
    assert!(profile
        .reserve(&reserve_request(&too_deep, t0 + 45_000))
        .is_err());
}

#[test]
fn checked_integer_bounds_and_chain_attenuation() {
    let profile_id = "profile-bounds";
    let mut profile = TestProfile::create(profile_id);
    let mut unsafe_limit = default_source();
    unsafe_limit.limit = envelope(MAX_SAFE_JS_INT + 1, 10_000, WINDOW_MS, 100);
    let unsafe_limit_ctx = context_with(
        profile_id,
        "unsafe-limit",
        "task-bounds",
        unsafe_limit,
        vec![default_grant("grant-main")],
        None,
        request_envelope(1_000),
    );
    assert!(profile
        .reserve(&reserve_request(&unsafe_limit_ctx, NOW))
        .is_err());

    let normal = simple_context(profile_id, "bounds-normal");
    assert!(profile
        .reserve(&reserve_request(&normal, MAX_SAFE_JS_INT + 1))
        .is_err());
    reserve_and_send(&mut profile, &normal, NOW);
    let unsafe_actual = usage(MAX_SAFE_JS_INT + 1, 0, 0, 0);
    assert!(profile
        .confirm(&confirm_request(
            &normal,
            "ack-unsafe",
            unsafe_actual,
            NOW + 1
        ))
        .is_err());
    assert_eq!(
        profile.status(&lookup(&normal)).expect("status").state,
        ReservationState::PossibleSend
    );

    let max_time_source = source(
        "source-max",
        envelope(100, 100, 10, 5),
        MAX_SAFE_JS_INT,
        None,
    );
    let max_time_ctx = context_with(
        profile_id,
        "max-time",
        "task-bounds",
        max_time_source,
        vec![grant(
            "grant-max",
            1,
            envelope(100, 100, 10, 5),
            MAX_SAFE_JS_INT,
            None,
        )],
        None,
        envelope(100, 100, 1, 5),
    );
    assert!(profile
        .reserve(&reserve_request(&max_time_ctx, MAX_SAFE_JS_INT))
        .is_err());
    let mut max_time_zero_wall = max_time_ctx.clone();
    update_scope(&mut max_time_zero_wall, "max-time-zero-wall");
    max_time_zero_wall.tariff.max_price = envelope(100, 100, 0, 5);
    assert!(profile
        .reserve(&reserve_request(&max_time_zero_wall, MAX_SAFE_JS_INT))
        .is_err());

    let max_deadline_profile_id = "profile-max-deadline";
    let mut max_deadline_profile = TestProfile::create(max_deadline_profile_id);
    let near_max_start = MAX_SAFE_JS_INT - 5;
    let max_deadline_source = source(
        "source-near-max",
        envelope(100, 100, 10, 5),
        near_max_start,
        Some(MAX_SAFE_JS_INT),
    );
    let max_deadline_grant = grant(
        "grant-near-max",
        1,
        envelope(100, 100, 10, 5),
        near_max_start,
        Some(MAX_SAFE_JS_INT),
    );
    let uncapped_binding_ctx = context_with(
        max_deadline_profile_id,
        "max-binding-uncapped",
        "task-bounds",
        max_deadline_source.clone(),
        vec![max_deadline_grant.clone()],
        Some(binding(
            "binding-max",
            1,
            envelope(100, 100, 10, 5),
            near_max_start,
            None,
        )),
        envelope(100, 100, 0, 5),
    );
    assert!(max_deadline_profile
        .reserve(&reserve_request(&uncapped_binding_ctx, near_max_start))
        .is_err());
    assert!(max_deadline_profile
        .balance(AccountKind::Binding, "binding-max")
        .is_none());
    let capped_deadline_ctx = context_with(
        max_deadline_profile_id,
        "max-deadline-capped",
        "task-bounds",
        max_deadline_source,
        vec![max_deadline_grant],
        Some(binding(
            "binding-max",
            1,
            envelope(100, 100, 10, 5),
            near_max_start,
            Some(MAX_SAFE_JS_INT),
        )),
        envelope(100, 100, 5, 5),
    );
    expect_reserved(
        max_deadline_profile
            .reserve(&reserve_request(&capped_deadline_ctx, near_max_start))
            .expect("capped MAX_SAFE_JS_INT deadline fits"),
    );
    for (kind, id) in [
        (AccountKind::Source, "source-near-max"),
        (AccountKind::Grant, "grant-near-max"),
        (AccountKind::Binding, "binding-max"),
    ] {
        assert_eq!(
            max_deadline_profile
                .balance(kind, id)
                .expect("account balance")
                .wall_deadline_ms,
            MAX_SAFE_JS_INT
        );
    }

    let max_profile_id = "profile-max";
    let mut max_profile = TestProfile::create(max_profile_id);
    let max_limit = envelope(MAX_SAFE_JS_INT, 1_000_000, WINDOW_MS, 100);
    let max_ctx = context_with(
        max_profile_id,
        "max-spend",
        "task-max",
        source("source-main", max_limit, NOW, Some(NOW + WINDOW_MS)),
        vec![grant(
            "grant-main",
            1,
            max_limit,
            NOW,
            Some(NOW + WINDOW_MS),
        )],
        None,
        request_envelope(MAX_SAFE_JS_INT),
    );
    reserve_and_send(&mut max_profile, &max_ctx, NOW);
    assert!(matches!(
        max_profile
            .confirm(&confirm_request(
                &max_ctx,
                "ack-max",
                usage(MAX_SAFE_JS_INT, 1_000, 30_000, 5),
                NOW + 1_000,
            ))
            .expect("settle max"),
        ConfirmOutcome::Settled(_)
    ));
    let mut one_more = max_ctx.clone();
    update_scope(&mut one_more, "max-spend-plus-one");
    one_more.tariff.max_price = request_envelope(1);
    assert!(max_profile
        .reserve(&reserve_request(&one_more, NOW + 2_000))
        .is_err());
    let max_balance = max_profile
        .balance(AccountKind::Source, "source-main")
        .expect("max source");
    assert_eq!(max_balance.spent.usd_micros, MAX_SAFE_JS_INT);
    assert_eq!(max_balance.available_usd_micros, 0);

    let attenuation_profile_id = "profile-attenuation";
    let mut attenuation = TestProfile::create(attenuation_profile_id);
    let wider_child = context_with(
        attenuation_profile_id,
        "attenuate-wide",
        "task-attenuate",
        default_source(),
        vec![
            default_grant("grant-parent"),
            grant(
                "grant-child-wide",
                1,
                limit_envelope(110_000, 10_000, 100),
                NOW,
                Some(NOW + WINDOW_MS),
            ),
        ],
        None,
        request_envelope(1_000),
    );
    assert!(attenuation
        .reserve(&reserve_request(&wider_child, NOW))
        .is_err());
    let early_child = context_with(
        attenuation_profile_id,
        "attenuate-early",
        "task-attenuate",
        default_source(),
        vec![
            default_grant("grant-parent"),
            grant(
                "grant-child-early",
                1,
                default_limit(),
                NOW - 1,
                Some(NOW + WINDOW_MS),
            ),
        ],
        None,
        request_envelope(1_000),
    );
    assert!(attenuation
        .reserve(&reserve_request(&early_child, NOW))
        .is_err());
    let deadline_child = context_with(
        attenuation_profile_id,
        "attenuate-deadline",
        "task-attenuate",
        default_source(),
        vec![
            default_grant("grant-parent"),
            grant(
                "grant-child-deadline",
                1,
                default_limit(),
                NOW + 10_000,
                None,
            ),
        ],
        None,
        request_envelope(1_000),
    );
    assert!(attenuation
        .reserve(&reserve_request(&deadline_child, NOW))
        .is_err());
    let conflicting_duplicate = context_with(
        attenuation_profile_id,
        "attenuate-duplicate",
        "task-attenuate",
        default_source(),
        vec![
            default_grant("grant-parent"),
            grant(
                "grant-parent",
                2,
                limit_envelope(90_000, 10_000, 100),
                NOW,
                Some(NOW + WINDOW_MS),
            ),
            default_grant("grant-child-dup"),
        ],
        None,
        request_envelope(1_000),
    );
    assert!(attenuation
        .reserve(&reserve_request(&conflicting_duplicate, NOW))
        .is_err());
}

#[test]
fn overrun_persists_dispute_locks_accounts_and_never_doubles_ack() {
    let profile_id = "profile-overrun";
    let mut profile = TestProfile::create(profile_id);
    let context = simple_context(profile_id, "overrun-op");
    reserve_and_send(&mut profile, &context, NOW);
    let actual = usage(100_001, 1_000, 30_000, 5);
    let requested = confirm_request(&context, "ack-overrun", actual, NOW + 100);
    let outcome = profile.confirm(&requested).expect("record overrun");
    assert!(matches!(
        outcome,
        ConfirmOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.actual == Some(actual)
                && status.dispute == Some(DisputeReason::Overrun)
    ));
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after overrun");
    assert_eq!(balance.spent.usd_micros, 100_001);
    assert_eq!(balance.available_usd_micros, 0);
    assert!(balance.locked);
    assert!(
        profile
            .balance(AccountKind::Grant, "grant-main")
            .expect("grant")
            .locked
    );

    let duplicate = profile
        .confirm(&confirm_request(&context, "ack-overrun", actual, NOW + 200))
        .expect("duplicate overrun ack");
    assert!(matches!(duplicate, ConfirmOutcome::Disputed(_)));
    let after_duplicate = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(after_duplicate.spent.usd_micros, 100_001);
    assert!(after_duplicate.locked);

    let mut next = simple_context(profile_id, "after-overrun");
    next.tariff.max_price = request_envelope(1_000);
    assert!(profile.reserve(&reserve_request(&next, NOW + 300)).is_err());
    profile.reopen_existing();
    let restarted = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after restart");
    assert_eq!(restarted.spent.usd_micros, 100_001);
    assert!(restarted.locked);
    assert_eq!(
        profile.status(&lookup(&context)).expect("status").state,
        ReservationState::Disputed
    );
}

#[test]
fn conflicting_ack_after_settlement_and_cancel_conflicts_lock_accounts() {
    let profile_id = "profile-conflict";
    let mut profile = TestProfile::create(profile_id);
    let context = simple_context(profile_id, "conflict-op");
    reserve_and_send(&mut profile, &context, NOW);
    assert!(matches!(
        profile
            .confirm(&confirm_request(
                &context,
                "ack-conflict-1",
                usage(60_000, 1_000, 30_000, 5),
                NOW + 100,
            ))
            .expect("settle"),
        ConfirmOutcome::Settled(_)
    ));
    let conflict = profile
        .confirm(&confirm_request(
            &context,
            "ack-conflict-2",
            usage(60_000, 1_000, 30_000, 5),
            NOW + 200,
        ))
        .expect("conflicting ack");
    assert!(matches!(
        conflict,
        ConfirmOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.dispute == Some(DisputeReason::ConflictingConfirmation)
    ));
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(balance.spent.usd_micros, 60_000);
    assert_eq!(balance.available_usd_micros, 0);
    assert!(balance.locked);

    let cancel_profile_id = "profile-cancel-conflict";
    let mut cancel_profile = TestProfile::create(cancel_profile_id);
    let cancel_context = simple_context(cancel_profile_id, "settled-cancel-op");
    reserve_and_send(&mut cancel_profile, &cancel_context, NOW);
    cancel_profile
        .confirm(&confirm_request(
            &cancel_context,
            "ack-settled",
            usage(60_000, 1_000, 30_000, 5),
            NOW + 100,
        ))
        .expect("settle before conflicting cancel");
    let cancel_outcome = cancel_profile
        .cancel(&cancel_request(
            &cancel_context,
            CancelProof::BeforeSend,
            NOW + 200,
        ))
        .expect("conflicting cancel");
    assert!(matches!(
        cancel_outcome,
        CancelOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.dispute == Some(DisputeReason::ConflictingCancellation)
    ));
    let cancel_balance = cancel_profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(cancel_balance.spent.usd_micros, 60_000);
    assert!(cancel_balance.locked);
}

#[test]
fn confirmation_before_marker_and_after_release_record_expense_and_lock() {
    let before_id = "profile-confirm-early";
    let mut before = TestProfile::create(before_id);
    let before_ctx = simple_context(before_id, "early-op");
    expect_reserved(
        before
            .reserve(&reserve_request(&before_ctx, NOW))
            .expect("reserve early"),
    );
    let actual = usage(60_000, 1_000, 30_000, 5);
    let early = before
        .confirm(&confirm_request(
            &before_ctx,
            "ack-early",
            actual,
            NOW + 100,
        ))
        .expect("confirmation before marker");
    assert!(matches!(
        early,
        ConfirmOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.dispute == Some(DisputeReason::ConfirmationBeforeSendMarker)
    ));
    let balance = before
        .balance(AccountKind::Source, "source-main")
        .expect("source early");
    assert_eq!(balance.spent.usd_micros, 60_000);
    assert_eq!(balance.available_usd_micros, 0);
    assert!(balance.locked);
    let duplicate = before
        .confirm(&confirm_request(
            &before_ctx,
            "ack-early",
            actual,
            NOW + 200,
        ))
        .expect("duplicate early ack");
    assert!(matches!(duplicate, ConfirmOutcome::Disputed(_)));
    assert_eq!(
        before
            .balance(AccountKind::Source, "source-main")
            .expect("source duplicate")
            .spent
            .usd_micros,
        60_000
    );

    let after_id = "profile-confirm-after-release";
    let mut after = TestProfile::create(after_id);
    let after_ctx = simple_context(after_id, "released-op");
    expect_reserved(
        after
            .reserve(&reserve_request(&after_ctx, NOW))
            .expect("reserve released"),
    );
    after
        .cancel(&cancel_request(
            &after_ctx,
            CancelProof::BeforeSend,
            NOW + 1,
        ))
        .expect("release before send");
    assert_eq!(
        after
            .balance(AccountKind::Source, "source-main")
            .expect("source released")
            .available_usd_micros,
        100_000
    );
    let late = after
        .confirm(&confirm_request(
            &after_ctx,
            "ack-late-release",
            actual,
            NOW + 100,
        ))
        .expect("confirmation after release");
    assert!(matches!(
        late,
        ConfirmOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.dispute == Some(DisputeReason::ConfirmationAfterRelease)
    ));
    let balance = after
        .balance(AccountKind::Source, "source-main")
        .expect("source after release conflict");
    assert_eq!(balance.spent.usd_micros, 60_000);
    assert_eq!(balance.available_usd_micros, 0);
    assert!(balance.locked);
    let repeat = after
        .confirm(&confirm_request(
            &after_ctx,
            "ack-late-release",
            actual,
            NOW + 200,
        ))
        .expect("repeat after release");
    assert!(matches!(repeat, ConfirmOutcome::Disputed(_)));
    assert_eq!(
        after
            .balance(AccountKind::Source, "source-main")
            .expect("source final")
            .spent
            .usd_micros,
        60_000
    );
}

#[test]
fn conflicting_ack_with_higher_amount_records_conservative_spend_once() {
    let profile_id = "profile-conflict-higher";
    let mut profile = TestProfile::create(profile_id);
    let context = simple_context(profile_id, "conflict-higher-op");
    reserve_and_send(&mut profile, &context, NOW);
    assert!(matches!(
        profile
            .confirm(&confirm_request(
                &context,
                "ack-1",
                usage(60_000, 1_000, 30_000, 5),
                NOW + 100,
            ))
            .expect("settle initial"),
        ConfirmOutcome::Settled(_)
    ));

    let higher = usage(80_000, 1_000, 30_000, 5);
    let conflict = profile
        .confirm(&confirm_request(&context, "ack-2", higher, NOW + 200))
        .expect("conflicting higher ack");
    assert!(matches!(
        conflict,
        ConfirmOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.actual == Some(higher)
                && status.dispute == Some(DisputeReason::ConflictingConfirmation)
    ));
    let source = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after higher conflict");
    assert_eq!(source.spent.usd_micros, 80_000);
    assert_eq!(source.available_usd_micros, 0);
    assert!(source.locked);

    let repeat_higher = profile
        .confirm(&confirm_request(&context, "ack-2", higher, NOW + 300))
        .expect("repeat higher ack");
    assert!(matches!(
        repeat_higher,
        ConfirmOutcome::Disputed(status)
            if status.actual == Some(higher)
                && status.dispute == Some(DisputeReason::ConflictingConfirmation)
    ));
    let repeat_lower = profile
        .confirm(&confirm_request(
            &context,
            "ack-1",
            usage(60_000, 1_000, 30_000, 5),
            NOW + 350,
        ))
        .expect("repeat lower ack");
    assert!(matches!(
        repeat_lower,
        ConfirmOutcome::Disputed(status) if status.actual == Some(higher)
    ));
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source after repeats")
            .spent
            .usd_micros,
        80_000
    );

    let mixed_higher = usage(70_000, 2_500, 45_000, 6);
    let expected_mixed = usage(80_000, 2_500, 45_000, 6);
    let disputed_higher = profile
        .confirm(&confirm_request(&context, "ack-3", mixed_higher, NOW + 400))
        .expect("higher mixed ack while disputed");
    assert!(matches!(
        disputed_higher,
        ConfirmOutcome::Disputed(status)
            if status.state == ReservationState::Disputed
                && status.actual == Some(expected_mixed)
                && status.dispute == Some(DisputeReason::ConflictingConfirmation)
    ));
    let repeat_mixed = profile
        .confirm(&confirm_request(&context, "ack-3", mixed_higher, NOW + 450))
        .expect("repeat mixed ack");
    assert!(matches!(
        repeat_mixed,
        ConfirmOutcome::Disputed(status) if status.actual == Some(expected_mixed)
    ));

    profile.reopen_existing();
    let status = profile.status(&lookup(&context)).expect("status");
    assert_eq!(status.state, ReservationState::Disputed);
    assert_eq!(status.actual, Some(expected_mixed));
    assert_eq!(status.dispute, Some(DisputeReason::ConflictingConfirmation));
    for (kind, id) in [
        (AccountKind::Source, "source-main"),
        (AccountKind::Grant, "grant-main"),
    ] {
        let balance = profile.balance(kind, id).expect("restarted balance");
        assert_eq!(balance.spent, usage(80_000, 2_500, 0, 6));
        assert_eq!(balance.available_usd_micros, 0);
        assert!(balance.locked);
    }
}

#[test]
fn descendant_deadline_caps_to_minimum_ancestor_and_fingerprint_uses_raw_expiry() {
    let profile_id = "profile-wall-cap";
    let mut profile = TestProfile::create(profile_id);
    let t0 = NOW;
    let hour = 3_600_000;
    let same_limit = envelope(100_000, 10_000, 60_000, 100);
    let op_price = envelope(1_000, 1_000, 5_000, 5);
    let make_chain = |operation_key: &str, child_exp: Option<u64>, grandchild_exp: Option<u64>| {
        context_with(
            profile_id,
            operation_key,
            "task-wall-cap",
            source("source-cap", same_limit, t0, Some(t0 + hour)),
            vec![
                grant("grant-p", 1, same_limit, t0, Some(t0 + hour)),
                grant("grant-c", 1, same_limit, t0 + 1_000, child_exp),
                grant("grant-g", 1, same_limit, t0 + 2_000, grandchild_exp),
            ],
            None,
            op_price,
        )
    };

    let valid = make_chain("wall-cap-ok", Some(t0 + hour), Some(t0 + hour));
    expect_reserved(
        profile
            .reserve(&reserve_request(&valid, t0 + 2_000))
            .expect("delayed child and grandchild fit inside minimum ancestor deadline"),
    );
    assert_eq!(
        profile
            .balance(AccountKind::Grant, "grant-c")
            .expect("child balance")
            .wall_deadline_ms,
        t0 + 60_000
    );
    assert_eq!(
        profile
            .balance(AccountKind::Grant, "grant-g")
            .expect("grandchild balance")
            .wall_deadline_ms,
        t0 + 60_000
    );

    let mut changed_raw_expiry = make_chain("wall-cap-ok", Some(t0 + 120_000), Some(t0 + 120_000));
    changed_raw_expiry.canonical_payload_sha256 = valid.canonical_payload_sha256.clone();
    assert!(
        profile
            .reserve(&reserve_request(&changed_raw_expiry, t0 + 2_000))
            .is_err(),
        "changing raw expires_at_ms must conflict even when effective deadline is capped"
    );

    let edge_ok = make_chain("wall-cap-edge-ok", Some(t0 + hour), Some(t0 + hour));
    expect_reserved(
        profile
            .reserve(&reserve_request(&edge_ok, t0 + 55_000))
            .expect("ending exactly at ancestor deadline fits"),
    );
    let edge_over = make_chain("wall-cap-edge-no", Some(t0 + hour), Some(t0 + hour));
    assert!(
        profile
            .reserve(&reserve_request(&edge_over, t0 + 55_001))
            .is_err(),
        "ending 1ms past ancestor deadline must fail"
    );
    let mut at_deadline_zero = make_chain("wall-cap-at-dl", Some(t0 + hour), Some(t0 + hour));
    at_deadline_zero.tariff.max_price = envelope(1_000, 1_000, 0, 5);
    assert!(
        profile
            .reserve(&reserve_request(&at_deadline_zero, t0 + 60_000))
            .is_err(),
        "starting at ancestor deadline must fail"
    );

    let child_extends_expiry = make_chain("wall-cap-exp", Some(t0 + hour + 1), Some(t0 + hour + 1));
    assert!(profile
        .reserve(&reserve_request(&child_extends_expiry, t0 + 2_000))
        .is_err());

    let skip_none_extends_expiry = make_chain("wall-cap-skip", None, Some(t0 + hour + 1));
    assert!(
        profile
            .reserve(&reserve_request(&skip_none_extends_expiry, t0 + 2_000))
            .is_err(),
        "intermediate None expiry must not let grandchild extend grandparent expiry"
    );

    let born_at_deadline = context_with(
        profile_id,
        "wall-cap-born-late",
        "task-wall-cap",
        source("source-cap", same_limit, t0, Some(t0 + hour)),
        vec![
            grant("grant-p", 1, same_limit, t0, Some(t0 + hour)),
            grant("grant-late", 1, same_limit, t0 + 60_000, Some(t0 + hour)),
        ],
        None,
        envelope(1_000, 1_000, 0, 5),
    );
    assert!(
        profile
            .reserve(&reserve_request(&born_at_deadline, t0 + 60_000))
            .is_err(),
        "child starting at or after ancestor deadline must fail"
    );
}
