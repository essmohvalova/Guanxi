//! Real SQLCipher accounting tests for shared source/grant/binding limits, races, replay, and
//! durable replay conflicts (`#105` stage 1).

use guanxid::storage::budgets::{
    account_balance, reservation_status, AccountKind, BudgetAccountRef, ConfirmOutcome,
    ReservationState, ReserveOutcome, SendOutcome, TrustedBudgetContext,
};
use guanxid::storage::StorageError;

use super::support::*;

#[test]
fn barrier_single_owner_ten_children_duplicate_ack_and_boundaries() {
    let profile_id = "profile-barrier";
    let mut profile = TestProfile::create(profile_id);
    assert_eq!(profile.second_open_error(), StorageError::AlreadyOwned);

    let contexts: Vec<TrustedBudgetContext> = (0..10)
        .map(|i| {
            child_context(
                profile_id,
                &format!("child-op-{i}"),
                &format!("grant-child-{i}"),
                &format!("task-child-{i}"),
            )
        })
        .collect();
    let results = race_reserve(&mut profile, &contexts, NOW);
    let mut winner = None;
    for (index, result) in results {
        match result {
            Ok(ReserveOutcome::Reserved(status)) => {
                assert_eq!(status.state, ReservationState::Reserved);
                assert!(
                    winner.replace(index).is_none(),
                    "only one child may reserve"
                );
            }
            Err(_) => {}
            Ok(other) => panic!("unexpected reservation outcome: {other:?}"),
        }
    }
    let winner = winner.expect("exactly one child reserves");
    for (index, context) in contexts.iter().enumerate() {
        let status = profile.status(&lookup(context));
        if index == winner {
            assert_eq!(
                status.expect("winner status").state,
                ReservationState::Reserved
            );
        } else {
            assert!(
                status.is_none(),
                "denied child must not leave a reservation"
            );
        }
    }
    let source = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source account");
    assert_eq!(source.limit.usd_micros, 100_000);
    assert_eq!(source.spent.usd_micros, 0);
    assert_eq!(source.reserved.usd_micros, 100_000);
    assert_eq!(source.available_usd_micros, 0);
    let parent = profile
        .balance(AccountKind::Grant, "grant-parent")
        .expect("parent account");
    assert_eq!(parent.reserved.usd_micros, 100_000);
    assert_eq!(parent.available_usd_micros, 0);

    assert_eq!(
        profile
            .mark_send(&send_request(&contexts[winner], NOW))
            .expect("mark winner possible send"),
        SendOutcome::Marked
    );
    let actual = usage(60_000, 1_000, 30_000, 5);
    let confirmation = confirm_request(&contexts[winner], "ack-60000", actual, NOW + 1_000);
    let settled = profile.confirm(&confirmation).expect("confirm 60000");
    assert!(matches!(
        settled,
        ConfirmOutcome::Settled(status)
            if status.state == ReservationState::Settled && status.actual == Some(actual)
    ));
    let duplicate = profile
        .confirm(&confirm_request(
            &contexts[winner],
            "ack-60000",
            actual,
            NOW + 2_000,
        ))
        .expect("duplicate confirmation");
    assert!(matches!(
        duplicate,
        ConfirmOutcome::AlreadySettled(status) if status.actual == Some(actual)
    ));
    let source = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source account");
    assert_eq!(source.spent.usd_micros, 60_000);
    assert_eq!(source.reserved.usd_micros, 0);
    assert_eq!(source.available_usd_micros, 40_000);

    profile.reopen_existing();
    let source = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after restart");
    assert_eq!(source.spent.usd_micros, 60_000);
    assert_eq!(source.available_usd_micros, 40_000);
    let parent = profile
        .balance(AccountKind::Grant, "grant-parent")
        .expect("parent after restart");
    assert_eq!(parent.spent.usd_micros, 60_000);
    assert_eq!(parent.available_usd_micros, 40_000);

    let mut over = child_context(
        profile_id,
        "boundary-over",
        "grant-boundary-over",
        "task-boundary",
    );
    over.tariff.max_price = request_envelope(40_001);
    assert!(profile
        .reserve(&reserve_request(&over, NOW + 3_000))
        .is_err());
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        40_000
    );
    let mut exact = child_context(
        profile_id,
        "boundary-exact",
        "grant-boundary-exact",
        "task-boundary",
    );
    exact.tariff.max_price = request_envelope(40_000);
    let status = expect_reserved(
        profile
            .reserve(&reserve_request(&exact, NOW + 3_000))
            .expect("reserve 40000"),
    );
    assert_eq!(status.state, ReservationState::Reserved);
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        0
    );
}

fn shared_binding_context(
    profile_id: &str,
    task_id: &str,
    source_id: &str,
    grant_id: &str,
    operation_key: &str,
    max_usd_micros: u64,
) -> TrustedBudgetContext {
    let big = limit_envelope(1_000_000, 100_000, 100);
    context_with(
        profile_id,
        operation_key,
        task_id,
        source(source_id, big, NOW, Some(NOW + WINDOW_MS)),
        vec![grant(grant_id, 1, big, NOW, Some(NOW + WINDOW_MS))],
        Some(binding(
            "binding-shared",
            1,
            limit_envelope(100_000, 10_000, 100),
            NOW,
            Some(NOW + WINDOW_MS),
        )),
        request_envelope(max_usd_micros),
    )
}

#[test]
fn two_tasks_shared_binding_unknown_restart_and_remaining_40000() {
    let profile_id = "profile-binding-race";
    let mut profile = TestProfile::create(profile_id);
    let receiver = profile.receiver();
    let ctx_a = shared_binding_context(
        profile_id,
        "task-a",
        "source-a",
        "grant-a",
        "task-a-op",
        60_000,
    );
    let ctx_b = shared_binding_context(
        profile_id,
        "task-b",
        "source-b",
        "grant-b",
        "task-b-op",
        60_000,
    );
    let results = race_reserve(&mut profile, &[ctx_a.clone(), ctx_b.clone()], NOW);
    let mut winner = None;
    for (index, result) in results {
        match result {
            Ok(ReserveOutcome::Reserved(_)) => {
                assert!(winner.replace(index).is_none(), "shared binding allows one")
            }
            Err(_) => {}
            Ok(other) => panic!("unexpected reservation outcome: {other:?}"),
        }
    }
    let winner_index = winner.expect("one task reserves on shared binding");
    let winner_ctx = if winner_index == 0 { &ctx_a } else { &ctx_b };
    let loser_ctx = if winner_index == 0 { &ctx_b } else { &ctx_a };
    let binding_balance = profile
        .balance(AccountKind::Binding, "binding-shared")
        .expect("binding account");
    assert_eq!(binding_balance.limit.usd_micros, 100_000);
    assert_eq!(binding_balance.reserved.usd_micros, 60_000);
    assert_eq!(binding_balance.available_usd_micros, 40_000);
    let winner_source = profile
        .balance(AccountKind::Source, &winner_ctx.source.source_id)
        .expect("winner source");
    assert_eq!(winner_source.spent.usd_micros, 0);
    assert_eq!(winner_source.reserved.usd_micros, 60_000);
    assert_eq!(winner_source.available_usd_micros, 940_000);

    assert_eq!(
        profile
            .mark_send(&send_request(winner_ctx, NOW))
            .expect("mark possible send"),
        SendOutcome::Marked
    );
    profile.close();
    profile.reopen_existing();

    let status = profile
        .status(&lookup(winner_ctx))
        .expect("winner status after restart");
    assert_eq!(status.state, ReservationState::PossibleSend);
    let replay = expect_replay(
        profile
            .reserve(&reserve_request(winner_ctx, NOW + 1_000))
            .expect("replay winner key"),
    );
    assert_eq!(replay.state, ReservationState::PossibleSend);
    assert_eq!(receiver.effect_count(), 0);
    let binding_after_replay = profile
        .balance(AccountKind::Binding, "binding-shared")
        .expect("binding after replay");
    assert_eq!(binding_after_replay.reserved.usd_micros, 60_000);
    assert_eq!(binding_after_replay.available_usd_micros, 40_000);

    let mut loser_over = loser_ctx.clone();
    update_scope(&mut loser_over, "task-b-over");
    if let Some(binding) = loser_over.binding.as_mut() {
        binding.binding_version = 2;
    }
    loser_over.tariff.max_price = request_envelope(40_001);
    assert!(profile
        .reserve(&reserve_request(&loser_over, NOW + 1_000))
        .is_err());
    assert_eq!(
        profile
            .balance(AccountKind::Binding, "binding-shared")
            .expect("binding")
            .available_usd_micros,
        40_000
    );

    let mut loser_exact = loser_ctx.clone();
    update_scope(&mut loser_exact, "task-b-exact");
    if let Some(binding) = loser_exact.binding.as_mut() {
        binding.binding_version = 2;
    }
    loser_exact.tariff.max_price = request_envelope(40_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&loser_exact, NOW + 1_000))
            .expect("reserve remaining 40000"),
    );
    let binding_final = profile
        .balance(AccountKind::Binding, "binding-shared")
        .expect("binding final");
    assert_eq!(binding_final.spent.usd_micros, 0);
    assert_eq!(binding_final.reserved.usd_micros, 100_000);
    assert_eq!(binding_final.available_usd_micros, 0);
    let loser_source = profile
        .balance(AccountKind::Source, &loser_exact.source.source_id)
        .expect("loser source");
    assert_eq!(loser_source.reserved.usd_micros, 40_000);
    assert_eq!(loser_source.available_usd_micros, 960_000);
}

#[test]
fn binding_single_request_limit_enforced_before_cumulative() {
    let profile_id = "profile-binding-cap";
    let mut profile = TestProfile::create(profile_id);
    let big = limit_envelope(1_000_000, 100_000, 100);
    let context = context_with(
        profile_id,
        "cap-op-1",
        "task-cap",
        source("source-cap", big, NOW, Some(NOW + WINDOW_MS)),
        vec![grant("grant-cap", 1, big, NOW, Some(NOW + WINDOW_MS))],
        Some(binding(
            "binding-cap",
            1,
            limit_envelope(50_000, 10_000, 100),
            NOW,
            Some(NOW + WINDOW_MS),
        )),
        request_envelope(10_000),
    );
    expect_reserved(
        profile
            .reserve(&reserve_request(&context, NOW))
            .expect("initial reserve"),
    );
    let balance = profile
        .balance(AccountKind::Binding, "binding-cap")
        .expect("binding");
    assert_eq!(balance.limit.usd_micros, 50_000);
    assert_eq!(balance.reserved.usd_micros, 10_000);
    assert_eq!(balance.available_usd_micros, 40_000);

    let mut over_single = context.clone();
    update_scope(&mut over_single, "cap-op-single");
    over_single.tariff.max_price = request_envelope(50_001);
    assert!(profile
        .reserve(&reserve_request(&over_single, NOW + 1))
        .is_err());
    let mut over_cumulative = context.clone();
    update_scope(&mut over_cumulative, "cap-op-cumulative");
    over_cumulative.tariff.max_price = request_envelope(40_001);
    assert!(profile
        .reserve(&reserve_request(&over_cumulative, NOW + 1))
        .is_err());
    let balance = profile
        .balance(AccountKind::Binding, "binding-cap")
        .expect("binding after denials");
    assert_eq!(balance.reserved.usd_micros, 10_000);
    assert_eq!(balance.available_usd_micros, 40_000);
    let source_balance = profile
        .balance(AccountKind::Source, "source-cap")
        .expect("source after denials");
    assert_eq!(source_balance.reserved.usd_micros, 10_000);
    assert_eq!(source_balance.available_usd_micros, 990_000);
    let grant_balance = profile
        .balance(AccountKind::Grant, "grant-cap")
        .expect("grant after denials");
    assert_eq!(grant_balance.reserved.usd_micros, 10_000);
}

#[test]
fn boundary_40000_accepted_and_40001_rejected_from_same_state() {
    let profile_id = "profile-boundary";
    let mut profile = TestProfile::create(profile_id);
    let context = simple_context(profile_id, "main-op");
    reserve_and_send(&mut profile, &context, NOW);
    let settled = profile
        .confirm(&confirm_request(
            &context,
            "ack-main",
            usage(60_000, 1_000, 30_000, 5),
            NOW + 1_000,
        ))
        .expect("confirm main");
    assert!(matches!(settled, ConfirmOutcome::Settled(_)));
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        40_000
    );

    let mut over = simple_context(profile_id, "boundary-over");
    over.tariff.max_price = request_envelope(40_001);
    assert!(profile
        .reserve(&reserve_request(&over, NOW + 2_000))
        .is_err());
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        40_000
    );
    let mut exact = simple_context(profile_id, "boundary-exact");
    exact.tariff.max_price = request_envelope(40_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&exact, NOW + 2_000))
            .expect("reserve 40000"),
    );
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        0
    );
}

#[test]
fn replay_after_restart_and_material_substitution_conflicts() {
    let profile_id = "profile-replay";
    let mut profile = TestProfile::create(profile_id);
    let context = simple_context(profile_id, "replay-op");
    expect_reserved(
        profile
            .reserve(&reserve_request(&context, NOW))
            .expect("reserve"),
    );
    profile.close();
    profile.reopen_existing();

    let replay = expect_replay(
        profile
            .reserve(&reserve_request(&context, NOW + 1_000))
            .expect("replay reserved"),
    );
    assert_eq!(replay.state, ReservationState::Reserved);
    let source = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(source.reserved.usd_micros, 100_000);
    assert_eq!(source.available_usd_micros, 0);
    assert_eq!(
        profile
            .mark_send(&send_request(&context, NOW + 1_000))
            .expect("mark send"),
        SendOutcome::Marked
    );
    profile.reopen_existing();
    let replay_possible = expect_replay(
        profile
            .reserve(&reserve_request(&context, NOW + 2_000))
            .expect("replay possible send"),
    );
    assert_eq!(replay_possible.state, ReservationState::PossibleSend);
    let actual = usage(60_000, 1_000, 30_000, 5);
    let settled = profile
        .confirm(&confirm_request(
            &context,
            "ack-replay",
            actual,
            NOW + 3_000,
        ))
        .expect("confirm");
    assert!(matches!(settled, ConfirmOutcome::Settled(_)));
    let replay_settled = expect_replay(
        profile
            .reserve(&reserve_request(&context, NOW + 4_000))
            .expect("replay settled"),
    );
    assert_eq!(replay_settled.state, ReservationState::Settled);
    assert_eq!(replay_settled.actual, Some(actual));
    let source = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after settle");
    assert_eq!(source.spent.usd_micros, 60_000);
    assert_eq!(source.available_usd_micros, 40_000);

    let mut revoked = context.clone();
    revoked.revoked = true;
    let replay_revoked = expect_replay(
        profile
            .reserve(&reserve_request(&revoked, NOW + 5_000))
            .expect("known status after revocation"),
    );
    assert_eq!(replay_revoked.state, ReservationState::Settled);

    let mut bad_price = context.clone();
    bad_price.tariff.max_price = request_envelope(99_999);
    let mut bad_tariff = context.clone();
    bad_tariff.tariff.tariff_id = "tariff-other".to_owned();
    let mut bad_tariff_version = context.clone();
    bad_tariff_version.tariff.tariff_version = 2;
    let mut bad_target = context.clone();
    bad_target.action.target_digest = hex_digest("other-target");
    let mut bad_authority = context.clone();
    bad_authority.authority_revision = 8;
    bad_authority.action.policy = "policy-deny-v1".to_owned();
    let mut bad_payload = context.clone();
    bad_payload.canonical_payload_sha256 = hex_digest("payload:substituted");
    let mut bad_grant_version = context.clone();
    bad_grant_version.grants[0].grant_version = 2;
    bad_grant_version.action.grant_version = 2;
    let mut bad_executor = context.clone();
    bad_executor.action.actor.executor_version = "2".to_owned();
    let mut bad_chain = context.clone();
    bad_chain.action.chain_sha256[0] ^= 0xff;
    for (label, substituted) in [
        ("max_price", bad_price),
        ("tariff_id", bad_tariff),
        ("tariff_version", bad_tariff_version),
        ("target", bad_target),
        ("authority", bad_authority),
        ("payload", bad_payload),
        ("grant_version", bad_grant_version),
        ("executor", bad_executor),
        ("chain", bad_chain),
    ] {
        let result = profile.reserve(&reserve_request(&substituted, NOW + 6_000));
        assert!(result.is_err(), "substitution of {label} must conflict");
    }
    assert_eq!(
        profile
            .status(&lookup(&context))
            .expect("known status")
            .state,
        ReservationState::Settled
    );
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source after conflicts")
            .spent
            .usd_micros,
        60_000
    );
    let mut new_tariff = context.clone();
    update_scope(&mut new_tariff, "tariff-change-op");
    new_tariff.tariff.tariff_id = "tariff-v2".to_owned();
    new_tariff.tariff.tariff_version = 2;
    new_tariff.tariff.max_price = request_envelope(1_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&new_tariff, NOW + 7_000))
            .expect("new operation with changed tariff"),
    );
    let source_after_tariff = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after new tariff");
    assert_eq!(source_after_tariff.spent.usd_micros, 60_000);
    assert_eq!(source_after_tariff.reserved.usd_micros, 1_000);
    assert_eq!(source_after_tariff.available_usd_micros, 39_000);
}

#[test]
fn parent_direct_spend_ancestor_chain_and_duplicate_account_count_once() {
    let profile_id = "profile-chain";
    let mut profile = TestProfile::create(profile_id);
    let parent_context = context_with(
        profile_id,
        "parent-direct-op",
        "task-parent",
        default_source(),
        vec![default_grant("grant-parent")],
        None,
        request_envelope(60_000),
    );
    reserve_and_send(&mut profile, &parent_context, NOW);
    let parent_settled = profile
        .confirm(&confirm_request(
            &parent_context,
            "ack-parent",
            usage(60_000, 1_000, 30_000, 5),
            NOW + 1_000,
        ))
        .expect("settle parent direct spend");
    assert!(matches!(parent_settled, ConfirmOutcome::Settled(_)));
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        40_000
    );
    assert_eq!(
        profile
            .balance(AccountKind::Grant, "grant-parent")
            .expect("parent")
            .available_usd_micros,
        40_000
    );

    let mut child_over = child_context(profile_id, "child-over", "grant-child", "task-child");
    child_over.tariff.max_price = request_envelope(40_001);
    assert!(profile
        .reserve(&reserve_request(&child_over, NOW + 2_000))
        .is_err());
    assert_eq!(
        profile
            .balance(AccountKind::Grant, "grant-parent")
            .expect("parent")
            .available_usd_micros,
        40_000
    );
    let mut child_exact = child_context(profile_id, "child-exact", "grant-child", "task-child");
    child_exact.tariff.max_price = request_envelope(40_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&child_exact, NOW + 2_000))
            .expect("child exact"),
    );
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        0
    );
    assert_eq!(
        profile
            .balance(AccountKind::Grant, "grant-parent")
            .expect("parent")
            .available_usd_micros,
        0
    );
    assert_eq!(
        profile
            .balance(AccountKind::Grant, "grant-child")
            .expect("child")
            .available_usd_micros,
        60_000
    );

    let duplicate_profile_id = "profile-dup-chain";
    let mut duplicate_profile = TestProfile::create(duplicate_profile_id);
    let duplicate_context = context_with(
        duplicate_profile_id,
        "dup-chain-op",
        "task-dup",
        default_source(),
        vec![
            default_grant("grant-parent"),
            default_grant("grant-parent"),
            default_grant("grant-child-dup"),
        ],
        None,
        request_envelope(60_000),
    );
    expect_reserved(
        duplicate_profile
            .reserve(&reserve_request(&duplicate_context, NOW))
            .expect("duplicate ancestor deduplicated"),
    );
    let source = duplicate_profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(source.reserved.usd_micros, 60_000);
    assert_eq!(source.available_usd_micros, 40_000);
    let parent = duplicate_profile
        .balance(AccountKind::Grant, "grant-parent")
        .expect("parent");
    assert_eq!(parent.reserved.usd_micros, 60_000);
    assert_eq!(parent.available_usd_micros, 40_000);
}

#[test]
fn partial_reserve_denied_leaves_no_partial_reserve_on_other_accounts() {
    let profile_id = "profile-partial";
    let mut profile = TestProfile::create(profile_id);
    let source_limit = limit_envelope(100_000, 10_000, 100);
    let parent_limit = limit_envelope(100_000, 10_000, 100);
    let child_limit = limit_envelope(70_000, 10_000, 100);
    let make_context = |operation_key: &str, max_usd: u64| {
        context_with(
            profile_id,
            operation_key,
            "task-partial",
            source("source-main", source_limit, NOW, Some(NOW + WINDOW_MS)),
            vec![
                grant("grant-parent", 1, parent_limit, NOW, Some(NOW + WINDOW_MS)),
                grant("grant-child", 1, child_limit, NOW, Some(NOW + WINDOW_MS)),
            ],
            None,
            request_envelope(max_usd),
        )
    };
    let first = make_context("partial-first", 40_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&first, NOW))
            .expect("first reserve"),
    );
    let second = make_context("partial-second", 35_000);
    assert!(profile.reserve(&reserve_request(&second, NOW)).is_err());
    assert!(profile.status(&lookup(&second)).is_none());

    let source_balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source");
    assert_eq!(source_balance.reserved.usd_micros, 40_000);
    assert_eq!(source_balance.available_usd_micros, 60_000);
    let parent_balance = profile
        .balance(AccountKind::Grant, "grant-parent")
        .expect("parent");
    assert_eq!(parent_balance.reserved.usd_micros, 40_000);
    assert_eq!(parent_balance.available_usd_micros, 60_000);
    let child_balance = profile
        .balance(AccountKind::Grant, "grant-child")
        .expect("child");
    assert_eq!(child_balance.limit.usd_micros, 70_000);
    assert_eq!(child_balance.reserved.usd_micros, 40_000);
    assert_eq!(child_balance.available_usd_micros, 30_000);
}

#[test]
fn usage_survives_version_new_child_reinit_and_narrowing() {
    let profile_id = "profile-persist";
    let mut profile = TestProfile::create(profile_id);
    let context = context_with(
        profile_id,
        "persist-op-1",
        "task-main",
        default_source(),
        vec![default_grant("grant-parent")],
        None,
        request_envelope(100_000),
    );
    reserve_and_send(&mut profile, &context, NOW);
    assert!(matches!(
        profile
            .confirm(&confirm_request(
                &context,
                "ack-persist",
                usage(60_000, 1_000, 30_000, 5),
                NOW + 1_000,
            ))
            .expect("settle"),
        ConfirmOutcome::Settled(_)
    ));
    profile.ensure_schema().expect("idempotent ensure 1");
    profile.ensure_schema().expect("idempotent ensure 2");
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .spent
            .usd_micros,
        60_000
    );
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .available_usd_micros,
        40_000
    );

    let versioned = context_with(
        profile_id,
        "persist-op-2",
        "task-main",
        default_source(),
        vec![
            grant(
                "grant-parent",
                2,
                default_limit(),
                NOW,
                Some(NOW + WINDOW_MS),
            ),
            default_grant("grant-child-new"),
        ],
        None,
        request_envelope(40_001),
    );
    assert!(profile
        .reserve(&reserve_request(&versioned, NOW + 2_000))
        .is_err());
    let mut exact = versioned.clone();
    update_scope(&mut exact, "persist-op-3");
    exact.tariff.max_price = request_envelope(40_000);
    expect_reserved(
        profile
            .reserve(&reserve_request(&exact, NOW + 2_000))
            .expect("new child under new grant version"),
    );
    let parent = profile
        .balance(AccountKind::Grant, "grant-parent")
        .expect("parent after new child");
    assert_eq!(parent.spent.usd_micros, 60_000);
    assert_eq!(parent.reserved.usd_micros, 40_000);
    assert_eq!(parent.available_usd_micros, 0);
    let source_after_child = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after new child");
    assert_eq!(source_after_child.reserved.usd_micros, 40_000);
    assert_eq!(source_after_child.available_usd_micros, 0);

    let narrow_profile_id = "profile-narrow";
    let mut narrow_profile = TestProfile::create(narrow_profile_id);
    let wide = limit_envelope(200_000, 10_000, 100);
    let base = context_with(
        narrow_profile_id,
        "narrow-base",
        "task-narrow",
        source("source-main", wide, NOW, Some(NOW + WINDOW_MS)),
        vec![grant("grant-main", 1, wide, NOW, Some(NOW + WINDOW_MS))],
        None,
        request_envelope(120_000),
    );
    reserve_and_send(&mut narrow_profile, &base, NOW);
    assert!(matches!(
        narrow_profile
            .confirm(&confirm_request(
                &base,
                "ack-narrow-base",
                usage(60_000, 1_000, 30_000, 5),
                NOW + 1_000,
            ))
            .expect("settle narrow base"),
        ConfirmOutcome::Settled(_)
    ));
    let narrow_limit = limit_envelope(70_000, 10_000, 100);
    let narrow = context_with(
        narrow_profile_id,
        "narrow-op",
        "task-narrow",
        source("source-main", wide, NOW, Some(NOW + WINDOW_MS)),
        vec![
            grant("grant-main", 2, narrow_limit, NOW, Some(NOW + WINDOW_MS)),
            grant(
                "grant-child-narrow",
                1,
                narrow_limit,
                NOW,
                Some(NOW + WINDOW_MS),
            ),
        ],
        None,
        request_envelope(10_001),
    );
    assert!(narrow_profile
        .reserve(&reserve_request(&narrow, NOW + 2_000))
        .is_err());
    let mut narrow_exact = narrow.clone();
    update_scope(&mut narrow_exact, "narrow-op-exact");
    narrow_exact.tariff.max_price = request_envelope(10_000);
    expect_reserved(
        narrow_profile
            .reserve(&reserve_request(&narrow_exact, NOW + 2_000))
            .expect("narrowed account reserve"),
    );
    let narrowed = narrow_profile
        .balance(AccountKind::Grant, "grant-main")
        .expect("narrowed grant");
    assert_eq!(narrowed.limit.usd_micros, 70_000);
    assert_eq!(narrowed.spent.usd_micros, 60_000);
    assert_eq!(narrowed.reserved.usd_micros, 10_000);
    assert_eq!(narrowed.available_usd_micros, 0);

    let widened_limit = limit_envelope(150_000, 10_000, 100);
    let widened = context_with(
        narrow_profile_id,
        "widen-op",
        "task-narrow",
        source("source-main", wide, NOW, Some(NOW + WINDOW_MS)),
        vec![
            grant("grant-main", 3, widened_limit, NOW, Some(NOW + WINDOW_MS)),
            grant(
                "grant-child-wide",
                1,
                widened_limit,
                NOW,
                Some(NOW + WINDOW_MS),
            ),
        ],
        None,
        request_envelope(1_000),
    );
    assert!(narrow_profile
        .reserve(&reserve_request(&widened, NOW + 3_000))
        .is_err());
    let preserved = narrow_profile
        .balance(AccountKind::Grant, "grant-main")
        .expect("preserved narrowed grant");
    assert_eq!(preserved.limit.usd_micros, 70_000);
    assert_eq!(preserved.spent.usd_micros, 60_000);
    assert_eq!(preserved.reserved.usd_micros, 10_000);
}

#[test]
fn profile_metadata_binding_rejects_wrong_profile_everywhere() {
    let profile_id = "profile-budget-main";
    let mut profile = TestProfile::create(profile_id);
    let wrong_context = simple_context("profile-other", "wrong-op");
    assert_eq!(
        profile
            .reserve(&reserve_request(&wrong_context, NOW))
            .expect_err("wrong profile must be rejected"),
        StorageError::ProfileMismatch
    );
    profile.ensure_schema().expect("right profile schema");
    let wrong_ref = BudgetAccountRef {
        kind: AccountKind::Source,
        account_id: "source-main".to_owned(),
    };
    let wrong_balance = profile.tx(|tx| account_balance(tx, "profile-other", &wrong_ref));
    assert_eq!(wrong_balance.unwrap_err(), StorageError::ProfileMismatch);
    let wrong_lookup = lookup(&wrong_context);
    let wrong_status = profile.tx(|tx| reservation_status(tx, &wrong_lookup));
    assert_eq!(wrong_status.unwrap_err(), StorageError::ProfileMismatch);
    assert!(profile
        .balance(AccountKind::Source, "source-main")
        .is_none());

    let right_context = simple_context(profile_id, "right-op");
    expect_reserved(
        profile
            .reserve(&reserve_request(&right_context, NOW))
            .expect("right profile reserve"),
    );
    assert_eq!(
        profile
            .balance(AccountKind::Source, "source-main")
            .expect("source")
            .reserved
            .usd_micros,
        100_000
    );
}
