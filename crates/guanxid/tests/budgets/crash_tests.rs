//! Process-crash tests for budget reservations and settlement (`#105` stage 1).
//!
//! These tests spawn this test binary as a child process and kill it while an SQLCipher
//! transaction is open. No `sleep()` is used; pipe readiness synchronization has a timeout.

use guanxid::storage::budgets::{AccountKind, ConfirmOutcome, ReservationState};

use super::support::*;

#[test]
fn crash_before_reservation_commit_leaves_no_reservation_or_effect() {
    let profile_id = "profile-crash-reserve";
    let mut profile = TestProfile::create(profile_id);
    profile.ensure_schema().expect("schema before crash");
    let receiver = profile.receiver();
    let path = profile.path().to_path_buf();
    profile.close();

    let crashed_operation = "crash-reserve-op";
    run_crash_helper(
        "abort_before_commit",
        &path,
        receiver.path(),
        profile_id,
        crashed_operation,
        "RESERVE_TX_READY",
    );

    profile.reopen_existing();
    let crashed_context = simple_context(profile_id, crashed_operation);
    assert!(profile.status(&lookup(&crashed_context)).is_none());
    assert_eq!(receiver.effect_count(), 0);

    let fresh_context = simple_context(profile_id, "after-crash-reserve");
    expect_reserved(
        profile
            .reserve(&reserve_request(&fresh_context, NOW))
            .expect("fresh reserve after crash"),
    );
    let balance = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after crash");
    assert_eq!(balance.spent.usd_micros, 0);
    assert_eq!(balance.reserved.usd_micros, 100_000);
    assert_eq!(balance.available_usd_micros, 0);
    assert_eq!(receiver.effect_count(), 0);
}

#[test]
fn crash_after_confirmed_effect_before_settlement_commit_reconciles_once() {
    let profile_id = "profile-crash-settle";
    let mut profile = TestProfile::create(profile_id);
    let receiver = profile.receiver();
    let operation_key = "crash-settle-op";
    let context = simple_context(profile_id, operation_key);
    reserve_and_send(&mut profile, &context, NOW);
    let path = profile.path().to_path_buf();
    profile.close();

    run_crash_helper(
        "abort_settlement_before_commit",
        &path,
        receiver.path(),
        profile_id,
        operation_key,
        "SETTLE_TX_READY",
    );
    assert_eq!(receiver.effect_count(), 1);
    assert_eq!(receiver.amount_for(operation_key), Some(60_000));

    profile.reopen_existing();
    let status = profile
        .status(&lookup(&context))
        .expect("status after settle crash");
    assert_eq!(status.state, ReservationState::PossibleSend);
    assert_eq!(status.actual, None);
    let held = profile
        .balance(AccountKind::Source, "source-main")
        .expect("held source after crash");
    assert_eq!(held.spent.usd_micros, 0);
    assert_eq!(held.reserved.usd_micros, 100_000);
    assert_eq!(held.available_usd_micros, 0);

    let actual = usage(60_000, 1_000, 30_000, 5);
    let reconciled = profile
        .confirm(&confirm_request(
            &context,
            "ack-reconcile-1",
            actual,
            NOW + 2_000,
        ))
        .expect("reconcile after restart");
    assert!(matches!(
        reconciled,
        ConfirmOutcome::Settled(status)
            if status.state == ReservationState::Settled && status.actual == Some(actual)
    ));
    let settled = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after reconciliation");
    assert_eq!(settled.spent.usd_micros, 60_000);
    assert_eq!(settled.reserved.usd_micros, 0);
    assert_eq!(settled.available_usd_micros, 40_000);
    assert_eq!(receiver.effect_count(), 1);
    assert_eq!(receiver.amount_for(operation_key), Some(60_000));

    let duplicate = profile
        .confirm(&confirm_request(
            &context,
            "ack-reconcile-1",
            actual,
            NOW + 3_000,
        ))
        .expect("duplicate reconciliation");
    assert!(matches!(duplicate, ConfirmOutcome::AlreadySettled(_)));
    profile.reopen_existing();
    let restarted = profile
        .balance(AccountKind::Source, "source-main")
        .expect("source after restart");
    assert_eq!(restarted.spent.usd_micros, 60_000);
    assert_eq!(restarted.reserved.usd_micros, 0);
    assert_eq!(restarted.available_usd_micros, 40_000);
    assert_eq!(receiver.effect_count(), 1);
    assert_eq!(receiver.amount_for(operation_key), Some(60_000));
}
