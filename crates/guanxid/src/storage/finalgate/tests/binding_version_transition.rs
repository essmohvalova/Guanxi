//! Regression and fail-closed tests for `DomainTrustBinding` `v1 -> v2` transitions across
//! `storage::trust` (`#103`), `storage::budgets` (`#105`), and `storage::finalgate` (`#106`).
//!
//! `budgets::reserve_budget` intentionally does not trust plain `TrustedBinding.binding_version`
//! and does not read unverified `domain_trust_bindings` rows without `DestinationTrustHmacKey`
//! and `TrustFreshness`. Because `DomainBindingRecord` and `AdmittedDomainBinding` do not carry a
//! sealed HMAC+freshness-verified proof across subsystem boundaries, `v1 -> v2` renewals that
//! advance `verified_at_ms`, extend `expires_at_ms`, or widen `max_budget` must fail closed until
//! a cross-subsystem proof contract is added (`trust.rs` -> `finalgate.rs` -> `budgets`).

use std::sync::atomic::Ordering;
use std::sync::Arc;

use guanxi_contract::policy::BudgetEnvelope;
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};

use crate::authorization::InMemoryAuditSink;
use crate::storage::atomic::TrustedContext;
use crate::storage::budgets::{
    self, AccountKind, BudgetAccountRef, BudgetUsage, ConfirmOutcome, ConfirmUsageRequest,
    OperationLookup, ReservationState, ReserveBudgetRequest, ReserveOutcome, TrustedActorBinding,
    TrustedAdmittedAction, TrustedBinding, TrustedBudgetContext, TrustedGrant, TrustedSource,
    TrustedTariff,
};
use crate::storage::trust::{
    self, DestinationTrustHmacKey, GrantDomainTrustBindingRequest, IndependentTrustFreshness,
    L4GrantConsent, TrustCommandEnvelope, TrustFreshness, TRUST_METHOD_USE,
};
use crate::storage::{
    OpenMode, OperationKey, ProfileStorage, SqlValue, StorageConfig, StorageError, WriterConfig,
};

use super::{
    assert_denied, budget, owner_ctx, sha_tag, EnvOpts, FinalAdmissionOutcome,
    FinalAdmissionService, FinalDenyCode, RecordingExecutor, StaticHmacResolver, StaticResolver,
    TestEnv, BINDING_ID, HMAC_KEY_BYTE, HOUR_MS, OWNER_USER, T0,
};

fn restart_service(env: &TestEnv, storage: ProfileStorage) -> FinalAdmissionService {
    FinalAdmissionService::new_with_fault_hook(
        storage,
        env.admission_gate.clone(),
        WriterConfig::default(),
        Arc::clone(&env.policy_store),
        Arc::new(InMemoryAuditSink::new(64)),
        Arc::new(StaticHmacResolver {
            seed: Some(HMAC_KEY_BYTE),
        }),
        env.clock.clone(),
        None,
    )
    .expect("restart finalgate service")
}

fn reopen_storage(env: &TestEnv) -> ProfileStorage {
    ProfileStorage::open(
        &StaticResolver {
            path: env._dir.db_path(),
        },
        env.profile_id.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen sqlcipher")
}

fn freshness_for(profile_id: &str, version: u64, row_sequence: u64) -> TrustFreshness {
    TrustFreshness::Independent(
        IndependentTrustFreshness::from_independent_source(
            OWNER_USER,
            profile_id,
            BINDING_ID,
            version,
            row_sequence,
            false,
            None,
        )
        .expect("freshness evidence"),
    )
}

struct V2BindingSpec<'a> {
    op_key: &'a str,
    approval_id: &'a str,
    verified_at_ms: u64,
    expires_at_ms: u64,
    max_budget: BudgetEnvelope,
    now_ms: u64,
}

fn grant_binding_v2(
    storage: &mut ProfileStorage,
    env: &TestEnv,
    spec: V2BindingSpec<'_>,
) -> (u64, u64) {
    let hmac_key = DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).unwrap();
    let owner = owner_ctx(env.profile_id.as_str());
    let trust_ctx = TrustedContext::new(owner.user_id.clone(), env.profile_id.clone(), 1).unwrap();
    let binding = DomainTrustBinding {
        binding_id: BINDING_ID.to_owned(),
        origin: "https://shop.example.com".to_owned(),
        peer_scope: PeerTrustScope::OwnerLocalOnly,
        allowed_classes: vec![DataSensitivityClass::PersonalPii],
        allowed_methods: vec!["GET".to_owned()],
        path_prefixes: vec!["/reports".to_owned()],
        max_budget: Some(spec.max_budget),
        approved_by: "touch_id".to_owned(),
        verified_at_ms: spec.verified_at_ms,
        expires_at_ms: Some(spec.expires_at_ms),
        policy_sha256: Some(env.policy.bundle_sha256.clone()),
        revoked: false,
    };
    let consent = L4GrantConsent::synthetic_for_test(
        &owner.user_id,
        env.profile_id.as_str(),
        2,
        &binding,
        spec.approval_id,
        spec.verified_at_ms,
    )
    .expect("synthetic v2 l4 consent");
    let key = OperationKey::new(spec.op_key).unwrap();
    let outcome = storage
        .with_transaction(|tx| {
            let envelope = TrustCommandEnvelope {
                ctx: &trust_ctx,
                owner: &owner,
                profile_id: &env.profile_id,
                operation_key: &key,
                params_schema_version: 1,
            };
            trust::grant_domain_binding(
                tx,
                &envelope,
                &hmac_key,
                &GrantDomainTrustBindingRequest {
                    expected_version: 1,
                    new_version: 2,
                    binding,
                },
                &consent,
                spec.now_ms,
            )
        })
        .expect("grant domain binding v2");
    assert_eq!(outcome.version, 2);
    assert!(outcome.row_sequence > env.binding_row_seq);
    (outcome.version, outcome.row_sequence)
}

fn confirm_op(
    storage: &mut ProfileStorage,
    profile_id: &str,
    op_key: &str,
    confirmation_id: &str,
    usd_micros: u64,
    now_ms: u64,
) -> ConfirmOutcome {
    storage
        .with_transaction(|tx| {
            budgets::confirm_usage(
                tx,
                &ConfirmUsageRequest {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: profile_id.to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: op_key.to_owned(),
                    confirmation_id: confirmation_id.to_owned(),
                    actual: BudgetUsage {
                        usd_micros,
                        tokens: 10,
                        wall_time_ms: 100,
                        steps: 1,
                    },
                    now_ms,
                },
            )
        })
        .expect("confirm usage")
}

fn read_binding_balance(
    storage: &mut ProfileStorage,
    profile_id: &str,
) -> budgets::BudgetAccountBalance {
    storage
        .with_transaction(|tx| {
            budgets::account_balance(
                tx,
                profile_id,
                &BudgetAccountRef {
                    kind: AccountKind::Binding,
                    account_id: BINDING_ID.to_owned(),
                },
            )
        })
        .expect("read binding balance")
        .expect("binding account exists")
}

fn read_op_state(
    storage: &mut ProfileStorage,
    profile_id: &str,
    op_key: &str,
) -> Option<ReservationState> {
    storage
        .with_transaction(|tx| {
            budgets::reservation_status(
                tx,
                &OperationLookup {
                    owner_id: OWNER_USER.to_owned(),
                    profile_id: profile_id.to_owned(),
                    method: TRUST_METHOD_USE.to_owned(),
                    operation_key: op_key.to_owned(),
                },
            )
        })
        .expect("read reservation status")
        .map(|status| status.state)
}

fn seed_v1_spent_and_lost(env: &mut TestEnv, exec: &RecordingExecutor) -> ProfileStorage {
    let req_settled = env.base_request("op-v1-settled", "GET", "/reports", 3);
    assert!(matches!(
        env.service()
            .admit_and_dispatch(req_settled, env.freshness(), exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    let mut storage = env.shutdown_and_reopen();
    let settled = confirm_op(
        &mut storage,
        env.profile_id.as_str(),
        "op-v1-settled",
        "ack-v1-settled",
        3,
        T0 + 100,
    );
    assert!(matches!(settled, ConfirmOutcome::Settled(_)));

    let service = restart_service(env, storage);
    env.clock.set(T0 + 200);
    exec.lose_response.store(true, Ordering::SeqCst);
    let req_lost = env.base_request("op-v1-lost", "GET", "/reports", 3);
    assert!(matches!(
        service.admit_and_dispatch(req_lost, env.freshness(), exec),
        FinalAdmissionOutcome::UncertainAfterSend { .. }
    ));
    exec.lose_response.store(false, Ordering::SeqCst);
    service.shutdown_drain().expect("shutdown after v1 seed");
    reopen_storage(env)
}

fn direct_budget_context(
    profile_id: &str,
    op_key: &str,
    source: TrustedSource,
    grant: TrustedGrant,
    binding: TrustedBinding,
    max_price: BudgetEnvelope,
) -> TrustedBudgetContext {
    TrustedBudgetContext {
        owner_id: OWNER_USER.to_owned(),
        profile_id: profile_id.to_owned(),
        authority_revision: 1,
        method: TRUST_METHOD_USE.to_owned(),
        operation_key: op_key.to_owned(),
        params_schema_version: 1,
        canonical_payload_sha256: sha_tag(&format!("payload:{op_key}")),
        action: TrustedAdmittedAction {
            grant_id: grant.grant_id.clone(),
            grant_version: grant.grant_version,
            action_id: "act-direct-1".to_owned(),
            action_sha256: sha_tag("act-direct-1"),
            target_digest: sha_tag("target-direct-1"),
            policy: format!("1:{}", sha_tag("policy-direct-1")),
            chain_sha256: [0x42; 32],
            actor: TrustedActorBinding {
                owner_user_id: OWNER_USER.to_owned(),
                profile_id: profile_id.to_owned(),
                task_id: "task-direct".to_owned(),
                session_id: "sess-direct".to_owned(),
                executor_id: "exec-direct".to_owned(),
                executor_version: "1.0.0".to_owned(),
                artifact_sha256: sha_tag("artifact-direct"),
            },
        },
        source,
        grants: vec![grant],
        binding: Some(binding),
        tariff: TrustedTariff {
            tariff_id: "tariff-direct".to_owned(),
            tariff_version: 1,
            max_price,
        },
        revoked: false,
    }
}

fn assert_err_contains<T: std::fmt::Debug>(
    result: Result<T, StorageError>,
    expected: &str,
    label: &str,
) {
    match result {
        Ok(value) => panic!("{label}: expected error containing {expected:?}, got Ok({value:?})"),
        Err(err) => assert!(
            err.to_string().contains(expected),
            "{label}: expected {expected:?}, got {err}"
        ),
    }
}

#[test]
fn v1_to_v2_narrowing_same_verified_at_preserves_spent_and_unknown_hold() {
    let mut env = TestEnv::new("v2-narrow", EnvOpts::default());
    let exec = RecordingExecutor::new();
    let mut storage = seed_v1_spent_and_lost(&mut env, &exec);
    assert_eq!(exec.count(), 2);

    let (v2, seq2) = grant_binding_v2(
        &mut storage,
        &env,
        V2BindingSpec {
            op_key: "grant-binding-op-2",
            approval_id: "l4-appr-2",
            verified_at_ms: T0,
            expires_at_ms: T0 + 30 * 60_000,
            max_budget: budget(8, 80, 30_000, 8),
            now_ms: T0 + 1_000,
        },
    );

    let service = restart_service(&env, storage);
    env.clock.set(T0 + 1_000);

    // Fresh v2 anchor ensures `authorize_binding_record` reaches the version check
    // (`domain trust binding version conflict` -> `PreflightMismatch`).
    let mut stale_v1 = env.base_request("op-stale-v1", "GET", "/reports", 1);
    stale_v1.expected_binding_version = 1;
    assert_denied(
        service.admit_and_dispatch(
            stale_v1,
            freshness_for(env.profile_id.as_str(), v2, seq2),
            &exec,
        ),
        FinalDenyCode::PreflightMismatch,
    );

    let mut replay_lost_v2 = env.base_request("op-v1-lost", "GET", "/reports", 3);
    replay_lost_v2.expected_binding_version = v2;
    assert_denied(
        service.admit_and_dispatch(
            replay_lost_v2,
            freshness_for(env.profile_id.as_str(), v2, seq2),
            &exec,
        ),
        FinalDenyCode::IdempotencyConflict,
    );

    let mut over_v2 = env.base_request("op-v2-over", "GET", "/reports", 3);
    over_v2.expected_binding_version = v2;
    assert_denied(
        service.admit_and_dispatch(
            over_v2,
            freshness_for(env.profile_id.as_str(), v2, seq2),
            &exec,
        ),
        FinalDenyCode::BudgetExceeded,
    );
    assert_eq!(exec.count(), 2);

    let mut fit_v2 = env.base_request("op-v2-fit", "GET", "/reports", 2);
    fit_v2.expected_binding_version = v2;
    assert!(matches!(
        service.admit_and_dispatch(
            fit_v2,
            freshness_for(env.profile_id.as_str(), v2, seq2),
            &exec,
        ),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    assert_eq!(exec.count(), 3);

    service.shutdown_drain().expect("shutdown after v2 fit");
    let mut storage = reopen_storage(&env);

    let bal = read_binding_balance(&mut storage, env.profile_id.as_str());
    assert_eq!(bal.limit.usd_micros, 8);
    assert_eq!(bal.spent.usd_micros, 3);
    assert_eq!(bal.reserved.usd_micros, 5);
    assert_eq!(bal.available_usd_micros, 0);
    assert_eq!(bal.wall_deadline_ms, T0 + 30_000);
    assert!(!bal.locked);
    assert_eq!(
        read_op_state(&mut storage, env.profile_id.as_str(), "op-v1-lost"),
        Some(ReservationState::PossibleSend)
    );

    let late_ack = confirm_op(
        &mut storage,
        env.profile_id.as_str(),
        "op-v1-lost",
        "ack-v1-lost",
        3,
        T0 + 2_000,
    );
    assert!(matches!(late_ack, ConfirmOutcome::Settled(_)));
    let dup_ack = confirm_op(
        &mut storage,
        env.profile_id.as_str(),
        "op-v1-lost",
        "ack-v1-lost",
        3,
        T0 + 2_100,
    );
    assert!(matches!(dup_ack, ConfirmOutcome::AlreadySettled(_)));

    let after_ack = read_binding_balance(&mut storage, env.profile_id.as_str());
    assert_eq!(after_ack.limit.usd_micros, 8);
    assert_eq!(after_ack.spent.usd_micros, 6);
    assert_eq!(after_ack.reserved.usd_micros, 2);
    assert_eq!(after_ack.available_usd_micros, 0);
}

#[test]
fn v1_to_v2_new_verified_at_or_widened_limit_or_extended_expiry_fail_closed() {
    let cases = [
        (
            "new-verified-at-renewal",
            T0 + 5_000,
            T0 + 2 * HOUR_MS,
            budget(20, 200, 120_000, 20),
            T0 + 5_000,
        ),
        (
            "extended-expiry-only",
            T0,
            T0 + 2 * HOUR_MS,
            budget(10, 100, 60_000, 10),
            T0 + 1_000,
        ),
        (
            "widened-budget-only",
            T0,
            T0 + HOUR_MS,
            budget(20, 200, 60_000, 10),
            T0 + 1_000,
        ),
        (
            "new-verified-at-narrowed",
            T0 + 5_000,
            T0 + 30 * 60_000,
            budget(8, 80, 30_000, 8),
            T0 + 5_000,
        ),
    ];

    for (label, verified_at_ms, expires_at_ms, max_budget, now_ms) in cases {
        let mut env = TestEnv::new(&format!("v2-fc-{label}"), EnvOpts::default());
        let exec = RecordingExecutor::new();
        let mut storage = seed_v1_spent_and_lost(&mut env, &exec);

        let (v2, seq2) = grant_binding_v2(
            &mut storage,
            &env,
            V2BindingSpec {
                op_key: "grant-binding-op-2",
                approval_id: "l4-appr-2",
                verified_at_ms,
                expires_at_ms,
                max_budget,
                now_ms,
            },
        );

        let mut req_v2 = env.base_request("op-v2-attempt", "GET", "/reports", 2);
        req_v2.expected_binding_version = v2;
        req_v2.deadline_ms = now_ms + 30_000;

        // Confirm trust::verify_domain_binding_record genuinely accepts the L4 v2 binding:
        // the fail-closed refusal happens strictly inside budgets::ledger::ensure_account.
        let hmac_key = DestinationTrustHmacKey::from_raw_bytes([HMAC_KEY_BYTE; 32]).unwrap();
        let validated = super::super::validate_request_facts(&req_v2, now_ms).unwrap();
        storage
            .with_transaction(|tx| {
                let trust_ctx = TrustedContext::new(
                    req_v2.channel.owner.user_id.clone(),
                    req_v2.channel.profile_id.clone(),
                    req_v2.authority_revision,
                )
                .unwrap();
                let access = trust::TrustAccessContext {
                    ctx: &trust_ctx,
                    owner: &req_v2.channel.owner,
                    profile_id: &req_v2.channel.profile_id,
                };
                let used = budgets::binding_usage_excluding_self(
                    tx,
                    &OperationLookup {
                        owner_id: OWNER_USER.to_owned(),
                        profile_id: env.profile_id.as_str().to_owned(),
                        method: TRUST_METHOD_USE.to_owned(),
                        operation_key: "op-v2-attempt".to_owned(),
                    },
                    BINDING_ID,
                )?;
                let cumulative_spent = super::super::usage_to_envelope(used).unwrap();
                let rec = trust::verify_domain_binding_record(
                    tx,
                    &access,
                    &hmac_key,
                    &trust::DestinationTrustAccessRequest {
                        binding_id: BINDING_ID.to_owned(),
                        expected_version: v2,
                        dispatch: validated.dispatch.clone(),
                        effective_taint: validated.effective_taint,
                        cumulative_spent,
                        active_policy_sha256: env.policy.bundle_sha256.clone(),
                        now_ms,
                    },
                    freshness_for(env.profile_id.as_str(), v2, seq2),
                )?;
                assert_eq!(rec.binding.verified_at_ms, verified_at_ms);
                assert_eq!(rec.binding.expires_at_ms, Some(expires_at_ms));
                assert_eq!(rec.binding.max_budget, Some(max_budget));
                Ok(())
            })
            .unwrap_or_else(|err| panic!("{label}: trust v2 verification must succeed: {err}"));

        let service = restart_service(&env, storage);
        env.clock.set(now_ms);
        assert_denied(
            service.admit_and_dispatch(
                req_v2,
                freshness_for(env.profile_id.as_str(), v2, seq2),
                &exec,
            ),
            FinalDenyCode::StorageError,
        );
        assert_eq!(exec.count(), 2, "{label}: zero new executor releases");

        service
            .shutdown_drain()
            .expect("shutdown after fail-closed denial");
        let mut storage = reopen_storage(&env);

        assert_eq!(
            read_op_state(&mut storage, env.profile_id.as_str(), "op-v2-attempt"),
            None,
            "{label}: failed v2 attempt must roll back reservation"
        );
        let bal = read_binding_balance(&mut storage, env.profile_id.as_str());
        assert_eq!(bal.limit.usd_micros, 10, "{label}: limit preserved");
        assert_eq!(bal.spent.usd_micros, 3, "{label}: spent preserved");
        assert_eq!(
            bal.reserved.usd_micros, 3,
            "{label}: unknown hold preserved"
        );
        assert_eq!(bal.available_usd_micros, 4, "{label}: available preserved");
        assert_eq!(
            bal.wall_deadline_ms,
            T0 + 60_000,
            "{label}: v1 deadline preserved"
        );
        assert!(!bal.locked, "{label}: account stays unlocked");

        let late_ack = confirm_op(
            &mut storage,
            env.profile_id.as_str(),
            "op-v1-lost",
            "ack-v1-lost",
            3,
            now_ms + 500,
        );
        assert!(matches!(late_ack, ConfirmOutcome::Settled(_)));
        let settled_bal = read_binding_balance(&mut storage, env.profile_id.as_str());
        assert_eq!(settled_bal.spent.usd_micros, 6, "{label}: spent after ack");
        assert_eq!(settled_bal.reserved.usd_micros, 0, "{label}: hold cleared");
        assert_eq!(settled_bal.available_usd_micros, 4, "{label}: avail intact");
    }
}

#[test]
fn v1_to_v2_blocks_tampered_row_hmac_stale_freshness_and_locked_account() {
    // 1. Direct SQLite tamper bumping version/window/limit without HMAC key is rejected.
    let mut env = TestEnv::new("v2-tamper", EnvOpts::default());
    let exec = RecordingExecutor::new();
    let req_v1 = env.base_request("op-v1-spend", "GET", "/reports", 3);
    assert!(matches!(
        env.service()
            .admit_and_dispatch(req_v1, env.freshness(), &exec),
        FinalAdmissionOutcome::Delivered { .. }
    ));
    let mut storage = env.shutdown_and_reopen();
    confirm_op(
        &mut storage,
        env.profile_id.as_str(),
        "op-v1-spend",
        "ack-v1",
        3,
        T0 + 100,
    );
    storage
        .with_transaction(|tx| {
            tx.execute(
                "UPDATE domain_trust_bindings \
                 SET version = 2, row_sequence = 2, verified_at_ms = ?1, \
                     expires_at_ms = ?2, max_budget_usd_micros = 999 \
                 WHERE binding_id = ?3;",
                &[
                    SqlValue::Integer((T0 + 5_000) as i64),
                    SqlValue::Integer((T0 + 2 * HOUR_MS) as i64),
                    SqlValue::Text(BINDING_ID.to_owned()),
                ],
            )?;
            Ok(())
        })
        .expect("tamper domain_trust_bindings row");

    let service = restart_service(&env, storage);
    env.clock.set(T0 + 5_000);
    let mut forged = env.base_request("op-v2-forged", "GET", "/reports", 5);
    forged.expected_binding_version = 2;
    forged.deadline_ms = T0 + 35_000;
    assert_denied(
        service.admit_and_dispatch(forged, freshness_for(env.profile_id.as_str(), 2, 2), &exec),
        FinalDenyCode::HmacOrBindingInvalid,
    );
    assert_eq!(exec.count(), 1);
    service.shutdown_drain().expect("shutdown tamper env");
    let mut storage = reopen_storage(&env);
    let bal = read_binding_balance(&mut storage, env.profile_id.as_str());
    assert_eq!(bal.limit.usd_micros, 10);
    assert_eq!(bal.spent.usd_micros, 3);
    assert_eq!(bal.reserved.usd_micros, 0);

    // 2. Real L4 v2 with stale v1 freshness anchor is rejected.
    let mut env2 = TestEnv::new("v2-stale-fresh", EnvOpts::default());
    let mut storage2 = env2.shutdown_and_reopen();
    let (v2, _seq2) = grant_binding_v2(
        &mut storage2,
        &env2,
        V2BindingSpec {
            op_key: "grant-binding-op-2",
            approval_id: "l4-appr-2",
            verified_at_ms: T0,
            expires_at_ms: T0 + 30 * 60_000,
            max_budget: budget(8, 80, 30_000, 8),
            now_ms: T0 + 1_000,
        },
    );
    let service2 = restart_service(&env2, storage2);
    env2.clock.set(T0 + 1_000);
    let mut stale_req = env2.base_request("op-v2-stale-fresh", "GET", "/reports", 1);
    stale_req.expected_binding_version = v2;
    assert_denied(
        service2.admit_and_dispatch(stale_req, env2.freshness(), &exec),
        FinalDenyCode::HmacOrBindingInvalid,
    );
    assert_eq!(exec.count(), 1);
    service2.shutdown_drain().expect("shutdown stale fresh env");

    // 3. Locked (disputed) account cannot be unlocked by either same-start or new-start L4 v2.
    let lock_cases = [
        (
            "narrow-same-start",
            T0,
            T0 + 30 * 60_000,
            budget(8, 80, 30_000, 8),
            T0 + 1_000,
        ),
        (
            "renew-new-start",
            T0 + 5_000,
            T0 + 2 * HOUR_MS,
            budget(20, 200, 120_000, 20),
            T0 + 5_000,
        ),
    ];
    for (label, verified_at_ms, expires_at_ms, max_budget, now_ms) in lock_cases {
        let mut env3 = TestEnv::new(&format!("v2-lock-{label}"), EnvOpts::default());
        let exec3 = RecordingExecutor::new();
        let req_over = env3.base_request("op-v1-overrun", "GET", "/reports", 4);
        assert!(matches!(
            env3.service()
                .admit_and_dispatch(req_over, env3.freshness(), &exec3),
            FinalAdmissionOutcome::Delivered { .. }
        ));
        let mut storage3 = env3.shutdown_and_reopen();
        let disputed = confirm_op(
            &mut storage3,
            env3.profile_id.as_str(),
            "op-v1-overrun",
            "ack-overrun",
            5,
            T0 + 100,
        );
        assert!(matches!(disputed, ConfirmOutcome::Disputed(_)));
        let (lock_v2, lock_seq2) = grant_binding_v2(
            &mut storage3,
            &env3,
            V2BindingSpec {
                op_key: "grant-binding-op-2",
                approval_id: "l4-appr-lock-2",
                verified_at_ms,
                expires_at_ms,
                max_budget,
                now_ms,
            },
        );
        let service3 = restart_service(&env3, storage3);
        env3.clock.set(now_ms);
        let mut after_lock = env3.base_request("op-v2-after-lock", "GET", "/reports", 1);
        after_lock.expected_binding_version = lock_v2;
        after_lock.deadline_ms = now_ms + 30_000;
        assert_denied(
            service3.admit_and_dispatch(
                after_lock,
                freshness_for(env3.profile_id.as_str(), lock_v2, lock_seq2),
                &exec3,
            ),
            FinalDenyCode::AccountLocked,
        );
        assert_eq!(exec3.count(), 1, "{label}: locked account blocks release");
        service3.shutdown_drain().expect("shutdown lock env");
        let mut storage3 = reopen_storage(&env3);
        let bal3 = read_binding_balance(&mut storage3, env3.profile_id.as_str());
        assert!(bal3.locked, "{label}: lock remains persisted");
        assert_eq!(bal3.spent.usd_micros, 5, "{label}: overrun spend preserved");
        assert_eq!(bal3.available_usd_micros, 0, "{label}: zero available");
    }
}

#[test]
fn v1_to_v2_direct_reserve_rejects_client_bump_and_keeps_grant_source_immutable() {
    let mut env = TestEnv::new("v2-direct-guard", EnvOpts::default());
    let profile_id = env.profile_id.as_str().to_owned();
    let mut storage = env.shutdown_and_reopen();

    let base_source = TrustedSource {
        source_id: "src-direct".to_owned(),
        limit: budget(500, 5_000, 180_000, 500),
        started_at_ms: T0,
        expires_at_ms: Some(T0 + 180_000),
    };
    let base_grant = TrustedGrant {
        grant_id: "grant-direct".to_owned(),
        grant_version: 1,
        limit: budget(100, 1_000, 60_000, 100),
        started_at_ms: T0,
        expires_at_ms: Some(T0 + 60_000),
    };
    let base_binding = TrustedBinding {
        binding_id: BINDING_ID.to_owned(),
        binding_version: 1,
        limit: budget(10, 100, 60_000, 10),
        verified_at_ms: T0,
        expires_at_ms: Some(T0 + 60_000),
        revoked: false,
    };

    storage
        .with_transaction(|tx| {
            budgets::ensure_budget_schema(tx, &profile_id)?;
            let ctx = direct_budget_context(
                &profile_id,
                "op-direct-1",
                base_source.clone(),
                base_grant.clone(),
                base_binding.clone(),
                budget(3, 10, 1_000, 1),
            );
            assert!(matches!(
                budgets::reserve_budget(
                    tx,
                    &ReserveBudgetRequest {
                        context: ctx.clone(),
                        now_ms: T0,
                    },
                )?,
                ReserveOutcome::Reserved(_)
            ));
            assert_eq!(
                budgets::mark_possible_send(
                    tx,
                    &budgets::MarkPossibleSendRequest {
                        context: ctx,
                        now_ms: T0,
                    },
                )?,
                budgets::SendOutcome::Marked
            );
            Ok(())
        })
        .expect("seed direct reservation");
    let settled = confirm_op(
        &mut storage,
        &profile_id,
        "op-direct-1",
        "ack-direct-1",
        3,
        T0 + 100,
    );
    assert!(matches!(settled, ConfirmOutcome::Settled(_)));

    let mut b_widened = base_binding.clone();
    b_widened.binding_version = 2;
    b_widened.limit.max_usd_micros = 20;
    let mut b_extended = base_binding.clone();
    b_extended.binding_version = 2;
    b_extended.expires_at_ms = Some(T0 + 120_000);
    let mut b_no_expiry = base_binding.clone();
    b_no_expiry.binding_version = 2;
    b_no_expiry.expires_at_ms = None;
    let mut b_new_start = base_binding.clone();
    b_new_start.binding_version = 2;
    b_new_start.verified_at_ms = T0 + 5_000;

    let mut s_widened = base_source.clone();
    s_widened.limit.max_usd_micros = 600;
    let mut s_extended = base_source.clone();
    s_extended.expires_at_ms = Some(T0 + 240_000);
    let mut s_new_start = base_source.clone();
    s_new_start.started_at_ms = T0 + 5_000;
    let mut g_for_s_new_start = base_grant.clone();
    g_for_s_new_start.started_at_ms = T0 + 5_000;

    let mut g_widened = base_grant.clone();
    g_widened.grant_version = 2;
    g_widened.limit.max_usd_micros = 200;
    let mut g_extended = base_grant.clone();
    g_extended.grant_version = 2;
    g_extended.expires_at_ms = Some(T0 + 120_000);
    let mut g_new_start = base_grant.clone();
    g_new_start.grant_version = 2;
    g_new_start.started_at_ms = T0 + 5_000;

    let mut b_same_v2 = base_binding.clone();
    b_same_v2.binding_version = 2;

    let rejections = [
        (
            "binding_widen",
            base_source.clone(),
            base_grant.clone(),
            b_widened,
            "account limit widening is not allowed",
        ),
        (
            "binding_extend_expiry",
            base_source.clone(),
            base_grant.clone(),
            b_extended,
            "cannot extend fixed account expiry",
        ),
        (
            "binding_remove_expiry",
            base_source.clone(),
            base_grant.clone(),
            b_no_expiry,
            "cannot remove fixed account expiry",
        ),
        (
            "binding_new_start",
            base_source.clone(),
            base_grant.clone(),
            b_new_start,
            "fixed account start mismatch",
        ),
        (
            "source_widen",
            s_widened,
            base_grant.clone(),
            b_same_v2.clone(),
            "account limit widening is not allowed",
        ),
        (
            "source_extend_expiry",
            s_extended,
            base_grant.clone(),
            b_same_v2.clone(),
            "cannot extend fixed account expiry",
        ),
        (
            "source_new_start",
            s_new_start,
            g_for_s_new_start,
            b_same_v2.clone(),
            "fixed account start mismatch",
        ),
        (
            "grant_widen",
            base_source.clone(),
            g_widened,
            b_same_v2.clone(),
            "account limit widening is not allowed",
        ),
        (
            "grant_extend_expiry",
            base_source.clone(),
            g_extended,
            b_same_v2.clone(),
            "cannot extend fixed account expiry",
        ),
        (
            "grant_new_start",
            base_source.clone(),
            g_new_start,
            b_same_v2.clone(),
            "fixed account start mismatch",
        ),
    ];

    for (label, source, grant, binding, expected_err) in rejections {
        let op_key = format!("op-bad-{label}");
        let res = storage.with_transaction(|tx| {
            let ctx = direct_budget_context(
                &profile_id,
                &op_key,
                source,
                grant,
                binding,
                budget(1, 10, 1_000, 1),
            );
            budgets::reserve_budget(
                tx,
                &ReserveBudgetRequest {
                    context: ctx,
                    now_ms: T0 + 5_000,
                },
            )
        });
        assert_err_contains(res, expected_err, label);
        assert_eq!(read_op_state(&mut storage, &profile_id, &op_key), None);
    }

    // Same window & limit on binding v2 still preserves prior spent = 3.
    let over_res = storage.with_transaction(|tx| {
        let ctx = direct_budget_context(
            &profile_id,
            "op-v2-over-direct",
            base_source.clone(),
            base_grant.clone(),
            b_same_v2.clone(),
            budget(8, 10, 1_000, 1),
        );
        budgets::reserve_budget(
            tx,
            &ReserveBudgetRequest {
                context: ctx,
                now_ms: T0 + 5_000,
            },
        )
    });
    assert_err_contains(
        over_res,
        "cumulative budget limit exceeded",
        "v2_same_limit_enforces_prior_spent",
    );

    let fit_res = storage
        .with_transaction(|tx| {
            let ctx = direct_budget_context(
                &profile_id,
                "op-v2-fit-direct",
                base_source,
                base_grant,
                b_same_v2,
                budget(7, 10, 1_000, 1),
            );
            budgets::reserve_budget(
                tx,
                &ReserveBudgetRequest {
                    context: ctx,
                    now_ms: T0 + 5_000,
                },
            )
        })
        .expect("v2 same window fits remaining 7");
    assert!(matches!(fit_res, ReserveOutcome::Reserved(_)));

    let (src_bal, grant_bal, bind_bal) = storage
        .with_transaction(|tx| {
            let s = budgets::account_balance(
                tx,
                &profile_id,
                &BudgetAccountRef {
                    kind: AccountKind::Source,
                    account_id: "src-direct".to_owned(),
                },
            )?
            .unwrap();
            let g = budgets::account_balance(
                tx,
                &profile_id,
                &BudgetAccountRef {
                    kind: AccountKind::Grant,
                    account_id: "grant-direct".to_owned(),
                },
            )?
            .unwrap();
            let b = budgets::account_balance(
                tx,
                &profile_id,
                &BudgetAccountRef {
                    kind: AccountKind::Binding,
                    account_id: BINDING_ID.to_owned(),
                },
            )?
            .unwrap();
            Ok((s, g, b))
        })
        .expect("read all account balances");
    assert_eq!(src_bal.limit.usd_micros, 500);
    assert_eq!(src_bal.spent.usd_micros, 3);
    assert_eq!(src_bal.reserved.usd_micros, 7);
    assert_eq!(grant_bal.limit.usd_micros, 100);
    assert_eq!(grant_bal.spent.usd_micros, 3);
    assert_eq!(grant_bal.reserved.usd_micros, 7);
    assert_eq!(bind_bal.limit.usd_micros, 10);
    assert_eq!(bind_bal.spent.usd_micros, 3);
    assert_eq!(bind_bal.reserved.usd_micros, 7);
    assert_eq!(bind_bal.available_usd_micros, 0);
}
