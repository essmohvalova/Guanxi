use super::*;
use crate::storage::{ProfileResolver, ResolvedProfile, StorageConfig, StorageKey};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

pub(super) struct TestProfileDir(pub(super) PathBuf);

impl TestProfileDir {
    pub(super) fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!("gx-rpc-unit-{tag}-{pid}-{nanos}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create private test profile dir");
        Self(dir)
    }
}

impl Drop for TestProfileDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StaticResolver {
    path: PathBuf,
    key: [u8; 32],
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes(self.key)?,
        })
    }
}

#[test]
fn cedar_fault_probe_triggers_real_integer_overflow_suppressing_allow() {
    let t0 = current_unix_u64_ms().expect("unix ms");
    let probe = CedarFaultProbe::build(t0).expect("build real cedar fault probe");
    let report = probe.evaluate();
    assert_eq!(report.error_class, "integer_overflow");
    assert!(report.raw_allow_suppressed);
}

#[test]
fn exec_submit_and_mark_blocks_stale_epoch_closed_and_protected_before_idempotency_lookup() {
    let dir = TestProfileDir::new("epoch-oracle");
    let db_path = dir.0.join("profile.db");
    let profile_id = ProfileId::new("local-test-unit01").expect("profile id");
    let owner_id = "testsubject1";
    let resolver = StaticResolver {
        path: db_path,
        key: [0x33u8; 32],
    };
    let mut storage = ProfileStorage::open(
        &resolver,
        profile_id.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("open unit SQLCipher");
    let fixture_t0_ms = current_unix_u64_ms().expect("unix ms");
    let (policy_store, local_policy, policy_binding) =
        build_protected_policy(fixture_t0_ms, None).expect("policy");
    let (prepared_build, recovery_authority) = build_prepared_restore_build(
        &profile_id,
        fixture_t0_ms,
        storage.build_info().schema_version,
        false,
    )
    .expect("build");
    migrate_atomic(&mut storage, AtomicLimits::default()).expect("migrate atomic");
    let channel = build_channel(owner_id, &profile_id);
    let restore_channel = RestoreChannel::new(profile_id.clone(), owner_id).expect("restore");
    let trust_ctx = TrustedContext::new(owner_id, profile_id.clone(), 1).expect("ctx");
    let hmac_key = DestinationTrustHmacKey::from_raw_bytes([0x55u8; 32]).expect("hmac");
    let grant_op_key = OperationKey::new(PROTECTED_GRANT_OP_KEY).expect("op key");
    let binding = build_fixed_binding(fixture_t0_ms, &policy_binding.bundle_sha256);
    let proof =
        LocalTestConsentProof::issue(owner_id, profile_id.as_str(), PROTECTED_BINDING_ID, 1)
            .expect("proof");
    let consent = L4GrantConsent::for_local_test_profile(
        &proof,
        &binding,
        PROTECTED_APPROVAL_ID,
        fixture_t0_ms,
    )
    .expect("consent");
    let root_grant_req = RootGrantRequest {
        grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
        binding: channel.actor.clone(),
        max_trust: TrustLevel::L3,
        allowed_paths: Vec::new(),
        budget: root_grant_budget(),
        expires_at_ms: Some(fixture_t0_ms.saturating_add(DAY_MS)),
        constraints: GrantConstraints {
            allowed_actions: vec![ActionClass::ExternalWrite],
            allowed_egress: vec![EgressZone::AllowlistedExternal],
            inherited_taint: TaintLevel::CleanUserIntent,
            owner_local_only: true,
            allow_sensitive_transfer: false,
            can_delegate: false,
        },
    };
    let grant_authorizer = Arc::clone(&local_policy.authorizer);
    storage
        .with_transaction(|tx| {
            write_protected_meta(
                tx,
                owner_id,
                &profile_id,
                fixture_t0_ms,
                &policy_binding.bundle_sha256,
            )?;
            trust::migrate_domain_trust_bindings(tx)?;
            grants::ensure_grant_schema(tx)?;
            budgets::ensure_budget_schema(tx, profile_id.as_str())?;
            dispatch::migrate_dispatch_tx(tx)?;
            for method in [
                TRUST_METHOD_GRANT,
                TRUST_METHOD_REVOKE,
                TRUST_METHOD_LIST,
                TRUST_METHOD_USE,
                GRANT_METHOD_REVOKE,
                ATOMIC_METHOD_CREATE,
                ATOMIC_METHOD_APPEND_JOURNAL,
                ATOMIC_METHOD_GET_HANDOFF,
            ] {
                set_authority_tx(tx, owner_id, &profile_id, method, 1, false)?;
            }
            restore::init_tx(
                tx,
                &restore_channel,
                &dir.0,
                &prepared_build,
                &recovery_authority,
            )?;
            let decision =
                restore::boot_begin_tx(tx, &restore_channel, &dir.0, &recovery_authority)?;
            restore::confirm_boot_tx(
                tx,
                &restore_channel,
                &dir.0,
                PROTECTED_GENERATION_ID,
                decision.attempt_epoch,
                decision.attempt_sequence,
                &recovery_authority,
            )?;
            let trust_env = TrustCommandEnvelope {
                ctx: &trust_ctx,
                owner: &channel.owner,
                profile_id: &profile_id,
                operation_key: &grant_op_key,
                params_schema_version: 1,
            };
            trust::grant_domain_binding(
                tx,
                &trust_env,
                &hmac_key,
                &GrantDomainTrustBindingRequest {
                    expected_version: 0,
                    new_version: 1,
                    binding: binding.clone(),
                },
                &consent,
                fixture_t0_ms,
            )?;
            let authority = TrustedAuthority::bind(profile_id.as_str())?;
            grants::mint_root_grant(
                tx,
                &grant_authorizer,
                &authority,
                &root_grant_req,
                &policy_binding,
                fixture_t0_ms,
            )?;
            // Seed one committed receipt for `task.create` (cross-method key) and one for
            // `vault.use_domain_binding` (matching + mutated replay keys).
            tx.execute(
                "INSERT INTO atomic_receipts (
                    owner_id, profile_id, method, operation_key, params_schema_version,
                    canonical_payload, canonical_payload_len, result_json, receipt_state,
                    delivery_state, outbox_event_id
                 ) VALUES (?1, ?2, 'task.create', 'opk-cross-0001', 1, X'01', 1, '{}', 'committed', NULL, NULL);",
                &[
                    SqlValue::Text(owner_id.to_owned()),
                    SqlValue::Text(profile_id.as_str().to_owned()),
                ],
            )?;
            tx.execute(
                "INSERT INTO atomic_receipts (
                    owner_id, profile_id, method, operation_key, params_schema_version,
                    canonical_payload, canonical_payload_len, result_json, receipt_state,
                    delivery_state, outbox_event_id
                 ) VALUES (?1, ?2, 'vault.use_domain_binding', 'opk-existing-01', 1, ?3, ?4, '{}', 'committed', NULL, NULL);",
                &[
                    SqlValue::Text(owner_id.to_owned()),
                    SqlValue::Text(profile_id.as_str().to_owned()),
                    SqlValue::Blob(b"canon-original".to_vec()),
                    SqlValue::Integer(14),
                ],
            )?;
            Ok(())
        })
        .expect("seed unit profile");

    let make_input = |op_key: &str, payload: &[u8]| SubmitInput {
        ctx: trust_ctx.clone(),
        canonical_payload: payload.to_vec(),
        request: FinalAdmissionRequest {
            channel: channel.clone(),
            prepared: PreparedExecutorRequest {
                origin: PROTECTED_ORIGIN.to_owned(),
                method: PROTECTED_METHOD.to_owned(),
                path: PROTECTED_PATH.to_owned(),
                operation_intent: PROTECTED_INTENT.to_owned(),
                body_sha256: synthetic_body_sha256(),
                target_kind: DispatchTargetKind::DomainHttp,
                vault_refs: Vec::new(),
                peer_scope: PeerTrustScope::OwnerLocalOnly,
                input_field_hint: None,
                input_text_preview: None,
            },
            expected: ExpectedOperationFacts {
                origin: PROTECTED_ORIGIN.to_owned(),
                method: PROTECTED_METHOD.to_owned(),
                path: PROTECTED_PATH.to_owned(),
                operation_intent: PROTECTED_INTENT.to_owned(),
                body_sha256: synthetic_body_sha256(),
                sensitivity_class: Some(PROTECTED_SENSITIVITY_CLASS),
                taint_level: Some(TaintLevel::CleanUserIntent),
                taint_fact_present: true,
                web_tainted: false,
                peer_scope: PeerTrustScope::OwnerLocalOnly,
                target_kind: DispatchTargetKind::DomainHttp,
                required_trust: TrustLevel::L3,
                egress_zone: EgressZone::AllowlistedExternal,
            },
            action_id: PROTECTED_ACTION_ID.to_owned(),
            grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
            expected_grant_version: 1,
            binding_id: PROTECTED_BINDING_ID.to_owned(),
            expected_binding_version: 1,
            expected_policy: policy_binding.clone(),
            authority_revision: 1,
            operation_key: OperationKey::new(op_key).expect("op key"),
            source: TrustedSource {
                source_id: PROTECTED_SOURCE_ID.to_owned(),
                limit: source_budget(),
                started_at_ms: fixture_t0_ms,
                expires_at_ms: Some(fixture_t0_ms.saturating_add(DAY_MS)),
            },
            tariff: TrustedTariff {
                tariff_id: PROTECTED_TARIFF_ID.to_owned(),
                tariff_version: 1,
                max_price: tariff_budget(),
            },
            request_budget: tariff_budget(),
            retry: None,
            preflight: None,
            deadline_ms: fixture_t0_ms.saturating_add(DEADLINE_WINDOW_MS),
        },
        freshness: TrustFreshness::Independent(
            IndependentTrustFreshness::from_independent_source(
                owner_id,
                profile_id.as_str(),
                PROTECTED_BINDING_ID,
                1,
                1,
                false,
                None,
            )
            .expect("freshness"),
        ),
        binding_anchor: BindingAnchor {
            owner_id: owner_id.to_owned(),
            profile_id: profile_id.as_str().to_owned(),
            binding_id: PROTECTED_BINDING_ID.to_owned(),
            version: 1,
            row_sequence: 1,
            revoked: false,
            revoked_at_ms: None,
        },
        expected_generation_id: PROTECTED_GENERATION_ID.to_owned(),
        expected_generation_epoch: 1,
    };

    let cases = [
        ("unknown", "opk-unknown-01", b"canon-original".as_slice()),
        ("matching", "opk-existing-01", b"canon-original".as_slice()),
        ("mutated", "opk-existing-01", b"canon-mutated".as_slice()),
        ("cross", "opk-cross-0001", b"canon-original".as_slice()),
    ];

    for (sql, expected_err) in [
        (
            "UPDATE restore_meta SET mode = 'safe_mode', admission_open = 1, generation_epoch = 2 WHERE singleton_id = 1;",
            "restore:fencing_conflict",
        ),
        (
            "UPDATE restore_meta SET mode = 'safe_mode', admission_open = 0, generation_epoch = 1 WHERE singleton_id = 1;",
            "restore:admission_closed",
        ),
        (
            "UPDATE restore_meta SET mode = 'protected', admission_open = 0, generation_epoch = 1 WHERE singleton_id = 1;",
            "restore:protected_mode",
        ),
    ] {
        storage
            .with_transaction(|tx| {
                tx.execute(sql, &[])?;
                Ok(())
            })
            .expect("update restore_meta");
        for (label, op_key, payload) in cases {
            let res = super::super::protected_dispatch::submit_and_mark_direct_for_test(
                &mut storage,
                Arc::clone(&policy_store),
                make_input(op_key, payload),
                DestinationTrustHmacKey::from_raw_bytes([0x55u8; 32]).expect("hmac"),
                LOCAL_TEST_POLICY_VERSION.to_owned(),
                0,
                fixture_t0_ms,
            );
            let err = match res {
                Ok(other) => panic!("{label} must fail for {expected_err}, got {other}"),
                Err(err) => err,
            };
            assert_eq!(
                err,
                StorageError::TransactionFailed(expected_err.to_owned()),
                "{label} returned wrong error for {expected_err}"
            );
        }
    }
    storage.close().expect("close unit profile");
}

struct FixedClock(u64);

impl PolicyClock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn build_aged_policy_at(
    aged_t0_ms: u64,
) -> (Arc<PolicyStore>, Arc<CedarAuthorizer>, PolicyBinding) {
    let secret = SecretKey::new(PROTECTED_POLICY_KEY_BYTES.to_vec()).expect("policy key");
    let (candidate, _, _) = synthetic_policy_candidate(aged_t0_ms, &secret);
    let config = standard_trusted_policy_config(
        POLICY_ISSUER,
        POLICY_KEY_ID,
        secret,
        aged_t0_ms,
        48 * HOUR_MS,
    );
    let validated = stage_and_validate(&config, candidate).expect("stage aged policy");
    let store = open_policy_store(None).expect("open store");
    let gen = store.publish(validated, aged_t0_ms).expect("publish aged");
    let authorizer = Arc::new(CedarAuthorizer::new(
        Arc::clone(&store),
        Arc::new(InMemoryAuditSink::default()),
    ));
    let binding = PolicyBinding {
        generation: gen.generation,
        bundle_sha256: gen.bundle_sha256.clone(),
    };
    (store, authorizer, binding)
}

fn default_v3_opts(hmac_key: [u8; 32]) -> ProtectedBootstrapOptions {
    ProtectedBootstrapOptions {
        hmac_key: Zeroizing::new(hmac_key),
        revoke_binding: false,
        revoke_grant: false,
        cedar_fault: false,
        revoke_build: false,
        stale_binding_anchor: false,
        revoke_policy_action: false,
        fault_code: FAULT_NONE,
        expected_restore_epoch: 1,
        anchor_binding_version: 1,
        anchor_row_seq: 1,
    }
}

struct AgedFixture {
    dir: TestProfileDir,
    profile_id: ProfileId,
    owner_id: &'static str,
    sql_key: [u8; 32],
    hmac_key: [u8; 32],
    op_key: &'static str,
    confirmation_id: String,
    aged_t0_ms: u64,
}

impl AgedFixture {
    fn open_storage(&self) -> ProfileStorage {
        let resolver = StaticResolver {
            path: self.dir.0.join("profile.db"),
            key: self.sql_key,
        };
        ProfileStorage::open(
            &resolver,
            self.profile_id.clone(),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen aged SQLCipher")
    }

    fn read_receiver_line(&self) -> serde_json::Value {
        let text = std::fs::read_to_string(self.dir.0.join(RECEIVER_FILE_NAME)).expect("read rx");
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let first = lines.next().expect("receiver record");
        assert!(lines.next().is_none(), "expected single receiver record");
        serde_json::from_str(first).expect("parse receiver record")
    }

    fn write_receiver_line(&self, record: &serde_json::Value) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.dir.0.join(RECEIVER_FILE_NAME);
        let _ = std::fs::remove_file(&path);
        let mut bytes = serde_json::to_vec(record).expect("serialize rx");
        bytes.push(b'\n');
        std::fs::write(&path, bytes).expect("write rx");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod rx");
    }
}

fn seed_aged_lost_ack_profile(tag: &str, revoke_all: bool) -> AgedFixture {
    let dir = TestProfileDir::new(tag);
    let profile_id = ProfileId::new(format!("local-test-aged-{tag}")).expect("profile id");
    let owner_id = "testsubject1";
    let sql_key = [0x33u8; 32];
    let hmac_key = [0x55u8; 32];
    let op_key = "opk-aged-loss-01";
    let now_ms = current_unix_u64_ms().expect("unix ms");
    let aged_t0_ms = now_ms.checked_sub(25 * HOUR_MS).expect("aged t0");
    let resolver = StaticResolver {
        path: dir.0.join("profile.db"),
        key: sql_key,
    };
    let mut storage = ProfileStorage::open(
        &resolver,
        profile_id.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create aged SQLCipher");
    let (policy_store, grant_authorizer, policy_binding) = build_aged_policy_at(aged_t0_ms);
    let (prepared_build, recovery_authority) = build_prepared_restore_build(
        &profile_id,
        aged_t0_ms,
        storage.build_info().schema_version,
        false,
    )
    .expect("build");
    migrate_atomic(&mut storage, AtomicLimits::default()).expect("migrate atomic");
    let channel = build_channel(owner_id, &profile_id);
    let restore_channel = RestoreChannel::new(profile_id.clone(), owner_id).expect("restore");
    let trust_ctx = TrustedContext::new(owner_id, profile_id.clone(), 1).expect("ctx");
    let hmac = DestinationTrustHmacKey::from_raw_bytes(hmac_key).expect("hmac");
    let grant_op_key = OperationKey::new(PROTECTED_GRANT_OP_KEY).expect("op key");
    let binding = build_fixed_binding(aged_t0_ms, &policy_binding.bundle_sha256);
    let proof =
        LocalTestConsentProof::issue(owner_id, profile_id.as_str(), PROTECTED_BINDING_ID, 1)
            .expect("proof");
    let consent =
        L4GrantConsent::for_local_test_profile(&proof, &binding, PROTECTED_APPROVAL_ID, aged_t0_ms)
            .expect("consent");
    let root_grant_req = RootGrantRequest {
        grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
        binding: channel.actor.clone(),
        max_trust: TrustLevel::L3,
        allowed_paths: Vec::new(),
        budget: root_grant_budget(),
        expires_at_ms: Some(aged_t0_ms.saturating_add(DAY_MS)),
        constraints: GrantConstraints {
            allowed_actions: vec![ActionClass::ExternalWrite],
            allowed_egress: vec![EgressZone::AllowlistedExternal],
            inherited_taint: TaintLevel::CleanUserIntent,
            owner_local_only: true,
            allow_sensitive_transfer: false,
            can_delegate: false,
        },
    };
    storage
        .with_transaction(|tx| {
            write_protected_meta(
                tx,
                owner_id,
                &profile_id,
                aged_t0_ms,
                &policy_binding.bundle_sha256,
            )?;
            init_protected_schema_v2(tx)?;
            trust::migrate_domain_trust_bindings(tx)?;
            grants::ensure_grant_schema(tx)?;
            budgets::ensure_budget_schema(tx, profile_id.as_str())?;
            dispatch::migrate_dispatch_tx(tx)?;
            for method in [
                TRUST_METHOD_GRANT,
                TRUST_METHOD_REVOKE,
                TRUST_METHOD_LIST,
                TRUST_METHOD_USE,
                GRANT_METHOD_REVOKE,
                ATOMIC_METHOD_CREATE,
                ATOMIC_METHOD_APPEND_JOURNAL,
                ATOMIC_METHOD_GET_HANDOFF,
            ] {
                set_authority_tx(tx, owner_id, &profile_id, method, 1, false)?;
            }
            restore::init_tx(
                tx,
                &restore_channel,
                &dir.0,
                &prepared_build,
                &recovery_authority,
            )?;
            let decision =
                restore::boot_begin_tx(tx, &restore_channel, &dir.0, &recovery_authority)?;
            restore::confirm_boot_tx(
                tx,
                &restore_channel,
                &dir.0,
                PROTECTED_GENERATION_ID,
                decision.attempt_epoch,
                decision.attempt_sequence,
                &recovery_authority,
            )?;
            restore::sync_dispatch_generation_if_present_tx(tx, &trust_ctx, aged_t0_ms)?;
            let trust_env = TrustCommandEnvelope {
                ctx: &trust_ctx,
                owner: &channel.owner,
                profile_id: &profile_id,
                operation_key: &grant_op_key,
                params_schema_version: 1,
            };
            trust::grant_domain_binding(
                tx,
                &trust_env,
                &hmac,
                &GrantDomainTrustBindingRequest {
                    expected_version: 0,
                    new_version: 1,
                    binding: binding.clone(),
                },
                &consent,
                aged_t0_ms,
            )?;
            let authority = TrustedAuthority::bind(profile_id.as_str())?;
            grants::mint_root_grant(
                tx,
                &grant_authorizer,
                &authority,
                &root_grant_req,
                &policy_binding,
                aged_t0_ms,
            )?;
            Ok(())
        })
        .expect("seed aged DB");
    let hmac_resolver = Arc::new(FixedHmacResolver {
        key: Zeroizing::new(hmac_key),
        expected_profile: profile_id.clone(),
    });
    let service = ProtectedDispatchService::new(
        storage,
        Arc::clone(&policy_store),
        Arc::new(InMemoryAuditSink::default()),
        hmac_resolver,
        Arc::new(FixedClock(aged_t0_ms)),
    )
    .expect("start aged service");
    let params = serde_json::json!({
        "origin": PROTECTED_ORIGIN,
        "method": PROTECTED_METHOD,
        "path": PROTECTED_PATH,
        "operation_intent": PROTECTED_INTENT,
        "body_sha256": synthetic_body_sha256(),
        "sensitivity_class": "personal_pii",
        "taint_level": "clean_user_intent",
        "amount_usd_micros": REQ_USD_MICROS,
        "tokens": REQ_TOKENS,
        "steps": REQ_STEPS,
        "peer_scope": "owner_local_only",
    });
    let canonical =
        canonicalize_replay_request_payload(TRUST_METHOD_USE, 1, &params).expect("canon");
    let req = FinalAdmissionRequest {
        channel: channel.clone(),
        prepared: PreparedExecutorRequest {
            origin: PROTECTED_ORIGIN.to_owned(),
            method: PROTECTED_METHOD.to_owned(),
            path: PROTECTED_PATH.to_owned(),
            operation_intent: PROTECTED_INTENT.to_owned(),
            body_sha256: synthetic_body_sha256(),
            target_kind: DispatchTargetKind::DomainHttp,
            vault_refs: Vec::new(),
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            input_field_hint: None,
            input_text_preview: None,
        },
        expected: ExpectedOperationFacts {
            origin: PROTECTED_ORIGIN.to_owned(),
            method: PROTECTED_METHOD.to_owned(),
            path: PROTECTED_PATH.to_owned(),
            operation_intent: PROTECTED_INTENT.to_owned(),
            body_sha256: synthetic_body_sha256(),
            sensitivity_class: Some(PROTECTED_SENSITIVITY_CLASS),
            taint_level: Some(TaintLevel::CleanUserIntent),
            taint_fact_present: true,
            web_tainted: false,
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            target_kind: DispatchTargetKind::DomainHttp,
            required_trust: TrustLevel::L3,
            egress_zone: EgressZone::AllowlistedExternal,
        },
        action_id: PROTECTED_ACTION_ID.to_owned(),
        grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
        expected_grant_version: 1,
        binding_id: PROTECTED_BINDING_ID.to_owned(),
        expected_binding_version: 1,
        expected_policy: policy_binding.clone(),
        authority_revision: 1,
        operation_key: OperationKey::new(op_key).expect("op key"),
        source: TrustedSource {
            source_id: PROTECTED_SOURCE_ID.to_owned(),
            limit: source_budget(),
            started_at_ms: aged_t0_ms,
            expires_at_ms: Some(aged_t0_ms.saturating_add(DAY_MS)),
        },
        tariff: TrustedTariff {
            tariff_id: PROTECTED_TARIFF_ID.to_owned(),
            tariff_version: 1,
            max_price: tariff_budget(),
        },
        request_budget: tariff_budget(),
        retry: None,
        preflight: None,
        deadline_ms: aged_t0_ms.saturating_add(DEADLINE_WINDOW_MS),
    };
    let req_for_rx = req.clone();
    let receiver =
        LocalFileReceiver::new(dir.0.join(RECEIVER_FILE_NAME), dir.0.clone(), false, true);
    let input = SubmitInput {
        ctx: trust_ctx.clone(),
        canonical_payload: canonical.into_bytes(),
        request: req,
        freshness: TrustFreshness::Independent(
            IndependentTrustFreshness::from_independent_source(
                owner_id,
                profile_id.as_str(),
                PROTECTED_BINDING_ID,
                1,
                1,
                false,
                None,
            )
            .expect("freshness"),
        ),
        binding_anchor: BindingAnchor {
            owner_id: owner_id.to_owned(),
            profile_id: profile_id.as_str().to_owned(),
            binding_id: PROTECTED_BINDING_ID.to_owned(),
            version: 1,
            row_sequence: 1,
            revoked: false,
            revoked_at_ms: None,
        },
        expected_generation_id: PROTECTED_GENERATION_ID.to_owned(),
        expected_generation_epoch: 1,
    };
    let outcome = service.submit_and_deliver(input, false, false, |view| {
        receiver.deliver(view, &req_for_rx, 1, 0)
    });
    assert!(matches!(
        outcome,
        SubmitOutcomeKind::UncertainAfterSend {
            reason: "uncertain_after_send",
            reservation_state: Some(ReservationState::PossibleSend),
        }
    ));
    if revoke_all {
        let authority = TrustedAuthority::bind(profile_id.as_str()).expect("authority");
        service
            .revoke_grant(
                trust_ctx.clone(),
                OperationKey::new(PROTECTED_REVOKE_GRANT_OP_KEY).expect("revoke grant key"),
                authority,
                RevokeGrantRequest {
                    grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "LOCAL_TEST_REVOKED".to_owned(),
                },
                policy_binding.clone(),
                aged_t0_ms,
            )
            .expect("revoke grant");
        service
            .revoke_binding(
                trust_ctx,
                channel.owner.clone(),
                OperationKey::new(PROTECTED_REVOKE_BINDING_OP_KEY).expect("revoke binding key"),
                PROTECTED_BINDING_ID.to_owned(),
                1,
                aged_t0_ms,
            )
            .expect("revoke binding");
    }
    service.shutdown_drain().expect("close aged service");

    let fixture = AgedFixture {
        dir,
        profile_id,
        owner_id,
        sql_key,
        hmac_key,
        op_key,
        confirmation_id: String::new(),
        aged_t0_ms,
    };
    if revoke_all {
        let mut db = fixture.open_storage();
        db.with_transaction(|tx| {
            persist_policy_revocation_tx(
                tx,
                &fixture.profile_id,
                "action",
                PROTECTED_REVOKED_ACTION,
            )?;
            Ok(())
        })
        .expect("persist action revocation");
        db.close().expect("close after action revoke");
    }
    let confirmation_id = fixture.read_receiver_line()["confirmation_id"]
        .as_str()
        .expect("confirmation_id")
        .to_owned();
    AgedFixture {
        confirmation_id,
        ..fixture
    }
}

fn call_frame(session: &ProtectedSession, value: &serde_json::Value) -> serde_json::Value {
    let mut bytes = serde_json::to_vec(value).expect("serialize frame");
    bytes.push(b'\n');
    let resp = handle_protected_frame(session, &bytes).expect("rpc response");
    serde_json::from_slice(&resp).expect("parse rpc response")
}

fn submit_frame(op_key: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": PROTECTED_SUBMIT_METHOD,
        "operation_key": op_key,
        "params": {
            "origin": PROTECTED_ORIGIN,
            "method": PROTECTED_METHOD,
            "path": PROTECTED_PATH,
            "operation_intent": PROTECTED_INTENT,
            "body_sha256": synthetic_body_sha256(),
            "sensitivity_class": "personal_pii",
            "taint_level": "clean_user_intent",
            "amount_usd_micros": REQ_USD_MICROS,
            "tokens": REQ_TOKENS,
            "steps": REQ_STEPS,
            "peer_scope": "owner_local_only",
        }
    })
}

fn settle_frame(id: u64, op_key: &str, confirmation_id: &str, usd: u64) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": PROTECTED_SETTLE_ACK_METHOD,
        "operation_key": op_key,
        "params": {
            "confirmation_id": confirmation_id,
            "actual_usd_micros": usd,
            "actual_tokens": REQ_TOKENS,
            "actual_steps": REQ_STEPS,
        }
    })
}

#[test]
fn expired_policy_reconcile_only_settles_late_ack_without_restoring_rights_and_preserves_revocation(
) {
    let fx = seed_aged_lost_ack_profile("exp-ok", true);
    // Close admission_open in restore_meta before reopening to prove reconcile_only never
    // calls confirm_boot_tx or reopens admission.
    {
        let mut db = fx.open_storage();
        db.with_transaction(|tx| {
            tx.execute(
                "UPDATE restore_meta SET admission_open = 0 WHERE singleton_id = 1;",
                &[],
            )?;
            Ok(())
        })
        .expect("close admission_open");
        db.close().expect("close");
    }
    let (session, local_policy, ready_info) = ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        default_v3_opts(fx.hmac_key),
    )
    .expect("open expired profile in reconcile_only mode");
    assert!(local_policy.is_none());
    assert!(ready_info.reconcile_only);
    assert!(session.reconcile_only);
    assert!(session.policy_binding.is_none());
    assert!(session.evaluator.is_none());
    let now_ms = current_unix_u64_ms().expect("unix ms");
    assert_eq!(
        session.policy_store.active_snapshot(now_ms).unwrap_err(),
        crate::authorization::SnapshotError::NoActivePolicy
    );
    let ready_json: serde_json::Value = serde_json::from_str(
        &super::super::imp::format_ready_json(None, true, false, Some(&ready_info)),
    )
    .expect("parse reconcile_only status JSON");
    assert_eq!(ready_json["status"], "reconcile_only");
    assert_eq!(ready_json["reconcile_only"], true);
    assert_eq!(ready_json["policy_expired"], true);
    assert_eq!(ready_json["execution_ready"], false);
    assert_eq!(ready_json["settlement_ready"], true);
    assert!(ready_json.get("policy_generation").is_none());

    // Execution methods stay denied.
    let sub_resp = call_frame(&session, &submit_frame("opk-new-after-exp"));
    assert_eq!(
        sub_resp["error"]["code"],
        RpcErrorCode::POLICY_DENIED.code()
    );
    let create_resp = call_frame(
        &session,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": ATOMIC_METHOD_CREATE,
            "operation_key": "opk-task-after-exp",
            "params_schema_version": 1,
            "params": { "task_id": "t-exp", "goal": "blocked" }
        }),
    );
    assert_eq!(
        create_resp["error"]["code"],
        RpcErrorCode::POLICY_DENIED.code()
    );
    let receipt_resp = call_frame(
        &session,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": OPERATION_GET_RECEIPT_METHOD,
            "params": { "method": TRUST_METHOD_USE, "operation_key": fx.op_key }
        }),
    );
    assert_eq!(
        receipt_resp["error"]["code"],
        RpcErrorCode::POLICY_DENIED.code()
    );

    // Unverified / mismatched ACK is rejected without releasing reserve.
    let bad_ack = call_frame(
        &session,
        &settle_frame(4, fx.op_key, "fake-ack-id", REQ_USD_MICROS),
    );
    assert_eq!(
        bad_ack["error"]["code"],
        RpcErrorCode::FENCING_CONFLICT.code()
    );

    // Real verified receiver receipt settles exactly once; duplicate is idempotent.
    let ok_ack = call_frame(
        &session,
        &settle_frame(5, fx.op_key, &fx.confirmation_id, REQ_USD_MICROS),
    );
    assert_eq!(ok_ack["result"]["status"], "settled");
    let dup_ack = call_frame(
        &session,
        &settle_frame(6, fx.op_key, &fx.confirmation_id, REQ_USD_MICROS),
    );
    assert_eq!(dup_ack["result"]["status"], "duplicate_settled");

    // Submit remains denied even after settlement.
    let sub_after = call_frame(&session, &submit_frame(fx.op_key));
    assert_eq!(
        sub_after["error"]["code"],
        RpcErrorCode::POLICY_DENIED.code()
    );
    session.shutdown_drain().expect("close reconcile_only");

    let mut db = fx.open_storage();
    db.with_transaction(|tx| {
        let admission_open = tx
            .query_row(
                "SELECT admission_open FROM restore_meta WHERE singleton_id = 1;",
                &[],
            )?
            .get_i64(0)?;
        assert_eq!(admission_open, 0);
        let ev = tx.query_row(
            "SELECT state, reservation_state FROM dispatch_events WHERE operation_key = ?1;",
            &[SqlValue::Text(fx.op_key.to_owned())],
        )?;
        assert_eq!(ev.get_text(0)?, "acknowledged");
        assert_eq!(ev.get_text(1)?, "settled");
        let rsv_state = tx
            .query_row(
                "SELECT state FROM _guanxi_budget_reservations WHERE operation_key = ?1;",
                &[SqlValue::Text(fx.op_key.to_owned())],
            )?
            .get_text(0)?
            .to_owned();
        assert_eq!(rsv_state, "settled");
        let spent = tx
            .query_row(
                "SELECT spent_usd_micros FROM _guanxi_budget_accounts WHERE account_kind = 'binding' AND account_id = ?1;",
                &[SqlValue::Text(PROTECTED_BINDING_ID.to_owned())],
            )?
            .get_i64(0)?;
        assert_eq!(spent, REQ_USD_MICROS as i64);
        let grant_rev = tx
            .query_row("SELECT COUNT(*) FROM guanxi_grant_revocations;", &[])?
            .get_i64(0)?;
        assert_eq!(grant_rev, 1);
        let bind_rev = tx
            .query_row(
                "SELECT revoked FROM domain_trust_bindings WHERE binding_id = ?1;",
                &[SqlValue::Text(PROTECTED_BINDING_ID.to_owned())],
            )?
            .get_i64(0)?;
        assert_eq!(bind_rev, 1);
        let pol_rev = tx
            .query_row(
                "SELECT COUNT(*) FROM local_test_policy_revocations WHERE target_id = 'domain.send';",
                &[],
            )?
            .get_i64(0)?;
        assert_eq!(pol_rev, 1);
        Ok(())
    })
    .expect("verify DB state after expired reconcile_only");
    db.close().expect("close DB");
}

#[test]
fn expired_policy_reconcile_only_overrun_disputes_and_recovers_expired_lease() {
    let fx = seed_aged_lost_ack_profile("exp-ovr", false);
    // Simulate an expired in_flight lease before reopening in reconcile_only mode.
    {
        let mut db = fx.open_storage();
        db.with_transaction(|tx| {
            tx.execute(
                "UPDATE dispatch_events
                 SET state = 'in_flight', lease_owner = 'local-test-executor-1',
                     lease_epoch = 1, lease_expires_ms = ?1
                 WHERE operation_key = ?2;",
                &[
                    SqlValue::Integer((fx.aged_t0_ms + 1_000) as i64),
                    SqlValue::Text(fx.op_key.to_owned()),
                ],
            )?;
            Ok(())
        })
        .expect("seed expired lease");
        db.close().expect("close");
    }
    let mut rx = fx.read_receiver_line();
    rx["usd_micros"] = serde_json::json!(REQ_USD_MICROS + 1);
    fx.write_receiver_line(&rx);

    let (session, local_policy, ready_info) = ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        default_v3_opts(fx.hmac_key),
    )
    .expect("open expired profile");
    assert!(local_policy.is_none());
    assert!(ready_info.reconcile_only);
    assert_eq!(ready_info.recovered_events, 1);

    let resp = call_frame(
        &session,
        &settle_frame(1, fx.op_key, &fx.confirmation_id, REQ_USD_MICROS + 1),
    );
    assert_eq!(resp["error"]["code"], RpcErrorCode::FENCING_CONFLICT.code());
    session.shutdown_drain().expect("close");

    let mut db = fx.open_storage();
    db.with_transaction(|tx| {
        let ev = tx.query_row(
            "SELECT state, reservation_state FROM dispatch_events WHERE operation_key = ?1;",
            &[SqlValue::Text(fx.op_key.to_owned())],
        )?;
        assert_eq!(ev.get_text(0)?, "manual_reconcile");
        assert_eq!(ev.get_text(1)?, "held");
        let att_state = tx
            .query_row(
                "SELECT state FROM dispatch_attempts WHERE operation_key = ?1;",
                &[SqlValue::Text(fx.op_key.to_owned())],
            )?
            .get_text(0)?
            .to_owned();
        assert_eq!(att_state, "disputed");
        let locked = tx
            .query_row(
                "SELECT locked FROM _guanxi_budget_accounts WHERE account_kind = 'binding' AND account_id = ?1;",
                &[SqlValue::Text(PROTECTED_BINDING_ID.to_owned())],
            )?
            .get_i64(0)?;
        assert_eq!(locked, 1);
        Ok(())
    })
    .expect("verify overrun lock");
    db.close().expect("close DB");
}

#[test]
fn expired_policy_reconcile_only_fails_closed_on_invalid_inputs_and_integrity() {
    let fx = seed_aged_lost_ack_profile("exp-fail", false);

    // 1. Missing subject.
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        None,
        &fx.profile_id,
        default_v3_opts(fx.hmac_key),
    )
    .is_err());

    // 2. Cedar fault flag forbidden.
    let mut opts = default_v3_opts(fx.hmac_key);
    opts.cedar_fault = true;
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        opts,
    )
    .is_err());

    // 3. Fault injection code forbidden.
    let mut opts = default_v3_opts(fx.hmac_key);
    opts.fault_code = FAULT_LOSE_ACK_AFTER_WRITE;
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        opts,
    )
    .is_err());

    // 4. Revoked build forbidden.
    let mut opts = default_v3_opts(fx.hmac_key);
    opts.revoke_build = true;
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        opts,
    )
    .is_err());

    // 5. Wrong HMAC key.
    let mut wrong_hmac = fx.hmac_key;
    wrong_hmac[0] ^= 0x5a;
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        default_v3_opts(wrong_hmac),
    )
    .is_err());

    // 6. Stale expected restore epoch.
    let mut opts = default_v3_opts(fx.hmac_key);
    opts.expected_restore_epoch = 2;
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        opts,
    )
    .is_err());

    // 7. Protected restore mode.
    {
        let mut db = fx.open_storage();
        db.with_transaction(|tx| {
            tx.execute(
                "UPDATE restore_meta SET mode = 'protected', admission_open = 0 WHERE singleton_id = 1;",
                &[],
            )?;
            Ok(())
        })
        .expect("set protected mode");
        db.close().expect("close");
    }
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        default_v3_opts(fx.hmac_key),
    )
    .is_err());

    // 8. Tampered policy_sha256.
    {
        let mut db = fx.open_storage();
        db.with_transaction(|tx| {
            tx.execute(
                "UPDATE restore_meta SET mode = 'safe_mode', admission_open = 0 WHERE singleton_id = 1;",
                &[],
            )?;
            tx.execute(
                "UPDATE local_test_protected_meta SET policy_sha256 = ?1 WHERE singleton_id = 1;",
                &[SqlValue::Text("0".repeat(64))],
            )?;
            Ok(())
        })
        .expect("tamper policy_sha256");
        db.close().expect("close");
    }
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        default_v3_opts(fx.hmac_key),
    )
    .is_err());

    // 9. Tampered fixture_t0_ms (even with matching recomputed policy_sha256, binding
    //    metadata mismatch fails closed).
    {
        let shifted_t0 = fx.aged_t0_ms.saturating_sub(HOUR_MS);
        let secret = SecretKey::new(PROTECTED_POLICY_KEY_BYTES.to_vec()).expect("policy key");
        let (cand, _, _) = synthetic_policy_candidate(shifted_t0, &secret);
        let shifted_sha = to_lower_hex(&compute_bundle_sha256(&cand));
        let mut db = fx.open_storage();
        db.with_transaction(|tx| {
            tx.execute(
                "UPDATE local_test_protected_meta SET fixture_t0_ms = ?1, policy_sha256 = ?2 WHERE singleton_id = 1;",
                &[
                    SqlValue::Integer(shifted_t0 as i64),
                    SqlValue::Text(shifted_sha),
                ],
            )?;
            Ok(())
        })
        .expect("tamper fixture_t0_ms");
        db.close().expect("close");
    }
    assert!(ProtectedSession::start(
        fx.open_storage(),
        OpenMode::OpenExisting,
        &fx.dir.0,
        Some(fx.owner_id),
        &fx.profile_id,
        default_v3_opts(fx.hmac_key),
    )
    .is_err());
}

struct TestClock(std::sync::atomic::AtomicU64);

impl PolicyClock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn start_with_test_clock(
    tag: &str,
    fault_code: u8,
) -> (
    TestProfileDir,
    ProtectedSession,
    Arc<TestClock>,
    StaticResolver,
    ProfileId,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let dir = TestProfileDir::new(tag);
    let profile_id = ProfileId::new(format!("local-test-{tag}")).expect("profile id");
    let resolver = StaticResolver {
        path: dir.0.join("profile.db"),
        key: [0x33; 32],
    };
    let storage = ProfileStorage::open(
        &resolver,
        profile_id.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create profile");
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    let mut options = default_v3_opts([0x55; 32]);
    options.fault_code = fault_code;
    let (session, _, _) = ProtectedSession::start_with_clock(
        storage,
        OpenMode::CreateNew,
        &dir.0,
        Some("testsubject1"),
        &profile_id,
        options,
        clock.clone(),
    )
    .expect("start session");
    clock.0.store(session.fixture_t0_ms, Ordering::SeqCst);
    (dir, session, clock, resolver, profile_id)
}

#[test]
fn submit_after_operation_deadline_only_reconciles_held_outcomes_with_live_access() {
    use std::sync::atomic::Ordering;
    let (dir, session, clock, resolver, profile_id) =
        start_with_test_clock("operation-deadline", FAULT_LOSE_ACK_AFTER_WRITE);
    let t0 = session.fixture_t0_ms;
    let key = "opk-deadline-held-000001";
    let submit = submit_frame(key);
    let lost = call_frame(&session, &submit);
    assert_eq!(lost["error"]["code"], RpcErrorCode::INTERNAL_ERROR.code());
    let receiver_path = dir.0.join(RECEIVER_FILE_NAME);
    let before = std::fs::read(&receiver_path).expect("receiver record");
    let record: serde_json::Value = serde_json::from_slice(&before).expect("record");
    let confirmation = record["confirmation_id"].as_str().expect("confirmation");
    let receipt = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": OPERATION_GET_RECEIPT_METHOD,
        "params": { "method": TRUST_METHOD_USE, "operation_key": key }
    });
    let fresh = submit_frame("opk-deadline-fresh-000001");
    for elapsed in [DEADLINE_WINDOW_MS, DEADLINE_WINDOW_MS + 1] {
        clock.0.store(t0 + elapsed, Ordering::SeqCst);
        let replay = call_frame(&session, &submit);
        assert_eq!(
            replay["error"]["code"],
            RpcErrorCode::FENCING_CONFLICT.code()
        );
        let msg = replay["error"]["message"].as_str().expect("guidance");
        assert!(msg.contains("post_commit_held"));
        assert!(msg.contains("reservation_state=possible_send"));
        assert!(msg.contains(PROTECTED_SETTLE_ACK_METHOD));
        assert_eq!(
            call_frame(&session, &receipt)["result"]["result"]["reconciliation_path"],
            PROTECTED_SETTLE_ACK_METHOD
        );
        let denied = call_frame(&session, &fresh);
        assert_eq!(denied["error"]["code"], RpcErrorCode::POLICY_DENIED.code());
        assert_eq!(denied["error"]["message"], "policy denied");
    }
    let mut changed = submit.clone();
    changed["params"]["tokens"] = serde_json::json!(REQ_TOKENS - 1);
    assert_eq!(
        call_frame(&session, &changed)["error"]["code"],
        RpcErrorCode::IDEMPOTENCY_CONFLICT.code()
    );
    clock.0.store(t0 + DAY_MS - 1, Ordering::SeqCst);
    assert_eq!(
        call_frame(&session, &submit)["error"]["code"],
        RpcErrorCode::FENCING_CONFLICT.code()
    );
    clock.0.store(t0 + DAY_MS, Ordering::SeqCst);
    for request in [&submit, &changed, &fresh, &receipt] {
        let denied = call_frame(&session, request);
        assert_eq!(denied["error"]["code"], RpcErrorCode::POLICY_DENIED.code());
        assert_eq!(denied["error"]["message"], "policy denied");
    }
    let ack = settle_frame(3, key, confirmation, REQ_USD_MICROS);
    assert_eq!(call_frame(&session, &ack)["result"]["status"], "settled");
    assert_eq!(
        call_frame(&session, &ack)["result"]["status"],
        "duplicate_settled"
    );
    assert_eq!(
        std::fs::read(&receiver_path).expect("receiver record"),
        before
    );
    session.shutdown_drain().expect("close session");
    let mut storage = ProfileStorage::open(
        &resolver,
        profile_id,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen profile");
    storage
        .with_transaction(|tx| {
            for table in [
                "dispatch_events",
                "dispatch_attempts",
                "dispatch_settlements",
                "_guanxi_budget_reservations",
            ] {
                let count = tx
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), &[])?
                    .get_i64(0)?;
                assert_eq!(count, 1, "{table}");
            }
            Ok(())
        })
        .expect("check durable state");
    storage.close().expect("close profile");
}

#[test]
fn expired_submit_hides_settled_result_and_stopped_submit_cannot_probe_keys() {
    use std::sync::atomic::Ordering;
    let (_dir, session, clock, _, _) = start_with_test_clock("settled-deadline", FAULT_NONE);
    let submit = submit_frame("opk-deadline-settled-000001");
    assert_eq!(
        call_frame(&session, &submit)["result"]["status"],
        "delivered"
    );
    clock.0.store(
        session.fixture_t0_ms + DEADLINE_WINDOW_MS + 1,
        Ordering::SeqCst,
    );
    let denied = call_frame(&session, &submit);
    assert_eq!(denied["error"]["code"], RpcErrorCode::POLICY_DENIED.code());
    assert_eq!(denied["error"]["message"], "policy denied");
    assert!(denied.get("result").is_none());
    session.service.as_ref().expect("service").stop_admissions();
    let mut changed = submit.clone();
    changed["params"]["tokens"] = serde_json::json!(REQ_TOKENS - 1);
    for request in [submit, changed, submit_frame("opk-deadline-fresh-000001")] {
        assert_eq!(call_frame(&session, &request)["error"], denied["error"]);
    }
    session.shutdown_drain().expect("close session");
}

#[test]
fn reconciliation_checks_current_receiver_evidence_and_final_response_budget() {
    let (dir, session, _, _, _) =
        start_with_test_clock("receiver-evidence", FAULT_LOSE_ACK_AFTER_WRITE);
    let key = "opk-receiver-evidence-000001";
    let submit = submit_frame(key);
    let lost = call_frame(&session, &submit);
    assert_eq!(lost["error"]["code"], RpcErrorCode::INTERNAL_ERROR.code());
    let path = dir.0.join(RECEIVER_FILE_NAME);
    let original = std::fs::read(&path).expect("receiver record");
    let record: serde_json::Value = serde_json::from_slice(&original).expect("record");
    let channel = session.channel.as_ref().expect("channel");
    let policy = session.policy_binding.as_ref().expect("policy");
    let service = session.service.as_ref().expect("service");
    let read = |budget| {
        let ctx = TrustedContext::new(channel.owner.user_id.clone(), channel.profile_id.clone(), 1)
            .expect("context");
        let request = parse_get_receipt(&serde_json::json!({
            "method": TRUST_METHOD_USE,
            "operation_key": key,
        }))
        .expect("request");
        service.get_receipt(
            &session.receiver,
            ctx,
            request,
            budget,
            Some(build_protected_access(&session, channel, policy)),
        )
    };
    let confirmation = record["confirmation_id"].as_str().expect("confirmation");
    let ack = settle_frame(2, key, confirmation, REQ_USD_MICROS);
    let mut manual_budget = 0;
    for (field, value) in [
        ("attempt_id", serde_json::json!("another-attempt")),
        ("binding_version", serde_json::json!(2)),
        ("method", serde_json::json!("GET")),
        ("origin", serde_json::json!("https://other.example")),
        ("path", serde_json::json!("/other")),
        ("intent", serde_json::json!("other")),
        ("body_sha256", serde_json::json!("a".repeat(64))),
        ("usd_micros", serde_json::json!(REQ_USD_MICROS + 1)),
        ("wall_time_ms", serde_json::json!(REQ_WALL_MS + 1)),
    ] {
        let mut modified = record.clone();
        modified[field] = value;
        let mut bytes = serde_json::to_vec(&modified).expect("serialize record");
        bytes.push(b'\n');
        std::fs::write(&path, bytes).expect("change receiver record");
        let receipt =
            read(crate::rpc::default_ok_result_byte_budget()).expect("authorized receipt");
        assert_eq!(
            receipt.result.as_ref().expect("result")["reconciliation_path"],
            "manual_reconcile"
        );
        manual_budget = serde_json::to_vec(&receipt)
            .expect("serialize receipt")
            .len();
        let replay = call_frame(&session, &submit);
        assert_eq!(
            replay["error"]["code"],
            RpcErrorCode::FENCING_CONFLICT.code()
        );
        let message = replay["error"]["message"].as_str().expect("guidance");
        assert!(message.contains("manual reconciliation"), "{field}");
        assert!(!message.contains(PROTECTED_SETTLE_ACK_METHOD), "{field}");

        if matches!(field, "method" | "intent" | "body_sha256") {
            let rejected = call_frame(&session, &ack);
            assert_eq!(
                rejected["error"]["code"],
                RpcErrorCode::FENCING_CONFLICT.code(),
                "{field}"
            );
        }
    }
    std::fs::write(&path, original).expect("restore receiver record");
    assert!(matches!(
        read(Some(manual_budget)),
        Err(AtomicError::CapacityLimitExceeded(_))
    ));
    let verified = read(crate::rpc::default_ok_result_byte_budget()).expect("verified receipt");
    assert_eq!(
        verified.result.expect("result")["reconciliation_path"],
        PROTECTED_SETTLE_ACK_METHOD
    );
    assert_eq!(call_frame(&session, &ack)["result"]["status"], "settled");
    session.shutdown_drain().expect("close session");
}

#[test]
fn reconciliation_path_and_messages_never_route_disputed_or_reserved_to_settle_ack() {
    use super::super::protected_dispatch::ReconciliationPath;

    for (state, disputed, expected) in [
        (
            Some(ReservationState::PossibleSend),
            false,
            ReconciliationPath::SettleAck,
        ),
        (
            Some(ReservationState::PossibleSend),
            true,
            ReconciliationPath::ManualReconcile,
        ),
        (
            Some(ReservationState::Reserved),
            false,
            ReconciliationPath::ManualReconcile,
        ),
        (
            Some(ReservationState::Disputed),
            false,
            ReconciliationPath::ManualReconcile,
        ),
        (
            Some(ReservationState::Settled),
            false,
            ReconciliationPath::ManualReconcile,
        ),
        (
            Some(ReservationState::Cancelled),
            false,
            ReconciliationPath::ManualReconcile,
        ),
        (None, false, ReconciliationPath::ManualReconcile),
        (None, true, ReconciliationPath::ManualReconcile),
    ] {
        assert_eq!(
            reconciliation_path(state, disputed, || true),
            expected,
            "state={state:?} disputed={disputed}"
        );
    }

    // Non-budget settlement_disputed on first submit has reservation_state=None.
    let non_budget_dispute = submit_uncertain_message("settlement_disputed", None, || true);
    assert!(non_budget_dispute.contains("reason=settlement_disputed"));
    assert!(non_budget_dispute.contains("reservation_state=unknown"));
    assert!(non_budget_dispute.contains("manual reconciliation"));
    assert!(!non_budget_dispute.contains(PROTECTED_SETTLE_ACK_METHOD));

    for state in [Some(ReservationState::Reserved), None] {
        let uncertain = submit_uncertain_message("delivery_outcome_unknown", state, || true);
        assert!(uncertain.contains("manual reconciliation"), "{uncertain}");
        assert!(
            !uncertain.contains(PROTECTED_SETTLE_ACK_METHOD),
            "{uncertain}"
        );

        let denied = submit_denied_message(
            FinalDenyCode::AlreadyMarkedReconciliationRequired,
            true,
            state,
            || true,
        );
        assert!(denied.contains("post_commit_held"), "{denied}");
        assert!(denied.contains("manual reconciliation"), "{denied}");
        assert!(!denied.contains(PROTECTED_SETTLE_ACK_METHOD), "{denied}");
    }

    let held_possible = submit_uncertain_message(
        "delivery_outcome_unknown",
        Some(ReservationState::PossibleSend),
        || true,
    );
    assert!(held_possible.contains("reservation_state=possible_send"));
    assert!(held_possible.contains(PROTECTED_SETTLE_ACK_METHOD));

    assert_eq!(
        submit_denied_message(FinalDenyCode::DeadlineExpired, false, None, || false),
        "policy denied"
    );
}
