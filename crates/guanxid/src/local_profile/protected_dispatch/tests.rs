use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use guanxi_contract::mesh_ops::FencingEpoch;
use guanxi_contract::policy::{BudgetEnvelope, EgressZone, TaintLevel, TrustLevel};
use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
use guanxi_contract::vault_ipc::{DataSensitivityClass, PeerTrustScope, VaultRef};
use guanxi_contract::CONTRACT_VERSION;
use serde_json::json;

use crate::authorization::{InMemoryAuditSink, OwnerContext, PolicyStore, SystemPolicyClock};
use crate::storage::atomic::{
    migrate as migrate_atomic, prepare_append_journal_frame, prepare_create_task_frame,
    prepare_get_handoff_frame, set_authority_tx, AtomicLimits, TrustedContext,
    ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE, ATOMIC_METHOD_GET_HANDOFF,
};
use crate::storage::budgets::{ensure_budget_schema, TrustedSource, TrustedTariff};
use crate::storage::dispatch::migrate_dispatch_tx;
use crate::storage::finalgate::{
    DispatchTargetKind, ExpectedOperationFacts, FinalAdmissionRequest, PreparedExecutorRequest,
    TrustedChannelFacts,
};
use crate::storage::grants::{ensure_grant_schema, PolicyBinding, TrustedActorBinding};
use crate::storage::restore::{
    boot_begin_tx, canonical_artifact_bytes, canonical_envelope_sha256, confirm_boot_tx, init_tx,
    ArtifactPart, BuildEnvelope, BuildKind, BuildManifest, DependencyVersion, PreparedBuild,
    TrustedBuildPin, TrustedChannel as RestoreChannel, TrustedRecoveryAuthority,
};
use crate::storage::trust::{
    migrate_domain_trust_bindings, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver,
    TrustFreshness,
};
use crate::storage::{
    OpenMode, OperationKey, ProfileId, ProfileResolver, ProfileStorage, QueueError,
    ResolvedProfile, StorageConfig, StorageError, StorageKey, SubmitOutcome, WorkClass,
    WriterCommand, DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES, ENTRY_OVERHEAD_BYTES,
};

use super::{BindingAnchor, ProtectedCommand, ProtectedDispatchService, SizeAcc, SubmitInput};

const OWNER: &str = "owner-pd-size-1";
const GEN_1: &str = "pd-gen-1";
const CREATED_AT_MS: u64 = 1_734_437_215_000;
const KEY_BYTE: u8 = 0x67;

static PD_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = PD_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("gx-pd-sz-{pid}-{seq}-{tag}"));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temp dir: {err}"),
            }
        }
        panic!("exhausted temp dir attempts");
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StaticResolver {
    path: PathBuf,
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes([KEY_BYTE; 32])?,
        })
    }
}

struct StaticHmacResolver;

impl DestinationTrustHmacKeyResolver for StaticHmacResolver {
    fn resolve_hmac_key(
        &self,
        _profile_id: &ProfileId,
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        DestinationTrustHmacKey::from_raw_bytes([0x68; 32])
    }
}

fn build_test_build(profile_id: &ProfileId, schema_ver: u32) -> (PreparedBuild, TrustedBuildPin) {
    let mut deps = BTreeMap::new();
    deps.insert(
        "guanxi-pd-test".to_owned(),
        DependencyVersion {
            version: "1.0.0".to_owned(),
            lock_sha256: "a".repeat(64),
        },
    );
    let manifest = BuildManifest {
        theme: json!({}),
        layout: json!({}),
        ui_components: Vec::new(),
        features: Vec::new(),
        plugins: Vec::new(),
        dependency_versions: deps,
        settings: json!({}),
    };
    let envelope = BuildEnvelope {
        generation_id: GEN_1.to_owned(),
        build_kind: BuildKind::BuiltinSafe,
        built_at_ms: i64::try_from(CREATED_AT_MS).expect("timestamp fits i64"),
        contract_version: CONTRACT_VERSION.to_owned(),
        db_schema_min: 1,
        db_schema_max: schema_ver,
        build_metadata_version: 1,
        manifest,
    };
    let mut artifacts = BTreeMap::new();
    for part in ArtifactPart::ALL {
        artifacts.insert(
            part,
            canonical_artifact_bytes(part, &envelope.manifest).expect("canonical artifact"),
        );
    }
    let digest_sha256 = "b".repeat(64);
    let envelope_sha256 = canonical_envelope_sha256(&envelope).expect("envelope sha256");
    let pin = TrustedBuildPin::new(
        profile_id.as_str(),
        GEN_1,
        &digest_sha256,
        &envelope_sha256,
        1,
    )
    .expect("build pin");
    (
        PreparedBuild {
            digest_sha256,
            envelope,
            artifacts,
        },
        pin,
    )
}

fn create_frame(task_id: &str, op_key: &str, goal: &str) -> Vec<u8> {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": ATOMIC_METHOD_CREATE,
        "params": {
            "task_id": task_id,
            "goal": goal,
            "budget": {
                "max_usd_micros": 1000,
                "max_tokens": 100,
                "max_wall_time_ms": 5000,
                "max_steps": 5
            },
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode"
        },
        "operation_key": op_key,
        "params_schema_version": 1
    })
    .to_string()
    .into_bytes()
}

fn append_frame(
    task_id: &str,
    op_key: &str,
    entry_id: &str,
    step_index: u64,
    expected_task_version: u64,
    summary: &str,
) -> Vec<u8> {
    let entry = TaskJournalEntry {
        entry_id: entry_id.to_owned(),
        task_id: TaskId::new(task_id).expect("task id"),
        step_index,
        fencing_epoch: FencingEpoch::new(1),
        actor_role: ActorRole::Executor,
        summary: summary.to_owned(),
        artifacts: Vec::new(),
        verdict: None,
        timestamp_ms: CREATED_AT_MS,
    };
    let mut params = serde_json::to_value(entry).expect("serialize entry");
    params["expected_task_version"] = json!(expected_task_version);
    json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": ATOMIC_METHOD_APPEND_JOURNAL,
        "params": params,
        "operation_key": op_key,
        "params_schema_version": 1
    })
    .to_string()
    .into_bytes()
}

fn db_counts(db: &Path, pid: &ProfileId) -> (i64, i64, i64, i64, i64) {
    let mut storage = ProfileStorage::open(
        &StaticResolver {
            path: db.to_path_buf(),
        },
        pid.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen db");
    let counts = storage
        .with_transaction(|tx| {
            let tasks = tx
                .query_row("SELECT COUNT(*) FROM atomic_tasks;", &[])?
                .get_i64(0)?;
            let journal = tx
                .query_row("SELECT COUNT(*) FROM atomic_journal;", &[])?
                .get_i64(0)?;
            let receipts = tx
                .query_row("SELECT COUNT(*) FROM atomic_receipts;", &[])?
                .get_i64(0)?;
            let outbox = tx
                .query_row("SELECT COUNT(*) FROM atomic_outbox;", &[])?
                .get_i64(0)?;
            let budget = tx
                .query_row(
                    "SELECT remaining_units FROM atomic_budget WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            Ok((tasks, journal, receipts, outbox, budget))
        })
        .expect("query counts");
    storage.close().expect("close reopened db");
    counts
}

#[test]
fn size_acc_overflow_fails_closed() {
    let mut acc = SizeAcc::new();
    acc.add(usize::MAX);
    acc.add(1);
    assert_eq!(acc.finish(), None);
}

#[test]
fn protected_command_accounts_variable_sizes_and_enforces_exact_limits() {
    let tmp = TempDir::new("exact");
    let db = tmp.join("pd.db");
    let seq = PD_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = ProfileId::new(format!("prof-pd-sz-{seq}")).expect("profile id");
    let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("trusted context");

    // 1. SubmitAndMark payload_bytes reflects canonical_payload, preview, and vault_refs.
    let make_submit = |canonical_len: usize, preview: Option<&str>, refs: Vec<VaultRef>| {
        let budget = BudgetEnvelope {
            max_usd_micros: 100,
            max_tokens: 10,
            max_wall_time_ms: 1000,
            max_steps: 1,
        };
        ProtectedCommand::SubmitAndMark {
            input: Box::new(SubmitInput {
                ctx: ctx.clone(),
                canonical_payload: vec![b'x'; canonical_len],
                request: FinalAdmissionRequest {
                    channel: TrustedChannelFacts {
                        owner: OwnerContext {
                            user_id: OWNER.to_owned(),
                            profile_id: pid.as_str().to_owned(),
                            project_id: None,
                            membership_revision: 1,
                            peer_id: None,
                            is_owner_local: true,
                        },
                        profile_id: pid.clone(),
                        node_id: "node-1".to_owned(),
                        actor: TrustedActorBinding {
                            owner_user_id: OWNER.to_owned(),
                            profile_id: pid.as_str().to_owned(),
                            project_id: None,
                            session_id: "sess-1".to_owned(),
                            task_id: "task-1".to_owned(),
                            node_id: "node-1".to_owned(),
                            area_id: "area-1".to_owned(),
                            recipient_id: "rx-1".to_owned(),
                            executor_id: "ex-1".to_owned(),
                            executor_version: "1.0.0".to_owned(),
                            artifact_sha256: "c".repeat(64),
                        },
                    },
                    prepared: PreparedExecutorRequest {
                        origin: "https://local-test.example".to_owned(),
                        method: "POST".to_owned(),
                        path: "/local-test/protected/submit".to_owned(),
                        operation_intent: "submit:Synthetic".to_owned(),
                        body_sha256: "d".repeat(64),
                        target_kind: DispatchTargetKind::DomainHttp,
                        vault_refs: refs,
                        peer_scope: PeerTrustScope::OwnerLocalOnly,
                        input_field_hint: None,
                        input_text_preview: preview.map(str::to_owned),
                    },
                    expected: ExpectedOperationFacts {
                        origin: "https://local-test.example".to_owned(),
                        method: "POST".to_owned(),
                        path: "/local-test/protected/submit".to_owned(),
                        operation_intent: "submit:Synthetic".to_owned(),
                        body_sha256: "d".repeat(64),
                        sensitivity_class: Some(DataSensitivityClass::PersonalPii),
                        taint_level: Some(TaintLevel::CleanUserIntent),
                        taint_fact_present: true,
                        web_tainted: false,
                        peer_scope: PeerTrustScope::OwnerLocalOnly,
                        target_kind: DispatchTargetKind::DomainHttp,
                        required_trust: TrustLevel::L3,
                        egress_zone: EgressZone::AllowlistedExternal,
                    },
                    action_id: "act-1".to_owned(),
                    grant_id: "grant-1".to_owned(),
                    expected_grant_version: 1,
                    binding_id: "bind-1".to_owned(),
                    expected_binding_version: 1,
                    expected_policy: PolicyBinding {
                        generation: 1,
                        bundle_sha256: "e".repeat(64),
                    },
                    authority_revision: 1,
                    operation_key: OperationKey::new("opk-pd-submit-0000000001").expect("key"),
                    source: TrustedSource {
                        source_id: "src-1".to_owned(),
                        limit: budget,
                        started_at_ms: CREATED_AT_MS,
                        expires_at_ms: None,
                    },
                    tariff: TrustedTariff {
                        tariff_id: "tar-1".to_owned(),
                        tariff_version: 1,
                        max_price: budget,
                    },
                    request_budget: budget,
                    retry: None,
                    preflight: None,
                    deadline_ms: CREATED_AT_MS + 60_000,
                },
                freshness: TrustFreshness::Unverified,
                binding_anchor: BindingAnchor {
                    owner_id: OWNER.to_owned(),
                    profile_id: pid.as_str().to_owned(),
                    binding_id: "bind-1".to_owned(),
                    version: 1,
                    row_sequence: 1,
                    revoked: false,
                    revoked_at_ms: None,
                },
                expected_generation_id: GEN_1.to_owned(),
                expected_generation_epoch: 1,
            }),
            hmac_key: DestinationTrustHmacKey::from_raw_bytes([0x69; 32]).expect("hmac"),
            initial_bundle_version: "v1".to_owned(),
            initial_revocation_epoch: 1,
            now_ms: CREATED_AT_MS,
        }
    };
    let base_submit = make_submit(10, None, Vec::new()).payload_bytes();
    assert!(base_submit > 512);
    let vref = VaultRef::parse("vault://svc/item").expect("vault ref");
    let grown_submit = make_submit(110, Some("preview"), vec![vref.clone()]).payload_bytes();
    assert_eq!(
        grown_submit,
        base_submit + 100 + "preview".len() + vref.as_str().len()
    );

    // 2. Task* commands reuse prepared.declared_payload_bytes() + expected_generation_id.
    let handoff_frame = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": ATOMIC_METHOD_GET_HANDOFF,
        "params": { "task_id": "task-pd-small" }
    })
    .to_string()
    .into_bytes();
    let handoff_prep =
        prepare_get_handoff_frame(&handoff_frame, ctx.clone()).expect("prepare handoff");
    let handoff_expected = handoff_prep.declared_payload_bytes();
    assert_eq!(
        ProtectedCommand::TaskGetHandoff {
            prepared: Box::new(handoff_prep)
        }
        .payload_bytes(),
        handoff_expected
    );

    // 3. Real ProtectedDispatchService: exact limit commits, limit + 1 refuses with 0 writes.
    let mut storage = ProfileStorage::open(
        &StaticResolver { path: db.clone() },
        pid.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create db");
    let limits = AtomicLimits {
        initial_budget_units: 10,
        append_reserve_units: 1,
        ..AtomicLimits::default()
    };
    migrate_atomic(&mut storage, limits).expect("migrate atomic");
    let schema_ver = storage.build_info().schema_version;
    let (build1, pin1) = build_test_build(&pid, schema_ver);
    let authority = TrustedRecoveryAuthority::new(
        1,
        vec![pin1],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .expect("authority");
    let channel = RestoreChannel::new(pid.clone(), OWNER).expect("restore channel");
    storage
        .with_transaction(|tx| {
            migrate_domain_trust_bindings(tx)?;
            ensure_grant_schema(tx)?;
            ensure_budget_schema(tx, pid.as_str())?;
            migrate_dispatch_tx(tx)?;
            for method in [
                ATOMIC_METHOD_CREATE,
                ATOMIC_METHOD_APPEND_JOURNAL,
                ATOMIC_METHOD_GET_HANDOFF,
            ] {
                set_authority_tx(tx, OWNER, &pid, method, 1, false)?;
            }
            init_tx(tx, &channel, tmp.path(), &build1, &authority)?;
            let decision = boot_begin_tx(tx, &channel, tmp.path(), &authority)?;
            let state = confirm_boot_tx(
                tx,
                &channel,
                tmp.path(),
                GEN_1,
                decision.attempt_epoch,
                decision.attempt_sequence,
                &authority,
            )?;
            assert_eq!(state.generation_epoch, 1);
            Ok(())
        })
        .expect("seed protected db");

    let service = ProtectedDispatchService::new(
        storage,
        Arc::new(PolicyStore::new_in_memory()),
        Arc::new(InMemoryAuditSink::default()),
        Arc::new(StaticHmacResolver),
        Arc::new(SystemPolicyClock),
    )
    .expect("start protected service");

    let limit = DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES - ENTRY_OVERHEAD_BYTES;
    let create_base_op = "opk-pd-create-size-0001";
    let create_base = prepare_create_task_frame(
        &create_frame("task-pd-large", create_base_op, "g"),
        ctx.clone(),
        CREATED_AT_MS,
    )
    .expect("prepare base create");
    let c_base_total = create_base.declared_payload_bytes() + GEN_1.len();
    let c_delta = (limit - c_base_total) / 2;
    let c_rem = (limit - c_base_total) % 2;
    let c_ok_op = format!("{create_base_op}{}", "x".repeat(c_rem));
    let c_ok_goal = "g".repeat(1 + c_delta);
    let c_ok = prepare_create_task_frame(
        &create_frame("task-pd-large", &c_ok_op, &c_ok_goal),
        ctx.clone(),
        CREATED_AT_MS,
    )
    .expect("prepare exact create");
    let c_ok_cmd = ProtectedCommand::TaskCreate {
        prepared: Box::new(c_ok),
        expected_generation_id: GEN_1.to_owned(),
        expected_generation_epoch: 1,
        protected_access: None,
    };
    assert_eq!(c_ok_cmd.payload_bytes(), limit);
    assert!(matches!(
        service.submit(WorkClass::NewCommand, "task-create-ok", None, c_ok_cmd),
        SubmitOutcome::Committed { .. }
    ));

    let c_over_op = format!("{c_ok_op}z");
    let c_over = prepare_create_task_frame(
        &create_frame("task-pd-large", &c_over_op, &c_ok_goal),
        ctx.clone(),
        CREATED_AT_MS,
    )
    .expect("prepare over create");
    let c_over_cmd = ProtectedCommand::TaskCreate {
        prepared: Box::new(c_over),
        expected_generation_id: GEN_1.to_owned(),
        expected_generation_epoch: 1,
        protected_access: None,
    };
    assert_eq!(c_over_cmd.payload_bytes(), limit + 1);
    assert!(matches!(
        service.submit(WorkClass::NewCommand, "task-create-over", None, c_over_cmd),
        SubmitOutcome::RejectedPreAdmission(QueueError::SourceLimitExceeded)
    ));

    let small_create = prepare_create_task_frame(
        &create_frame("task-pd-append", "opk-pd-create-small-001", "goal"),
        ctx.clone(),
        CREATED_AT_MS,
    )
    .expect("prepare small create");
    service
        .task_create(small_create, GEN_1.to_owned(), 1, None)
        .expect("create append target");

    let append_base_op = "opk-pd-append-size-0001";
    let append_base = prepare_append_journal_frame(
        &append_frame("task-pd-append", append_base_op, "e-large", 1, 1, "s"),
        ctx.clone(),
    )
    .expect("prepare base append");
    let a_base_total = append_base.declared_payload_bytes() + GEN_1.len();
    let a_ok_summary = "s".repeat(1 + (limit - a_base_total));
    let a_ok = prepare_append_journal_frame(
        &append_frame(
            "task-pd-append",
            append_base_op,
            "e-large",
            1,
            1,
            &a_ok_summary,
        ),
        ctx.clone(),
    )
    .expect("prepare exact append");
    let a_ok_cmd = ProtectedCommand::TaskAppend {
        prepared: Box::new(a_ok),
        expected_generation_id: GEN_1.to_owned(),
        expected_generation_epoch: 1,
        protected_access: None,
    };
    assert_eq!(a_ok_cmd.payload_bytes(), limit);
    assert!(matches!(
        service.submit(WorkClass::NewCommand, "task-append-ok", None, a_ok_cmd),
        SubmitOutcome::Committed { .. }
    ));

    let a_over_op = format!("{append_base_op}z");
    let a_over = prepare_append_journal_frame(
        &append_frame("task-pd-append", &a_over_op, "e-over1", 2, 2, &a_ok_summary),
        ctx,
    )
    .expect("prepare over append");
    let a_over_cmd = ProtectedCommand::TaskAppend {
        prepared: Box::new(a_over),
        expected_generation_id: GEN_1.to_owned(),
        expected_generation_epoch: 1,
        protected_access: None,
    };
    assert_eq!(a_over_cmd.payload_bytes(), limit + 1);
    assert!(matches!(
        service.submit(WorkClass::NewCommand, "task-append-over", None, a_over_cmd),
        SubmitOutcome::RejectedPreAdmission(QueueError::SourceLimitExceeded)
    ));

    service.shutdown_drain().expect("shutdown service");
    // Only the two committed creates and the single exact-limit append persisted.
    assert_eq!(db_counts(&db, &pid), (2, 1, 3, 0, 9));
}
