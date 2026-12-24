//! Targeted SQLCipher tests for `storage::dispatch` (`#107` domain stage).
//!
//! All sender writes go through one real `ProfileWriter`/`StorageTx`. The local receiver is a
//! separate encrypted profile file with its own short transactions; no receiver work happens
//! inside a sender transaction.

#![allow(clippy::large_enum_variant, clippy::too_many_arguments)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::mesh_ops::FencingEpoch;
use guanxi_contract::rpc::DeliveryState;
use guanxi_contract::rpc::RpcId;
use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
use serde_json::{json, Value};

use crate::authorization::sha256_bytes;
use crate::rpc::ok_result_byte_budget;
use crate::storage::atomic::{
    migrate as migrate_atomic, prepare_append_journal_frame, seed_task_state, set_authority,
    set_budget_remaining, AtomicLimits, AtomicOutcome, AtomicProfile, TaskSeed, TrustedContext,
    ATOMIC_METHOD_APPEND_JOURNAL,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OpenMode, OperationKey, ProfileId, ProfileResolver,
    ProfileStorage, ProfileTxHandler, ProfileWriter, ResolvedProfile, SourceId, SqlValue,
    StorageConfig, StorageError, StorageKey, StorageTx, SubmitOutcome, WorkClass, WorkSpec,
    WriterCommand, WriterConfig, WriterHandle,
};

use super::{
    abort_confirmed_not_sent_tx, action_fingerprint, advance_epoch_tx, advance_generation_tx,
    deliver_marked_attempt, inspect_attempt_state_tx, inspect_events_page_tx, inspect_events_tx,
    mark_attempt_tx, migrate, reconcile_no_effect_tx, record_outcome_tx, recover_tx,
    register_event_tx, settle_ack_tx, AckDecision, AttemptDecision, AttemptView, CancelReservation,
    ConfirmedAck, CoverageOutcome, DispatchGuard, EpochDecision, EventCursor, EventFilter,
    EventSpec, EventStatus, FirstByteBarrier, FirstByteDelivery, MarkPossibleSendOutcome,
    MarkRequest, NoEffectReconciliation, NotSentProof, OutcomeDecision, OutcomeReport,
    ReconcileDecision, RegistrationOutcome, RetryCoverageRequest, SendObservation,
    UsageConfirmation, Verification,
};

const OWNER: &str = "owner-dispatch-1";
const KEY_BYTE: u8 = 0x61;
const RECV_KEY: u8 = 0x72;
const CHILD_DB: &str = "GUANXI_DISPATCH_CHILD_DB";
const CHILD_PROFILE: &str = "GUANXI_DISPATCH_CHILD_PROFILE";
const CHILD_KEY: &str = "GUANXI_DISPATCH_CHILD_KEY";
const CHILD_RECV_DB: &str = "GUANXI_DISPATCH_CHILD_RECV_DB";
const CHILD_RECV_PROFILE: &str = "GUANXI_DISPATCH_CHILD_RECV_PROFILE";
const CHILD_MODE: &str = "GUANXI_DISPATCH_CHILD_MODE";
const CHILD_EFFECT: &str = "GUANXI_DISPATCH_CHILD_EFFECT";
const CHILD_EVENT: &str = "GUANXI_DISPATCH_CHILD_EVENT";
const CHILD_OPKEY: &str = "GUANXI_DISPATCH_CHILD_OPKEY";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static CMD_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-disp-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temp dir {}: {err}", dir.display()),
            }
        }
        panic!("exhausted temp dir attempts");
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StaticResolver {
    path: PathBuf,
    key_byte: u8,
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes([self.key_byte; 32])?,
        })
    }
}

fn open_storage_key(path: &Path, pid: &ProfileId, mode: OpenMode, key: u8) -> ProfileStorage {
    ProfileStorage::open(
        &StaticResolver {
            path: path.to_path_buf(),
            key_byte: key,
        },
        pid.clone(),
        mode,
        StorageConfig::default(),
    )
    .expect("open sqlcipher profile")
}

#[derive(Clone, Debug)]
struct SeedEvent {
    task_id: String,
    chain_seq: u64,
    operation_key: String,
    event_id: String,
}

struct Seeded {
    tmp: TempDirGuard,
    db: PathBuf,
    pid: ProfileId,
    events: Vec<SeedEvent>,
}

fn seed_events(tag: &str, tasks: &[(&str, usize)]) -> Seeded {
    let tmp = TempDirGuard::new(tag);
    let db = tmp.join("sender.db");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = ProfileId::new(format!("prof-disp-{seq}")).expect("profile id");
    let ctx = TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx");
    let mut storage = open_storage_key(&db, &pid, OpenMode::CreateNew, KEY_BYTE);
    migrate_atomic(&mut storage, AtomicLimits::default()).expect("atomic migrate");
    for (task, _) in tasks {
        seed_task_state(
            &mut storage,
            OWNER,
            &TaskSeed::new(TaskId::new(*task).expect("task"), 1, true),
        )
        .expect("seed task");
    }
    set_authority(
        &mut storage,
        OWNER,
        &pid,
        ATOMIC_METHOD_APPEND_JOURNAL,
        1,
        false,
    )
    .expect("seed authority");
    set_budget_remaining(&mut storage, 500).expect("seed budget");
    storage.close().expect("close seeded");

    let storage = open_storage_key(&db, &pid, OpenMode::OpenExisting, KEY_BYTE);
    let atomic = AtomicProfile::start(storage, AdmissionGate::new(), WriterConfig::default())
        .expect("start atomic");
    for (task, count) in tasks {
        for step in 1..=*count {
            let op_key = format!("opk-disp-{tag}-{task}-{step:04}");
            let entry = TaskJournalEntry {
                entry_id: format!("j-{task}-{step}"),
                task_id: TaskId::new(*task).expect("task id"),
                step_index: step as u64,
                fencing_epoch: FencingEpoch::new(1),
                actor_role: ActorRole::Executor,
                summary: "synthetic dispatch test".to_owned(),
                artifacts: Vec::new(),
                verdict: None,
                timestamp_ms: 1_734_437_215_000 + step as u64,
            };
            let mut params = serde_json::to_value(&entry).expect("entry json");
            params["expected_task_version"] = json!(step as u64);
            let frame = json!({
                "jsonrpc": "2.0",
                "id": json!(step as u64),
                "method": ATOMIC_METHOD_APPEND_JOURNAL,
                "params": params,
                "operation_key": op_key,
                "params_schema_version": 1,
            })
            .to_string();
            let prepared =
                prepare_append_journal_frame(frame.as_bytes(), ctx.clone()).expect("prepare");
            let spec = WorkSpec {
                profile_id: pid.clone(),
                source_id: SourceId::trusted_core("dispatch-seed").expect("source"),
                work_class: WorkClass::NewCommand,
                operation_key: prepared.operation_key().clone(),
                ordering_key: None,
                coalesce: CoalescePolicy::None,
                deadline: None,
                extra_buffer_bytes: 0,
            };
            let outcome = atomic.submit_append_journal(
                spec,
                prepared,
                ok_result_byte_budget(Some(&RpcId::Number(step as u64))),
            );
            match outcome {
                AtomicOutcome::Committed { .. } => {}
                _ => panic!("seed append did not commit"),
            }
        }
    }
    let snap = atomic.snapshot().expect("atomic snapshot");
    let events: Vec<SeedEvent> = snap
        .outbox
        .iter()
        .map(|event| {
            let payload: Value = serde_json::from_str(&event.payload_json).expect("payload");
            let task_id = payload["task_id"].as_str().expect("task_id").to_owned();
            let chain_seq = payload["chain_seq"].as_u64().expect("chain_seq");
            SeedEvent {
                task_id,
                chain_seq,
                operation_key: format!(
                    "opk-disp-{tag}-{}-{chain_seq:04}",
                    payload["task_id"].as_str().expect("task")
                ),
                event_id: event.event_id.clone(),
            }
        })
        .collect();
    atomic.shutdown_drain().expect("shutdown atomic");
    Seeded {
        tmp,
        db,
        pid,
        events,
    }
}

fn find_event<'a>(seeded: &'a Seeded, task: &str, seq: u64) -> &'a SeedEvent {
    seeded
        .events
        .iter()
        .find(|event| event.task_id == task && event.chain_seq == seq)
        .expect("seed event")
}

fn test_action(recipient: &str, effect: &str) -> [u8; 32] {
    action_fingerprint(recipient, format!("action:{effect}").as_bytes())
}

#[derive(Clone)]
struct EventCfg {
    method: String,
    operation_key: String,
    event_id: String,
    chain_id: String,
    chain_seq: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    dedup_window_ms: u64,
    deadline_ms: u64,
    max_attempts: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    reserve_units: i64,
    fencing_epoch: u64,
    authority_revision: u64,
    policy_revision: u64,
}

fn cfg_for(
    event: &SeedEvent,
    tag: &str,
    _now_ms: u64,
    max_attempts: u32,
    deadline_ms: u64,
) -> EventCfg {
    let recipient = format!("local-recipient-{tag}");
    let effect_key = format!("effect-{tag}-{}-{}", event.task_id, event.chain_seq);
    EventCfg {
        method: ATOMIC_METHOD_APPEND_JOURNAL.to_owned(),
        operation_key: event.operation_key.clone(),
        event_id: event.event_id.clone(),
        chain_id: event.task_id.clone(),
        chain_seq: event.chain_seq,
        action_sha256: test_action(&recipient, &effect_key),
        recipient,
        billing_key: format!("billing-{tag}-{}", event.task_id),
        effect_key,
        dedup_window_ms: 10_000,
        deadline_ms,
        max_attempts,
        base_backoff_ms: 100,
        max_backoff_ms: 1_000,
        reserve_units: 1,
        fencing_epoch: 1,
        authority_revision: 1,
        policy_revision: 1,
    }
}

#[derive(Clone)]
struct Facts {
    owner_id: String,
    profile_id: String,
    method: String,
    fencing_epoch: u64,
    authority_revision: u64,
    policy_revision: u64,
    generation: u64,
    authorized: bool,
    chain_verified: bool,
    policy_current: bool,
    coverage_enabled: bool,
    coverage_until_ms: u64,
    fail_confirm_once: bool,
    crash_in_mark: bool,
    expected_recipient: Option<String>,
    expected_action: Option<[u8; 32]>,
    expected_effect: Option<String>,
    expected_billing: Option<String>,
    last_prior_outcome_ambiguous: Option<bool>,
}

impl Facts {
    fn new(pid: &ProfileId) -> Self {
        Self {
            owner_id: OWNER.to_owned(),
            profile_id: pid.as_str().to_owned(),
            method: ATOMIC_METHOD_APPEND_JOURNAL.to_owned(),
            fencing_epoch: 1,
            authority_revision: 1,
            policy_revision: 1,
            generation: 1,
            authorized: true,
            chain_verified: true,
            policy_current: true,
            coverage_enabled: false,
            coverage_until_ms: 0,
            fail_confirm_once: false,
            crash_in_mark: false,
            expected_recipient: None,
            expected_action: None,
            expected_effect: None,
            expected_billing: None,
            last_prior_outcome_ambiguous: None,
        }
    }
}

struct TestGuard {
    facts: Arc<Mutex<Facts>>,
}

fn query_count(tx: &StorageTx<'_>, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    tx.query_row(sql, params)?.get_i64(0)
}

impl DispatchGuard for TestGuard {
    fn verify_attempt(
        &mut self,
        tx: &mut StorageTx<'_>,
        facts: &super::AttemptFacts<'_>,
    ) -> Result<Verification, StorageError> {
        let f = {
            let mut guard = self.facts.lock().unwrap_or_else(|e| e.into_inner());
            guard.last_prior_outcome_ambiguous = Some(facts.prior_outcome_ambiguous);
            guard.clone()
        };
        let scope = [
            SqlValue::Text(f.owner_id.clone()),
            SqlValue::Text(f.profile_id.clone()),
            SqlValue::Text(f.method.clone()),
        ];
        let rows = query_count(
            tx,
            "SELECT COUNT(*) FROM atomic_authority
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
            &scope,
        )?;
        if rows != 1 {
            return Ok(Verification::Denied("policy_denied"));
        }
        let row = tx.query_row(
            "SELECT revision, revoked FROM atomic_authority
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3;",
            &scope,
        )?;
        if row.get_i64(0)? != f.authority_revision as i64 || row.get_i64(1)? != 0 {
            return Ok(Verification::Denied("policy_denied"));
        }
        if !f.authorized {
            return Ok(Verification::Denied("not_authorized"));
        }
        if !f.chain_verified {
            return Ok(Verification::Denied("chain_unverified"));
        }
        if !f.policy_current {
            return Ok(Verification::Denied("policy_stale"));
        }
        if facts.fencing_epoch != f.fencing_epoch
            || facts.authority_revision != f.authority_revision
            || facts.policy_revision != f.policy_revision
            || facts.generation != f.generation
        {
            return Ok(Verification::Denied("stale_revision"));
        }
        if let Some(expected) = &f.expected_recipient {
            if facts.recipient != expected {
                return Ok(Verification::Denied("params_mismatch"));
            }
        }
        if let Some(expected) = f.expected_action {
            if facts.action_sha256 != expected {
                return Ok(Verification::Denied("params_mismatch"));
            }
        }
        if let Some(expected) = &f.expected_effect {
            if facts.effect_key != expected {
                return Ok(Verification::Denied("params_mismatch"));
            }
        }
        if let Some(expected) = &f.expected_billing {
            if facts.billing_key != expected {
                return Ok(Verification::Denied("params_mismatch"));
            }
        }
        Ok(Verification::Verified)
    }

    fn mark_possible_send(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &super::MarkPossibleSend<'_>,
    ) -> Result<MarkPossibleSendOutcome, StorageError> {
        let f = self.facts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if !f.authorized || !f.chain_verified || !f.policy_current {
            return Ok(MarkPossibleSendOutcome::Denied("not_authorized"));
        }
        let balance = query_count(
            tx,
            "SELECT remaining_units FROM test_dispatch_balance WHERE singleton_id = 1;",
            &[],
        )?;
        if balance < request.reserve_units {
            return Ok(MarkPossibleSendOutcome::Denied("insufficient_reserve"));
        }
        let reservation_id = format!("rsv:{}", request.event_id);
        let existing = query_count(
            tx,
            "SELECT COUNT(*) FROM test_dispatch_ledger WHERE reservation_id = ?1;",
            &[SqlValue::Text(reservation_id.clone())],
        )?;
        if existing != 0 {
            return Err(StorageError::TransactionFailed(
                "duplicate synthetic reservation".to_owned(),
            ));
        }
        let updated = tx.execute(
            "UPDATE test_dispatch_balance SET remaining_units = remaining_units - ?1
             WHERE singleton_id = 1 AND remaining_units >= ?1;",
            &[SqlValue::Integer(request.reserve_units)],
        )?;
        if updated != 1 {
            return Ok(MarkPossibleSendOutcome::Denied("insufficient_reserve"));
        }
        tx.execute(
            "INSERT INTO test_dispatch_ledger (
                reservation_id, owner_id, profile_id, method, operation_key, units, state,
                charged_units, confirmation_id, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'held', 0, NULL, ?7);",
            &[
                SqlValue::Text(reservation_id.clone()),
                SqlValue::Text(request.owner_id.to_owned()),
                SqlValue::Text(request.profile_id.to_owned()),
                SqlValue::Text(request.method.to_owned()),
                SqlValue::Text(request.operation_key.to_owned()),
                SqlValue::Integer(request.reserve_units),
                SqlValue::Integer(request.now_ms as i64),
            ],
        )?;
        if f.crash_in_mark {
            std::process::exit(86);
        }
        Ok(MarkPossibleSendOutcome::Marked {
            reservation_id,
            reservation_units: request.reserve_units,
        })
    }

    fn check_coverage(
        &mut self,
        _tx: &mut StorageTx<'_>,
        request: &RetryCoverageRequest<'_>,
    ) -> Result<CoverageOutcome, StorageError> {
        let f = self.facts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if f.coverage_enabled {
            Ok(CoverageOutcome::Covered {
                reservation_id: request.reservation_id.to_owned(),
                effect_key: request.effect_key.to_owned(),
                billing_key: request.billing_key.to_owned(),
                dedup_until_ms: f.coverage_until_ms,
            })
        } else {
            Ok(CoverageOutcome::NotCovered("coverage_missing"))
        }
    }

    fn confirm_usage(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &UsageConfirmation<'_>,
    ) -> Result<(), StorageError> {
        {
            let mut f = self.facts.lock().unwrap_or_else(|e| e.into_inner());
            if f.fail_confirm_once {
                f.fail_confirm_once = false;
                return Err(StorageError::TransactionFailed(
                    "synthetic confirmation save failure".to_owned(),
                ));
            }
        }
        let scope = [
            SqlValue::Text(request.owner_id.to_owned()),
            SqlValue::Text(request.profile_id.to_owned()),
            SqlValue::Text(request.method.to_owned()),
            SqlValue::Text(request.operation_key.to_owned()),
        ];
        let held = query_count(
            tx,
            "SELECT COUNT(*) FROM test_dispatch_ledger
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4
               AND state = 'held';",
            &scope,
        )?;
        if held == 1 {
            let row = tx.query_row(
                "SELECT reservation_id, units FROM test_dispatch_ledger
                 WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4
                   AND state = 'held';",
                &scope,
            )?;
            let reservation_id = row.get_text(0)?.to_owned();
            let units = row.get_i64(1)?;
            let updated = tx.execute(
                "UPDATE test_dispatch_ledger
                 SET state = 'settled', charged_units = ?1, confirmation_id = ?2, updated_ms = ?3
                 WHERE reservation_id = ?4 AND state = 'held';",
                &[
                    SqlValue::Integer(request.actual_units),
                    SqlValue::Text(request.confirmation_id.to_owned()),
                    SqlValue::Integer(request.now_ms as i64),
                    SqlValue::Text(reservation_id),
                ],
            )?;
            if updated != 1 {
                return Err(StorageError::TransactionFailed(
                    "synthetic confirm race".to_owned(),
                ));
            }
            let balance = tx.query_row(
                "SELECT remaining_units FROM test_dispatch_balance WHERE singleton_id = 1;",
                &[],
            )?;
            let remaining = balance.get_i64(0)? + units - request.actual_units;
            if remaining < 0 {
                return Err(StorageError::TransactionFailed(
                    "synthetic ledger underflow".to_owned(),
                ));
            }
            tx.execute(
                "UPDATE test_dispatch_balance
                 SET remaining_units = ?1, total_charged = total_charged + ?2,
                     charge_count = charge_count + 1
                 WHERE singleton_id = 1;",
                &[
                    SqlValue::Integer(remaining),
                    SqlValue::Integer(request.actual_units),
                ],
            )?;
            return Ok(());
        }
        let already = query_count(
            tx,
            "SELECT COUNT(*) FROM test_dispatch_ledger
             WHERE owner_id = ?1 AND profile_id = ?2 AND method = ?3 AND operation_key = ?4
               AND state = 'settled' AND confirmation_id = ?5;",
            &[
                SqlValue::Text(request.owner_id.to_owned()),
                SqlValue::Text(request.profile_id.to_owned()),
                SqlValue::Text(request.method.to_owned()),
                SqlValue::Text(request.operation_key.to_owned()),
                SqlValue::Text(request.confirmation_id.to_owned()),
            ],
        )?;
        if already == 1 {
            return Ok(());
        }
        Err(StorageError::TransactionFailed(
            "synthetic confirm conflict".to_owned(),
        ))
    }

    fn cancel_reservation(
        &mut self,
        tx: &mut StorageTx<'_>,
        request: &CancelReservation<'_>,
    ) -> Result<(), StorageError> {
        let scope = [
            SqlValue::Text(request.reservation_id.to_owned()),
            SqlValue::Text(request.owner_id.to_owned()),
            SqlValue::Text(request.profile_id.to_owned()),
            SqlValue::Text(request.method.to_owned()),
            SqlValue::Text(request.operation_key.to_owned()),
        ];
        let rows = query_count(
            tx,
            "SELECT COUNT(*) FROM test_dispatch_ledger
             WHERE reservation_id = ?1 AND owner_id = ?2 AND profile_id = ?3 AND method = ?4
               AND operation_key = ?5;",
            &scope,
        )?;
        if rows != 1 {
            return Err(StorageError::TransactionFailed(
                "synthetic reservation missing".to_owned(),
            ));
        }
        let row = tx.query_row(
            "SELECT state, units FROM test_dispatch_ledger
             WHERE reservation_id = ?1 AND owner_id = ?2 AND profile_id = ?3 AND method = ?4
               AND operation_key = ?5;",
            &scope,
        )?;
        let state = row.get_text(0)?;
        if state == "released" {
            return Ok(());
        }
        if state != "held" {
            return Err(StorageError::TransactionFailed(
                "synthetic cancel conflict".to_owned(),
            ));
        }
        let units = row.get_i64(1)?;
        tx.execute(
            "UPDATE test_dispatch_ledger SET state = 'released', updated_ms = ?1
             WHERE reservation_id = ?2 AND state = 'held';",
            &[
                SqlValue::Integer(request.now_ms as i64),
                SqlValue::Text(request.reservation_id.to_owned()),
            ],
        )?;
        tx.execute(
            "UPDATE test_dispatch_balance SET remaining_units = remaining_units + ?1
             WHERE singleton_id = 1;",
            &[SqlValue::Integer(units)],
        )?;
        Ok(())
    }
}

struct RegCmd {
    cfg: EventCfg,
    expected_generation: u64,
    now_ms: u64,
}

struct MarkCmd {
    method: String,
    operation_key: String,
    event_id: String,
    executor_id: String,
    fencing_epoch: u64,
    authority_revision: u64,
    policy_revision: u64,
    expected_generation: u64,
    expected_attempt: u64,
    expected_deadline_ms: u64,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    lease_ms: u64,
    now_ms: u64,
}

struct OutcomeCmd {
    method: String,
    operation_key: String,
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    observation: SendObservation,
    now_ms: u64,
}

struct AckCmd {
    method: String,
    operation_key: String,
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    reservation_id: String,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    confirmation_id: String,
    result_sha256: [u8; 32],
    actual_units: i64,
    now_ms: u64,
}

struct ReconcileCmd {
    method: String,
    operation_key: String,
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    reservation_id: String,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    reconciliation_id: String,
    now_ms: u64,
}

enum TestCmd {
    Register(RegCmd),
    Mark(MarkCmd),
    Abort {
        method: String,
        operation_key: String,
        proof: NotSentProof,
        now_ms: u64,
    },
    Outcome(OutcomeCmd),
    Ack(AckCmd),
    Reconcile(ReconcileCmd),
    Recover {
        now_ms: u64,
        limit: u32,
    },
    Inspect {
        limit: u32,
    },
    AttemptState {
        event_id: String,
        attempt_no: u64,
    },
    SetAuthority {
        revision: u64,
        revoked: bool,
    },
    AdvanceGeneration {
        expected: u64,
        new: u64,
        now_ms: u64,
    },
    AdvanceEpoch {
        method: String,
        operation_key: String,
        event_id: String,
        expected: u64,
        new: u64,
        now_ms: u64,
    },
}

impl WriterCommand for TestCmd {
    fn payload_bytes(&self) -> usize {
        512
    }
}

enum TestOutput {
    Registration(RegistrationOutcome),
    Mark(AttemptDecision),
    Abort(super::AbortDecision),
    Outcome(OutcomeDecision),
    Ack(AckDecision),
    Reconcile(ReconcileDecision),
    Recovered(u32),
    Events(Vec<EventStatus>),
    AttemptState(Option<String>),
    Epoch(EpochDecision),
}

struct TestHandler {
    ctx: TrustedContext,
    guard: TestGuard,
}

impl ProfileTxHandler for TestHandler {
    type Command = TestCmd;
    type Output = TestOutput;

    fn execute_tx(
        &mut self,
        tx: &mut StorageTx<'_>,
        cmd: TestCmd,
    ) -> Result<TestOutput, StorageError> {
        match cmd {
            TestCmd::Register(cmd) => {
                let spec = EventSpec {
                    method: &cmd.cfg.method,
                    operation_key: &cmd.cfg.operation_key,
                    event_id: &cmd.cfg.event_id,
                    chain_id: &cmd.cfg.chain_id,
                    chain_seq: cmd.cfg.chain_seq,
                    recipient: &cmd.cfg.recipient,
                    action_sha256: cmd.cfg.action_sha256,
                    effect_key: &cmd.cfg.effect_key,
                    billing_key: &cmd.cfg.billing_key,
                    dedup_window_ms: cmd.cfg.dedup_window_ms,
                    deadline_ms: cmd.cfg.deadline_ms,
                    max_attempts: cmd.cfg.max_attempts,
                    base_backoff_ms: cmd.cfg.base_backoff_ms,
                    max_backoff_ms: cmd.cfg.max_backoff_ms,
                    reserve_units: cmd.cfg.reserve_units,
                    fencing_epoch: cmd.cfg.fencing_epoch,
                    authority_revision: cmd.cfg.authority_revision,
                    policy_revision: cmd.cfg.policy_revision,
                    expected_generation: cmd.expected_generation,
                    now_ms: cmd.now_ms,
                };
                Ok(TestOutput::Registration(register_event_tx(
                    tx, &self.ctx, &spec,
                )?))
            }
            TestCmd::Mark(cmd) => {
                let req = MarkRequest {
                    method: &cmd.method,
                    operation_key: &cmd.operation_key,
                    event_id: &cmd.event_id,
                    executor_id: &cmd.executor_id,
                    fencing_epoch: cmd.fencing_epoch,
                    authority_revision: cmd.authority_revision,
                    policy_revision: cmd.policy_revision,
                    expected_generation: cmd.expected_generation,
                    expected_attempt: cmd.expected_attempt,
                    expected_deadline_ms: cmd.expected_deadline_ms,
                    recipient: &cmd.recipient,
                    action_sha256: cmd.action_sha256,
                    effect_key: &cmd.effect_key,
                    billing_key: &cmd.billing_key,
                    lease_ms: cmd.lease_ms,
                    now_ms: cmd.now_ms,
                };
                Ok(TestOutput::Mark(mark_attempt_tx(
                    tx,
                    &self.ctx,
                    &mut self.guard,
                    &req,
                )?))
            }
            TestCmd::Abort {
                method,
                operation_key,
                proof,
                now_ms,
            } => Ok(TestOutput::Abort(abort_confirmed_not_sent_tx(
                tx,
                &self.ctx,
                &method,
                &operation_key,
                proof,
                &mut self.guard,
                now_ms,
            )?)),
            TestCmd::Outcome(cmd) => {
                let report = OutcomeReport {
                    method: &cmd.method,
                    operation_key: &cmd.operation_key,
                    event_id: &cmd.event_id,
                    attempt_id: &cmd.attempt_id,
                    attempt_no: cmd.attempt_no,
                    executor_id: &cmd.executor_id,
                    fencing_epoch: cmd.fencing_epoch,
                    observation: cmd.observation,
                };
                Ok(TestOutput::Outcome(record_outcome_tx(
                    tx,
                    &self.ctx,
                    &mut self.guard,
                    &report,
                    cmd.now_ms,
                )?))
            }
            TestCmd::Ack(cmd) => {
                let ack = ConfirmedAck {
                    method: &cmd.method,
                    operation_key: &cmd.operation_key,
                    event_id: &cmd.event_id,
                    attempt_id: &cmd.attempt_id,
                    attempt_no: cmd.attempt_no,
                    executor_id: &cmd.executor_id,
                    fencing_epoch: cmd.fencing_epoch,
                    reservation_id: &cmd.reservation_id,
                    recipient: &cmd.recipient,
                    action_sha256: cmd.action_sha256,
                    effect_key: &cmd.effect_key,
                    billing_key: &cmd.billing_key,
                    confirmation_id: &cmd.confirmation_id,
                    result_sha256: cmd.result_sha256,
                    actual_units: cmd.actual_units,
                };
                Ok(TestOutput::Ack(settle_ack_tx(
                    tx,
                    &self.ctx,
                    &mut self.guard,
                    &ack,
                    cmd.now_ms,
                )?))
            }
            TestCmd::Reconcile(cmd) => {
                let rec = NoEffectReconciliation {
                    method: &cmd.method,
                    operation_key: &cmd.operation_key,
                    event_id: &cmd.event_id,
                    attempt_id: &cmd.attempt_id,
                    attempt_no: cmd.attempt_no,
                    executor_id: &cmd.executor_id,
                    fencing_epoch: cmd.fencing_epoch,
                    reservation_id: &cmd.reservation_id,
                    recipient: &cmd.recipient,
                    action_sha256: cmd.action_sha256,
                    effect_key: &cmd.effect_key,
                    billing_key: &cmd.billing_key,
                    reconciliation_id: &cmd.reconciliation_id,
                };
                Ok(TestOutput::Reconcile(reconcile_no_effect_tx(
                    tx,
                    &self.ctx,
                    &mut self.guard,
                    &rec,
                    cmd.now_ms,
                )?))
            }
            TestCmd::Recover { now_ms, limit } => Ok(TestOutput::Recovered(recover_tx(
                tx, &self.ctx, now_ms, limit,
            )?)),
            TestCmd::Inspect { limit } => {
                Ok(TestOutput::Events(inspect_events_tx(tx, &self.ctx, limit)?))
            }
            TestCmd::AttemptState {
                event_id,
                attempt_no,
            } => Ok(TestOutput::AttemptState(inspect_attempt_state_tx(
                tx, &self.ctx, &event_id, attempt_no,
            )?)),
            TestCmd::SetAuthority { revision, revoked } => {
                crate::storage::atomic::set_authority_tx(
                    tx,
                    self.ctx.owner_id(),
                    self.ctx.profile_id(),
                    ATOMIC_METHOD_APPEND_JOURNAL,
                    revision,
                    revoked,
                )?;
                Ok(TestOutput::Epoch(EpochDecision::Advanced))
            }
            TestCmd::AdvanceGeneration {
                expected,
                new,
                now_ms,
            } => Ok(TestOutput::Epoch(advance_generation_tx(
                tx, &self.ctx, expected, new, now_ms,
            )?)),
            TestCmd::AdvanceEpoch {
                method,
                operation_key,
                event_id,
                expected,
                new,
                now_ms,
            } => Ok(TestOutput::Epoch(advance_epoch_tx(
                tx,
                &self.ctx,
                &method,
                &operation_key,
                &event_id,
                expected,
                new,
                now_ms,
            )?)),
        }
    }
}

fn init_test_ledger(storage: &mut ProfileStorage) -> Result<(), StorageError> {
    storage.with_transaction(|tx| {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS test_dispatch_ledger (
                reservation_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                profile_id TEXT NOT NULL,
                method TEXT NOT NULL,
                operation_key TEXT NOT NULL,
                units INTEGER NOT NULL CHECK (units >= 0),
                state TEXT NOT NULL CHECK (state IN ('held', 'settled', 'released')),
                charged_units INTEGER NOT NULL CHECK (charged_units >= 0),
                confirmation_id TEXT,
                updated_ms INTEGER NOT NULL CHECK (updated_ms >= 0)
            ) STRICT;",
            &[],
        )?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS test_dispatch_balance (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                remaining_units INTEGER NOT NULL CHECK (remaining_units >= 0),
                total_charged INTEGER NOT NULL CHECK (total_charged >= 0),
                charge_count INTEGER NOT NULL CHECK (charge_count >= 0)
            ) STRICT;",
            &[],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO test_dispatch_balance (
                singleton_id, remaining_units, total_charged, charge_count
             ) VALUES (1, 100, 0, 0);",
            &[],
        )?;
        Ok(())
    })
}

struct TestWriter {
    writer: Option<ProfileWriter<TestCmd, TestOutput>>,
    handle: WriterHandle<TestCmd, TestOutput>,
    pid: ProfileId,
}

impl TestWriter {
    fn start(storage: ProfileStorage, pid: ProfileId, facts: Arc<Mutex<Facts>>) -> Self {
        let handler = TestHandler {
            ctx: TrustedContext::new(OWNER, pid.clone(), 1).expect("ctx"),
            guard: TestGuard { facts },
        };
        let writer = ProfileWriter::spawn(
            storage,
            handler,
            AdmissionGate::new(),
            WriterConfig::default(),
        )
        .expect("spawn dispatch writer");
        let handle = writer.handle();
        Self {
            writer: Some(writer),
            handle,
            pid,
        }
    }

    fn submit_result(
        &self,
        cmd: TestCmd,
        work_class: WorkClass,
    ) -> Result<TestOutput, StorageError> {
        let seq = CMD_SEQ.fetch_add(1, Ordering::Relaxed);
        let op_key = OperationKey::new(format!("dispatch-cmd-{seq}")).expect("op key");
        let spec = WorkSpec {
            profile_id: self.pid.clone(),
            source_id: SourceId::trusted_core("dispatch-test").expect("source"),
            work_class,
            operation_key: op_key,
            ordering_key: None,
            coalesce: CoalescePolicy::None,
            deadline: None,
            extra_buffer_bytes: 0,
        };
        let bytes = cmd.payload_bytes();
        let permit = self.handle.try_reserve(spec, bytes).expect("reserve");
        let handle = self.handle.submit_reserved(permit, cmd).expect("submit");
        match handle.wait() {
            SubmitOutcome::Committed { value, .. } => Ok(value),
            SubmitOutcome::RolledBackBeforeCommit { error, .. } => Err(error),
            SubmitOutcome::RejectedPreAdmission(err) => panic!("rejected: {err}"),
            SubmitOutcome::CancelledBeforeStart { reason, .. } => panic!("cancelled: {reason:?}"),
            SubmitOutcome::UncertainOutcome { reason, .. } => panic!("uncertain: {reason:?}"),
        }
    }

    fn submit(&self, cmd: TestCmd, work_class: WorkClass) -> TestOutput {
        self.submit_result(cmd, work_class).expect("writer commit")
    }

    fn shutdown(mut self) -> Result<(), StorageError> {
        match self.writer.take() {
            Some(writer) => writer.shutdown_drain(),
            None => Ok(()),
        }
    }
}

#[derive(Clone, Debug)]
struct AckData {
    confirmation_id: String,
    result_sha256: [u8; 32],
    actual_units: i64,
}

fn receiver_result_digest(cfg: &EventCfg) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"dispatch-test-result\0");
    buf.extend_from_slice(cfg.effect_key.as_bytes());
    buf.extend_from_slice(&cfg.action_sha256);
    sha256_bytes(&buf)
}

fn receiver_ack_for(cfg: &EventCfg) -> AckData {
    AckData {
        confirmation_id: format!("conf:{}", cfg.effect_key),
        result_sha256: receiver_result_digest(cfg),
        actual_units: 1,
    }
}

struct TestBarrier {
    allow: bool,
    reason: &'static str,
}

impl FirstByteBarrier for TestBarrier {
    fn allow_first_byte(&mut self, _view: &AttemptView<'_>) -> Result<(), &'static str> {
        if self.allow {
            Ok(())
        } else {
            Err(self.reason)
        }
    }
}

#[derive(Clone, Copy)]
enum ReceiverBehavior {
    Accept,
    TempReject { retry_after_ms: u64 },
    PermReject,
}

enum ReceiverOutcome {
    Applied(AckData),
    Duplicate(AckData),
    Rejected {
        retryable: bool,
        retry_after_ms: u64,
    },
    StaleEpoch,
    UnsafeDuplicate,
}

struct LocalReceiver {
    storage: ProfileStorage,
}

impl LocalReceiver {
    fn create(path: &Path, pid: ProfileId, epoch: u64) -> Self {
        let mut storage = open_storage_key(path, &pid, OpenMode::CreateNew, RECV_KEY);
        storage
            .with_transaction(|tx| {
                tx.execute(
                    "CREATE TABLE recv_state (
                        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                        epoch INTEGER NOT NULL CHECK (epoch >= 1),
                        applied_count INTEGER NOT NULL CHECK (applied_count >= 0),
                        charge_count INTEGER NOT NULL CHECK (charge_count >= 0),
                        delivery_count INTEGER NOT NULL CHECK (delivery_count >= 0)
                    ) STRICT;",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE recv_effects (
                        effect_key TEXT PRIMARY KEY,
                        billing_key TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        attempt_id TEXT NOT NULL,
                        epoch INTEGER NOT NULL CHECK (epoch >= 1),
                        confirmation_id TEXT NOT NULL,
                        result_sha256 BLOB NOT NULL CHECK (length(result_sha256) = 32),
                        dedup_until_ms INTEGER NOT NULL CHECK (dedup_until_ms >= 0)
                    ) STRICT;",
                    &[],
                )?;
                tx.execute(
                    "CREATE TABLE recv_applied_log (
                        applied_seq INTEGER PRIMARY KEY,
                        effect_key TEXT NOT NULL UNIQUE
                    ) STRICT;",
                    &[],
                )?;
                tx.execute(
                    "INSERT INTO recv_state (singleton_id, epoch, applied_count, charge_count, delivery_count)
                     VALUES (1, ?1, 0, 0, 0);",
                    &[SqlValue::Integer(epoch as i64)],
                )?;
                Ok(())
            })
            .expect("create receiver schema");
        Self { storage }
    }

    fn open(path: &Path, pid: ProfileId) -> Self {
        let storage = open_storage_key(path, &pid, OpenMode::OpenExisting, RECV_KEY);
        Self { storage }
    }

    fn close(self) -> Result<(), StorageError> {
        self.storage.close()
    }

    fn set_epoch(&mut self, epoch: u64) -> Result<(), StorageError> {
        self.storage.with_transaction(|tx| {
            let row = tx.query_row("SELECT epoch FROM recv_state WHERE singleton_id = 1;", &[])?;
            if row.get_i64(0)? >= epoch as i64 {
                return Ok(());
            }
            tx.execute(
                "UPDATE recv_state SET epoch = ?1 WHERE singleton_id = 1;",
                &[SqlValue::Integer(epoch as i64)],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    fn receive(
        &mut self,
        view: &AttemptView<'_>,
        now_ms: u64,
        dedup_window_ms: u64,
        behavior: ReceiverBehavior,
    ) -> Result<ReceiverOutcome, StorageError> {
        let mut outcome = ReceiverOutcome::UnsafeDuplicate;
        self.storage.with_transaction(|tx| {
            tx.execute(
                "UPDATE recv_state SET delivery_count = delivery_count + 1 WHERE singleton_id = 1;",
                &[],
            )?;
            let epoch_row =
                tx.query_row("SELECT epoch FROM recv_state WHERE singleton_id = 1;", &[])?;
            let current_epoch = epoch_row.get_i64(0)? as u64;
            if view.fencing_epoch < current_epoch {
                outcome = ReceiverOutcome::StaleEpoch;
                return Ok(());
            }
            if view.fencing_epoch > current_epoch {
                tx.execute(
                    "UPDATE recv_state SET epoch = ?1 WHERE singleton_id = 1;",
                    &[SqlValue::Integer(view.fencing_epoch as i64)],
                )?;
            }
            match behavior {
                ReceiverBehavior::TempReject { retry_after_ms } => {
                    outcome = ReceiverOutcome::Rejected {
                        retryable: true,
                        retry_after_ms,
                    };
                    return Ok(());
                }
                ReceiverBehavior::PermReject => {
                    outcome = ReceiverOutcome::Rejected {
                        retryable: false,
                        retry_after_ms: 0,
                    };
                    return Ok(());
                }
                ReceiverBehavior::Accept => {}
            }
            let existing = query_count(
                tx,
                "SELECT COUNT(*) FROM recv_effects WHERE effect_key = ?1;",
                &[SqlValue::Text(view.effect_key.to_owned())],
            )?;
            if existing == 1 {
                let row = tx.query_row(
                    "SELECT billing_key, epoch, confirmation_id, result_sha256, dedup_until_ms
                     FROM recv_effects WHERE effect_key = ?1;",
                    &[SqlValue::Text(view.effect_key.to_owned())],
                )?;
                let billing = row.get_text(0)?.to_owned();
                let stored_epoch = row.get_i64(1)?;
                let confirmation_id = row.get_text(2)?.to_owned();
                let digest = match row.get(3) {
                    Some(SqlValue::Blob(bytes)) if bytes.len() == 32 => {
                        let mut out = [0u8; 32];
                        out.copy_from_slice(bytes);
                        out
                    }
                    _ => {
                        return Err(StorageError::TransactionFailed(
                            "bad receiver digest".to_owned(),
                        ))
                    }
                };
                let until = row.get_i64(4)?;
                if stored_epoch > view.fencing_epoch as i64 {
                    outcome = ReceiverOutcome::StaleEpoch;
                } else if billing == view.billing_key && (now_ms as i64) < until {
                    outcome = ReceiverOutcome::Duplicate(AckData {
                        confirmation_id,
                        result_sha256: digest,
                        actual_units: 1,
                    });
                } else {
                    outcome = ReceiverOutcome::UnsafeDuplicate;
                }
                return Ok(());
            }
            let mut digest_buf = Vec::new();
            digest_buf.extend_from_slice(b"dispatch-test-result\0");
            digest_buf.extend_from_slice(view.effect_key.as_bytes());
            digest_buf.extend_from_slice(&view.action_sha256);
            let digest = sha256_bytes(&digest_buf);
            let confirmation_id = format!("conf:{}", view.effect_key);
            let until = now_ms.checked_add(dedup_window_ms).ok_or_else(|| {
                StorageError::TransactionFailed("receiver time overflow".to_owned())
            })?;
            tx.execute(
                "INSERT INTO recv_effects (
                    effect_key, billing_key, event_id, attempt_id, epoch,
                    confirmation_id, result_sha256, dedup_until_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
                &[
                    SqlValue::Text(view.effect_key.to_owned()),
                    SqlValue::Text(view.billing_key.to_owned()),
                    SqlValue::Text(view.event_id.to_owned()),
                    SqlValue::Text(view.attempt_id.to_owned()),
                    SqlValue::Integer(view.fencing_epoch as i64),
                    SqlValue::Text(confirmation_id.clone()),
                    SqlValue::Blob(digest.to_vec()),
                    SqlValue::Integer(until as i64),
                ],
            )?;
            let row = tx.query_row(
                "SELECT applied_count FROM recv_state WHERE singleton_id = 1;",
                &[],
            )?;
            let next_seq = row.get_i64(0)? + 1;
            tx.execute(
                "UPDATE recv_state
                 SET applied_count = applied_count + 1, charge_count = charge_count + 1
                 WHERE singleton_id = 1;",
                &[],
            )?;
            tx.execute(
                "INSERT INTO recv_applied_log (applied_seq, effect_key) VALUES (?1, ?2);",
                &[
                    SqlValue::Integer(next_seq),
                    SqlValue::Text(view.effect_key.to_owned()),
                ],
            )?;
            outcome = ReceiverOutcome::Applied(AckData {
                confirmation_id,
                result_sha256: digest,
                actual_units: 1,
            });
            Ok(())
        })?;
        Ok(outcome)
    }

    fn counters(&mut self) -> (u64, u64, u64, u64) {
        self.storage
            .with_transaction(|tx| {
                let row = tx.query_row(
                    "SELECT epoch, applied_count, charge_count, delivery_count
                     FROM recv_state WHERE singleton_id = 1;",
                    &[],
                )?;
                Ok((
                    row.get_i64(0)? as u64,
                    row.get_i64(1)? as u64,
                    row.get_i64(2)? as u64,
                    row.get_i64(3)? as u64,
                ))
            })
            .expect("receiver counters")
    }

    fn applied_order(&mut self) -> Vec<String> {
        self.storage
            .with_transaction(|tx| {
                let total = tx
                    .query_row("SELECT COUNT(*) FROM recv_applied_log;", &[])?
                    .get_i64(0)?;
                let mut out = Vec::new();
                for offset in 0..total {
                    let row = tx.query_row(
                        "SELECT effect_key FROM recv_applied_log ORDER BY applied_seq ASC
                         LIMIT 1 OFFSET ?1;",
                        &[SqlValue::Integer(offset)],
                    )?;
                    out.push(row.get_text(0)?.to_owned());
                }
                Ok(out)
            })
            .expect("applied order")
    }
}

fn ledger_summary(storage: &mut ProfileStorage) -> (i64, i64, i64, i64) {
    storage
        .with_transaction(|tx| {
            let balance = tx.query_row(
                "SELECT remaining_units, total_charged, charge_count
                 FROM test_dispatch_balance WHERE singleton_id = 1;",
                &[],
            )?;
            let held = tx.query_row(
                "SELECT COUNT(*) FROM test_dispatch_ledger WHERE state = 'held';",
                &[],
            )?;
            Ok((
                balance.get_i64(0)?,
                balance.get_i64(1)?,
                balance.get_i64(2)?,
                held.get_i64(0)?,
            ))
        })
        .expect("ledger summary")
}

fn register_cmd(cfg: &EventCfg, generation: u64, now_ms: u64) -> TestCmd {
    TestCmd::Register(RegCmd {
        cfg: cfg.clone(),
        expected_generation: generation,
        now_ms,
    })
}

fn mark_cmd(
    cfg: &EventCfg,
    executor: &str,
    expected_attempt: u64,
    generation: u64,
    lease_ms: u64,
    now_ms: u64,
) -> TestCmd {
    TestCmd::Mark(MarkCmd {
        method: cfg.method.clone(),
        operation_key: cfg.operation_key.clone(),
        event_id: cfg.event_id.clone(),
        executor_id: executor.to_owned(),
        fencing_epoch: cfg.fencing_epoch,
        authority_revision: cfg.authority_revision,
        policy_revision: cfg.policy_revision,
        expected_generation: generation,
        expected_attempt,
        expected_deadline_ms: cfg.deadline_ms,
        recipient: cfg.recipient.clone(),
        action_sha256: cfg.action_sha256,
        effect_key: cfg.effect_key.clone(),
        billing_key: cfg.billing_key.clone(),
        lease_ms,
        now_ms,
    })
}

fn outcome_cmd(
    cfg: &EventCfg,
    attempt_no: u64,
    executor: &str,
    observation: SendObservation,
    now_ms: u64,
) -> TestCmd {
    TestCmd::Outcome(OutcomeCmd {
        method: cfg.method.clone(),
        operation_key: cfg.operation_key.clone(),
        event_id: cfg.event_id.clone(),
        attempt_id: format!("att:{}:{}", cfg.event_id, attempt_no),
        attempt_no,
        executor_id: executor.to_owned(),
        fencing_epoch: cfg.fencing_epoch,
        observation,
        now_ms,
    })
}

fn ack_cmd(cfg: &EventCfg, attempt_no: u64, executor: &str, ack: &AckData, now_ms: u64) -> TestCmd {
    TestCmd::Ack(AckCmd {
        method: cfg.method.clone(),
        operation_key: cfg.operation_key.clone(),
        event_id: cfg.event_id.clone(),
        attempt_id: format!("att:{}:{}", cfg.event_id, attempt_no),
        attempt_no,
        executor_id: executor.to_owned(),
        fencing_epoch: cfg.fencing_epoch,
        reservation_id: format!("rsv:{}", cfg.event_id),
        recipient: cfg.recipient.clone(),
        action_sha256: cfg.action_sha256,
        effect_key: cfg.effect_key.clone(),
        billing_key: cfg.billing_key.clone(),
        confirmation_id: ack.confirmation_id.clone(),
        result_sha256: ack.result_sha256,
        actual_units: ack.actual_units,
        now_ms,
    })
}

fn status_for(writer: &TestWriter, event_id: &str) -> EventStatus {
    let TestOutput::Events(events) =
        writer.submit(TestCmd::Inspect { limit: 100 }, WorkClass::Background)
    else {
        panic!("inspect output");
    };
    events
        .into_iter()
        .find(|event| event.event_id == event_id)
        .expect("status for event")
}

fn mark(
    writer: &TestWriter,
    cfg: &EventCfg,
    executor: &str,
    expected_attempt: u64,
    generation: u64,
    lease_ms: u64,
    now_ms: u64,
) -> AttemptDecision {
    let TestOutput::Mark(decision) = writer.submit(
        mark_cmd(
            cfg,
            executor,
            expected_attempt,
            generation,
            lease_ms,
            now_ms,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark output");
    };
    decision
}

fn try_send(
    writer: &TestWriter,
    receiver: &mut LocalReceiver,
    cfg: &EventCfg,
    attempt_no: u64,
    expected_attempt: u64,
    executor: &str,
    generation: u64,
    lease_ms: u64,
    now_ms: u64,
    behavior: ReceiverBehavior,
    barrier_allow: bool,
) -> Option<AckDecision> {
    let attempt = match mark(
        writer,
        cfg,
        executor,
        expected_attempt,
        generation,
        lease_ms,
        now_ms,
    ) {
        AttemptDecision::Marked(attempt) => attempt,
        AttemptDecision::Refused(_) => return None,
    };
    let mut barrier = TestBarrier {
        allow: barrier_allow,
        reason: "revoked",
    };
    let mut captured: Option<AckData> = None;
    let delivery = deliver_marked_attempt(attempt, &mut barrier, |view| {
        match receiver
            .receive(view, now_ms, cfg.dedup_window_ms, behavior)
            .expect("receive")
        {
            ReceiverOutcome::Applied(ack) | ReceiverOutcome::Duplicate(ack) => {
                captured = Some(ack);
                SendObservation::Ambiguous {
                    code: "ack_captured",
                }
            }
            ReceiverOutcome::Rejected {
                retryable,
                retry_after_ms,
            } => SendObservation::RejectedNoEffect {
                code: if retryable {
                    "temporary_error"
                } else {
                    "permanent_error"
                },
                retryable,
                retry_after_ms,
            },
            ReceiverOutcome::StaleEpoch => SendObservation::RejectedNoEffect {
                code: "stale_epoch",
                retryable: false,
                retry_after_ms: 0,
            },
            ReceiverOutcome::UnsafeDuplicate => SendObservation::RejectedNoEffect {
                code: "dedup_unavailable",
                retryable: false,
                retry_after_ms: 0,
            },
        }
    });
    match delivery {
        FirstByteDelivery::Denied(proof) => {
            let TestOutput::Abort(_) = writer.submit(
                TestCmd::Abort {
                    method: cfg.method.clone(),
                    operation_key: cfg.operation_key.clone(),
                    proof,
                    now_ms,
                },
                WorkClass::Settlement,
            ) else {
                panic!("abort output");
            };
            None
        }
        FirstByteDelivery::Observed(observation) => {
            if let Some(ack) = captured {
                let TestOutput::Ack(decision) = writer.submit(
                    ack_cmd(cfg, attempt_no, executor, &ack, now_ms),
                    WorkClass::Settlement,
                ) else {
                    panic!("ack output");
                };
                Some(decision)
            } else {
                let TestOutput::Outcome(_) = writer.submit(
                    outcome_cmd(cfg, attempt_no, executor, observation, now_ms),
                    WorkClass::DeliveryAssign,
                ) else {
                    panic!("outcome output");
                };
                None
            }
        }
    }
}

#[test]
fn end_to_end_marker_settlement_duplicate_ack_and_counts() {
    let seeded = seed_events("e2e", &[("task-e2e", 1)]);
    let event = find_event(&seeded, "task-e2e", 1).clone();
    let cfg = cfg_for(&event, "e2e", 1_000, 3, 6_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("dispatch migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-e2e", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-e2e.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());

    let TestOutput::Registration(outcome) =
        writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign)
    else {
        panic!("register");
    };
    assert_eq!(outcome, RegistrationOutcome::Registered);
    let TestOutput::Registration(again) =
        writer.submit(register_cmd(&cfg, 1, 1_001), WorkClass::DeliveryAssign)
    else {
        panic!("register duplicate");
    };
    assert_eq!(again, RegistrationOutcome::AlreadyRegistered);

    let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
        mark_cmd(&cfg, "exec-1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("marked");
    };
    // A second executor cannot obtain an active assignment while the lease is live.
    let TestOutput::Mark(second) = writer.submit(
        mark_cmd(&cfg, "exec-2", 1, 1, 500, 1_001),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("second mark");
    };
    assert!(matches!(second, AttemptDecision::Refused("lease_held")));
    assert_eq!(status_for(&writer, &cfg.event_id).attempts_recorded, 1);
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let mut captured: Option<AckData> = None;
    let delivery = deliver_marked_attempt(attempt, &mut barrier, |view| {
        match receiver
            .receive(view, 1_000, cfg.dedup_window_ms, ReceiverBehavior::Accept)
            .expect("receiver apply")
        {
            ReceiverOutcome::Applied(ack) => {
                captured = Some(ack);
                SendObservation::Ambiguous {
                    code: "ack_captured",
                }
            }
            _ => SendObservation::Ambiguous { code: "unexpected" },
        }
    });
    assert!(matches!(delivery, FirstByteDelivery::Observed(_)));
    let ack = captured.expect("receiver ack");
    let TestOutput::Ack(decision) = writer.submit(
        ack_cmd(&cfg, 1, "exec-1", &ack, 1_010),
        WorkClass::Settlement,
    ) else {
        panic!("ack");
    };
    assert_eq!(decision, AckDecision::Settled);
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.state, "acknowledged");
    assert_eq!(status.attempts_recorded, 1);
    assert_eq!(status.reservation_state, "settled");
    assert!(status.settled);
    assert_eq!(receiver.counters(), (1, 1, 1, 1));

    let TestOutput::Ack(dup) = writer.submit(
        ack_cmd(&cfg, 1, "exec-1", &ack, 1_020),
        WorkClass::Settlement,
    ) else {
        panic!("duplicate ack");
    };
    assert_eq!(dup, AckDecision::DuplicateSettled);
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    let TestOutput::Mark(refused) = writer.submit(
        mark_cmd(&cfg, "exec-2", 1, 1, 500, 1_030),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("refused mark");
    };
    assert!(matches!(
        refused,
        AttemptDecision::Refused("already_acknowledged")
    ));
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown writer");

    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let ledger = ledger_summary(&mut storage);
    assert_eq!(ledger, (99, 1, 1, 0));
    storage.close().expect("close sender");
}

#[test]
fn ack_loss_safe_retry_no_coverage_and_late_ack_after_revocation() {
    let seeded = seed_events(
        "loss",
        &[("task-safe", 1), ("task-nocov", 1), ("task-revoked", 1)],
    );
    let safe_ev = find_event(&seeded, "task-safe", 1).clone();
    let nocov_ev = find_event(&seeded, "task-nocov", 1).clone();
    let revoked_ev = find_event(&seeded, "task-revoked", 1).clone();
    let safe = cfg_for(&safe_ev, "safe", 1_000, 3, 6_000);
    let nocov = cfg_for(&nocov_ev, "nocov", 1_000, 3, 6_000);
    let revoked = cfg_for(&revoked_ev, "revoked", 1_000, 3, 6_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-loss", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-loss.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    writer.submit(register_cmd(&safe, 1, 1_000), WorkClass::DeliveryAssign);
    writer.submit(register_cmd(&nocov, 1, 1_000), WorkClass::DeliveryAssign);
    writer.submit(register_cmd(&revoked, 1, 1_000), WorkClass::DeliveryAssign);

    // First attempt on both events loses the ACK after the receiver applied once.
    for (cfg, executor) in [(&safe, "exec-safe-1"), (&nocov, "exec-nocov-1")] {
        let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
            mark_cmd(cfg, executor, 0, 1, 500, 1_000),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("mark first");
        };
        let mut barrier = TestBarrier {
            allow: true,
            reason: "revoked",
        };
        let mut captured = false;
        let delivery = deliver_marked_attempt(attempt, &mut barrier, |view| {
            match receiver
                .receive(view, 1_000, cfg.dedup_window_ms, ReceiverBehavior::Accept)
                .expect("apply")
            {
                ReceiverOutcome::Applied(_) => captured = true,
                _ => panic!("expected apply"),
            }
            SendObservation::Ambiguous { code: "ack_lost" }
        });
        assert!(matches!(delivery, FirstByteDelivery::Observed(_)));
        assert!(captured);
        let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
            outcome_cmd(
                cfg,
                1,
                executor,
                SendObservation::Ambiguous { code: "ack_lost" },
                1_010,
            ),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("record ambiguous");
        };
    }
    assert_eq!(receiver.counters(), (1, 2, 2, 2));
    let safe_status = status_for(&writer, &safe.event_id);
    assert_eq!(safe_status.state, "unknown");
    assert_eq!(safe_status.reservation_state, "held");

    // Without coverage, no retry and reservation stays held for manual reconciliation.
    let TestOutput::Mark(refused) = writer.submit(
        mark_cmd(&nocov, "exec-nocov-2", 1, 1, 500, 1_100),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("nocov mark");
    };
    assert!(matches!(
        refused,
        AttemptDecision::Refused("coverage_missing")
    ));
    let nocov_status = status_for(&writer, &nocov.event_id);
    assert_eq!(nocov_status.state, "manual_reconcile");
    assert_eq!(nocov_status.reservation_state, "held");
    assert_eq!(nocov_status.attempts_recorded, 1);
    assert_eq!(receiver.counters(), (1, 2, 2, 2));

    // With an active coverage window, the retry reuses the reservation and receiver dedup.
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 5_000;
    }
    let TestOutput::Mark(AttemptDecision::Marked(attempt2)) = writer.submit(
        mark_cmd(&safe, "exec-safe-2", 1, 1, 500, 1_200),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("safe retry mark");
    };
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let mut captured: Option<AckData> = None;
    let delivery = deliver_marked_attempt(attempt2, &mut barrier, |view| {
        match receiver
            .receive(view, 1_200, safe.dedup_window_ms, ReceiverBehavior::Accept)
            .expect("receiver retry")
        {
            ReceiverOutcome::Duplicate(ack) => captured = Some(ack),
            _ => panic!("expected receiver dedup"),
        }
        SendObservation::Ambiguous {
            code: "ack_captured",
        }
    });
    assert!(matches!(delivery, FirstByteDelivery::Observed(_)));
    let ack2 = captured.expect("ack duplicate");
    let TestOutput::Ack(settled) = writer.submit(
        ack_cmd(&safe, 2, "exec-safe-2", &ack2, 1_210),
        WorkClass::Settlement,
    ) else {
        panic!("settle retry");
    };
    assert_eq!(settled, AckDecision::Settled);
    let safe_done = status_for(&writer, &safe.event_id);
    assert_eq!(safe_done.state, "acknowledged");
    assert_eq!(safe_done.attempts_recorded, 2);
    assert_eq!(receiver.counters(), (1, 2, 2, 3));

    // Revoke authority, then deliver a valid late full-scope ACK for the unresolved event.
    let TestOutput::Epoch(_) = writer.submit(
        TestCmd::SetAuthority {
            revision: 2,
            revoked: true,
        },
        WorkClass::Settlement,
    ) else {
        panic!("revoke");
    };
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.authority_revision = 2;
    }
    let late_ack = receiver_ack_for(&nocov);
    let TestOutput::Ack(late) = writer.submit(
        ack_cmd(&nocov, 1, "exec-nocov-1", &late_ack, 2_000),
        WorkClass::Settlement,
    ) else {
        panic!("late ack");
    };
    assert_eq!(late, AckDecision::Settled);
    let nocov_done = status_for(&writer, &nocov.event_id);
    assert_eq!(nocov_done.state, "acknowledged");
    assert_eq!(nocov_done.reservation_state, "settled");
    let TestOutput::Ack(dup) = writer.submit(
        ack_cmd(&nocov, 1, "exec-nocov-1", &late_ack, 2_010),
        WorkClass::Settlement,
    ) else {
        panic!("late ack duplicate");
    };
    assert_eq!(dup, AckDecision::DuplicateSettled);
    // New send remains forbidden after revocation.
    let TestOutput::Mark(revoked_denied) = writer.submit(
        mark_cmd(&revoked, "exec-revoked", 0, 1, 500, 2_015),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("revoked pending mark");
    };
    assert!(matches!(
        revoked_denied,
        AttemptDecision::Refused("policy_denied") | AttemptDecision::Refused("stale_revision")
    ));
    assert_eq!(status_for(&writer, &revoked.event_id).attempts_recorded, 0);
    let TestOutput::Mark(denied) = writer.submit(
        mark_cmd(&nocov, "exec-new", 1, 1, 500, 2_020),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("post-revoke mark");
    };
    assert!(matches!(
        denied,
        AttemptDecision::Refused("already_acknowledged")
            | AttemptDecision::Refused("stale_revision")
    ));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let summary = ledger_summary(&mut storage);
    assert_eq!(summary, (98, 2, 2, 0));
    storage.close().expect("close");
}

#[test]
fn ordered_stream_duplicates_gap_and_independent_chain() {
    let seeded = seed_events("order", &[("task-stream", 3), ("task-indep", 1)]);
    let s1 = cfg_for(
        find_event(&seeded, "task-stream", 1),
        "ord",
        1_000,
        3,
        20_000,
    );
    let s2 = cfg_for(
        find_event(&seeded, "task-stream", 2),
        "ord",
        1_000,
        3,
        20_000,
    );
    let s3 = cfg_for(
        find_event(&seeded, "task-stream", 3),
        "ord",
        1_000,
        3,
        20_000,
    );
    let indep = cfg_for(
        find_event(&seeded, "task-indep", 1),
        "ind",
        1_000,
        3,
        20_000,
    );
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-ord", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-ord.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());

    // Arrival order 2, 1, duplicate 1, 3.
    writer.submit(register_cmd(&s2, 1, 1_000), WorkClass::DeliveryAssign);
    let TestOutput::Mark(wait) = writer.submit(
        mark_cmd(&s2, "exec-2", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("wait mark");
    };
    assert!(matches!(
        wait,
        AttemptDecision::Refused("waiting_dependency")
    ));
    let (_, _, _, deliveries) = receiver.counters();
    assert_eq!(deliveries, 0);
    writer.submit(register_cmd(&s1, 1, 1_000), WorkClass::DeliveryAssign);
    let TestOutput::Registration(dup) =
        writer.submit(register_cmd(&s1, 1, 1_001), WorkClass::DeliveryAssign)
    else {
        panic!("dup register");
    };
    assert_eq!(dup, RegistrationOutcome::AlreadyRegistered);
    writer.submit(register_cmd(&s3, 1, 1_000), WorkClass::DeliveryAssign);
    writer.submit(register_cmd(&indep, 1, 1_000), WorkClass::DeliveryAssign);

    // Independent chain succeeds while ordered chain is blocked by a gap.
    let ack = try_send(
        &writer,
        &mut receiver,
        &indep,
        1,
        0,
        "exec-ind",
        1,
        500,
        1_040,
        ReceiverBehavior::Accept,
        true,
    );
    assert_eq!(ack, Some(AckDecision::Settled));
    assert_eq!(receiver.counters(), (1, 1, 1, 1));

    for (cfg, attempt_no) in [(&s1, 1u64), (&s2, 1u64), (&s3, 1u64)] {
        let ack = try_send(
            &writer,
            &mut receiver,
            cfg,
            attempt_no,
            attempt_no - 1,
            "exec-1",
            1,
            500,
            1_050 + attempt_no,
            ReceiverBehavior::Accept,
            true,
        );
        assert_eq!(ack, Some(AckDecision::Settled));
    }
    let order = receiver.applied_order();
    assert_eq!(
        order,
        vec![
            indep.effect_key.clone(),
            s1.effect_key.clone(),
            s2.effect_key.clone(),
            s3.effect_key.clone()
        ]
    );
    // Duplicate input of acknowledged sequence does not reanimate or reapply.
    let TestOutput::Mark(old) = writer.submit(
        mark_cmd(&s1, "exec-old", 1, 1, 500, 1_200),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("old mark");
    };
    assert!(matches!(
        old,
        AttemptDecision::Refused("already_acknowledged")
    ));
    let TestOutput::Registration(re_reg) =
        writer.submit(register_cmd(&s1, 1, 1_200), WorkClass::DeliveryAssign)
    else {
        panic!("re-register");
    };
    assert_eq!(re_reg, RegistrationOutcome::Refused("already_acked"));
    assert_eq!(receiver.counters(), (1, 4, 4, 4));
    assert_eq!(status_for(&writer, &s1.event_id).attempts_recorded, 1);
    assert_eq!(status_for(&writer, &s2.event_id).attempts_recorded, 1);
    assert_eq!(status_for(&writer, &s3.event_id).attempts_recorded, 1);
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (96, 4, 4, 0));
    storage.close().expect("close");
}

#[test]
fn temporary_permanent_gap_backoff_exhaustion_and_deadline_boundary() {
    let seeded = seed_events(
        "fail",
        &[("task-fail", 3), ("task-exhaust", 1), ("task-deadline", 1)],
    );
    let f1 = cfg_for(
        find_event(&seeded, "task-fail", 1),
        "fail",
        1_000,
        3,
        30_000,
    );
    let f2 = cfg_for(
        find_event(&seeded, "task-fail", 2),
        "fail",
        1_000,
        3,
        30_000,
    );
    let f3 = cfg_for(
        find_event(&seeded, "task-fail", 3),
        "fail",
        1_000,
        3,
        30_000,
    );
    let ex = cfg_for(
        find_event(&seeded, "task-exhaust", 1),
        "exh",
        1_000,
        2,
        30_000,
    );
    let dl = cfg_for(
        find_event(&seeded, "task-deadline", 1),
        "dl",
        1_000,
        2,
        1_500,
    );
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-fail", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-fail.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 11_000;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    for cfg in [&f1, &f2, &f3, &ex, &dl] {
        writer.submit(register_cmd(cfg, 1, 1_000), WorkClass::DeliveryAssign);
    }

    // f1 temporary rejection, backoff boundary, then success.
    let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
        mark_cmd(&f1, "exec-f1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("f1 mark");
    };
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let delivery = deliver_marked_attempt(attempt, &mut barrier, |view| {
        match receiver
            .receive(
                view,
                1_000,
                f1.dedup_window_ms,
                ReceiverBehavior::TempReject { retry_after_ms: 50 },
            )
            .expect("temp reject")
        {
            ReceiverOutcome::Rejected { .. } => SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 50,
            },
            _ => panic!("expected reject"),
        }
    });
    assert!(matches!(delivery, FirstByteDelivery::Observed(_)));
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &f1,
            1,
            "exec-f1",
            SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 50,
            },
            1_005,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("record temp");
    };
    let status = status_for(&writer, &f1.event_id);
    assert_eq!(status.state, "retry_wait");
    assert_eq!(status.reservation_state, "held");
    assert!(status.next_attempt_ms > 1_005 + 50);
    let before = status.next_attempt_ms - 1;
    let TestOutput::Mark(early) = writer.submit(
        mark_cmd(&f1, "exec-f1", 1, 1, 500, before),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("early");
    };
    assert!(matches!(early, AttemptDecision::Refused("backoff")));
    assert_eq!(status_for(&writer, &f1.event_id).attempts_recorded, 1);
    let at = status.next_attempt_ms;
    let TestOutput::Mark(AttemptDecision::Marked(attempt2)) = writer.submit(
        mark_cmd(&f1, "exec-f1", 1, 1, 500, at),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("retry at boundary");
    };
    let mut captured: Option<AckData> = None;
    let delivery = deliver_marked_attempt(attempt2, &mut barrier, |view| {
        match receiver
            .receive(view, at, f1.dedup_window_ms, ReceiverBehavior::Accept)
            .expect("accept")
        {
            ReceiverOutcome::Applied(ack) => captured = Some(ack),
            _ => panic!("expected apply"),
        }
        SendObservation::Ambiguous { code: "captured" }
    });
    assert!(matches!(delivery, FirstByteDelivery::Observed(_)));
    let TestOutput::Ack(AckDecision::Settled) = writer.submit(
        ack_cmd(&f1, 2, "exec-f1", &captured.expect("ack"), at),
        WorkClass::Settlement,
    ) else {
        panic!("settle f1");
    };

    // f2 permanent error blocks chain; f3 stays waiting on the chain.
    let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
        mark_cmd(&f2, "exec-f2", 0, 1, 500, at + 10),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("f2 mark");
    };
    let _ = deliver_marked_attempt(attempt, &mut barrier, |view| {
        match receiver
            .receive(
                view,
                at + 10,
                f2.dedup_window_ms,
                ReceiverBehavior::PermReject,
            )
            .expect("perm")
        {
            ReceiverOutcome::Rejected { .. } => SendObservation::RejectedNoEffect {
                code: "permanent_error",
                retryable: false,
                retry_after_ms: 0,
            },
            _ => panic!("expected reject"),
        }
    });
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &f2,
            1,
            "exec-f2",
            SendObservation::RejectedNoEffect {
                code: "permanent_error",
                retryable: false,
                retry_after_ms: 0,
            },
            at + 11,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("record perm");
    };
    let f2_status = status_for(&writer, &f2.event_id);
    assert_eq!(f2_status.state, "blocked");
    assert_eq!(f2_status.last_error_code, "permanent_error");
    assert_eq!(f2_status.reservation_state, "released");
    let TestOutput::Mark(f3_refused) = writer.submit(
        mark_cmd(&f3, "exec-f3", 0, 1, 500, at + 20),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("f3 mark");
    };
    assert!(matches!(
        f3_refused,
        AttemptDecision::Refused("chain_blocked") | AttemptDecision::Refused("waiting_dependency")
    ));
    assert_eq!(status_for(&writer, &f3.event_id).attempts_recorded, 0);

    // Exhaustion: max two attempts, temporary reject each time.
    let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
        mark_cmd(&ex, "exec-ex", 0, 1, 500, at + 30),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ex mark1");
    };
    let _ = deliver_marked_attempt(attempt, &mut barrier, |view| {
        match receiver
            .receive(
                view,
                at + 30,
                ex.dedup_window_ms,
                ReceiverBehavior::TempReject { retry_after_ms: 10 },
            )
            .expect("temp")
        {
            ReceiverOutcome::Rejected { .. } => SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 10,
            },
            _ => panic!("expected reject"),
        }
    });
    writer.submit(
        outcome_cmd(
            &ex,
            1,
            "exec-ex",
            SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 10,
            },
            at + 31,
        ),
        WorkClass::DeliveryAssign,
    );
    let next = status_for(&writer, &ex.event_id).next_attempt_ms;
    let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
        mark_cmd(&ex, "exec-ex", 1, 1, 500, next),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ex mark2");
    };
    let _ = deliver_marked_attempt(attempt, &mut barrier, |view| {
        receiver
            .receive(
                view,
                next,
                ex.dedup_window_ms,
                ReceiverBehavior::TempReject { retry_after_ms: 10 },
            )
            .expect("temp2");
        SendObservation::RejectedNoEffect {
            code: "temporary_error",
            retryable: true,
            retry_after_ms: 10,
        }
    });
    writer.submit(
        outcome_cmd(
            &ex,
            2,
            "exec-ex",
            SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 10,
            },
            next + 1,
        ),
        WorkClass::DeliveryAssign,
    );
    let ex_status = status_for(&writer, &ex.event_id);
    assert_eq!(ex_status.state, "blocked");
    assert_eq!(ex_status.last_error_code, "attempts_exhausted");
    assert_eq!(ex_status.attempts_recorded, 2);
    assert_eq!(ex_status.reservation_state, "released");
    let TestOutput::Mark(ex_more) = writer.submit(
        mark_cmd(&ex, "exec-ex", 2, 1, 500, next + 2),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ex mark3");
    };
    assert!(matches!(ex_more, AttemptDecision::Refused("blocked")));
    let (_, _, _, receiver_deliveries) = receiver.counters();

    // Deadline boundary: now == deadline refuses before any marker.
    let TestOutput::Mark(deadline) = writer.submit(
        mark_cmd(&dl, "exec-dl", 0, 1, 500, 1_500),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("deadline mark");
    };
    assert!(matches!(
        deadline,
        AttemptDecision::Refused("deadline_expired")
    ));
    let dl_status = status_for(&writer, &dl.event_id);
    assert_eq!(dl_status.state, "blocked");
    assert_eq!(dl_status.attempts_recorded, 0);
    let (_, _, _, deliveries_after) = receiver.counters();
    assert_eq!(deliveries_after, receiver_deliveries);
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let (remaining, charged, charge_count, held) = ledger_summary(&mut storage);
    assert_eq!((remaining, charged, charge_count, held), (99, 1, 1, 0));
    storage.close().expect("close");
}

#[test]
fn old_attempt_ack_evidence_forged_dispute_and_confirm_failure() {
    let seeded = seed_events("evidence", &[("task-evidence", 1)]);
    let event = find_event(&seeded, "task-evidence", 1).clone();
    let cfg = cfg_for(&event, "ev", 1_000, 3, 10_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-ev", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-ev.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 9_000;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);

    // Attempt 1 applies but its ACK is lost -> unknown.
    let TestOutput::Mark(AttemptDecision::Marked(attempt1)) = writer.submit(
        mark_cmd(&cfg, "exec-1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark1");
    };
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let mut captured: Option<AckData> = None;
    let _ = deliver_marked_attempt(attempt1, &mut barrier, |view| {
        if let ReceiverOutcome::Applied(ack) = receiver
            .receive(view, 1_000, cfg.dedup_window_ms, ReceiverBehavior::Accept)
            .expect("apply")
        {
            captured = Some(ack);
        }
        SendObservation::Ambiguous { code: "ack_lost" }
    });
    let lost_ack = captured.expect("first apply ack");
    writer.submit(
        outcome_cmd(
            &cfg,
            1,
            "exec-1",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_010,
        ),
        WorkClass::DeliveryAssign,
    );

    // Attempt 2 becomes current while attempt 1 is unresolved.
    let TestOutput::Mark(AttemptDecision::Marked(attempt2)) = writer.submit(
        mark_cmd(&cfg, "exec-2", 1, 1, 500, 1_100),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark2");
    };
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.current_attempt, 2);
    assert_eq!(status.state, "in_flight");

    // Valid old-attempt ACK is recorded as evidence only, never completes the new attempt.
    let TestOutput::Ack(evidence) = writer.submit(
        ack_cmd(&cfg, 1, "exec-1", &lost_ack, 1_110),
        WorkClass::Settlement,
    ) else {
        panic!("old ack");
    };
    assert_eq!(evidence, AckDecision::EvidenceRecorded);
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.state, "in_flight");
    assert_eq!(status.current_attempt, 2);
    assert!(!status.settled);
    let TestOutput::AttemptState(Some(old_state)) = writer.submit(
        TestCmd::AttemptState {
            event_id: cfg.event_id.clone(),
            attempt_no: 1,
        },
        WorkClass::Background,
    ) else {
        panic!("attempt state");
    };
    assert_eq!(old_state, "late_ack_evidence");

    // Forged scope/executor for current attempt is denied/disputed without state/charge.
    let mut forged = ack_cmd(&cfg, 2, "exec-forged", &receiver_ack_for(&cfg), 1_120);
    if let TestCmd::Ack(ref mut ack) = forged {
        ack.confirmation_id = "conf-forged".to_owned();
    }
    let TestOutput::Ack(disputed) = writer.submit(forged, WorkClass::Settlement) else {
        panic!("forged ack");
    };
    assert!(matches!(
        disputed,
        AckDecision::Disputed("ack_scope_mismatch")
    ));
    assert!(!status_for(&writer, &cfg.event_id).settled);

    // Attempt 2 reaches receiver dedup, then ACK persistence fails once and rolls back.
    let mut captured2: Option<AckData> = None;
    let _ = deliver_marked_attempt(attempt2, &mut barrier, |view| {
        match receiver
            .receive(view, 1_130, cfg.dedup_window_ms, ReceiverBehavior::Accept)
            .expect("dedup")
        {
            ReceiverOutcome::Duplicate(ack) => captured2 = Some(ack),
            _ => panic!("expected duplicate"),
        }
        SendObservation::Ambiguous { code: "captured" }
    });
    let ack2 = captured2.expect("dedup ack");
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.fail_confirm_once = true;
    }
    let failed = writer.submit_result(
        ack_cmd(&cfg, 2, "exec-2", &ack2, 1_140),
        WorkClass::Settlement,
    );
    assert!(failed.is_err());
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.state, "in_flight");
    assert_eq!(status.attempts_recorded, 2);
    assert!(!status.settled);
    let TestOutput::Ack(settled) = writer.submit(
        ack_cmd(&cfg, 2, "exec-2", &ack2, 1_150),
        WorkClass::Settlement,
    ) else {
        panic!("retry ack");
    };
    assert_eq!(settled, AckDecision::Settled);
    let TestOutput::Ack(dup) = writer.submit(
        ack_cmd(&cfg, 2, "exec-2", &ack2, 1_160),
        WorkClass::Settlement,
    ) else {
        panic!("dup ack");
    };
    assert_eq!(dup, AckDecision::DuplicateSettled);
    assert_eq!(receiver.counters(), (1, 1, 1, 2));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (99, 1, 1, 0));
    storage.close().expect("close");
}

#[test]
fn epoch_generation_barrier_and_no_reanimation() {
    let seeded = seed_events("epoch", &[("task-epoch", 1)]);
    let event = find_event(&seeded, "task-epoch", 1).clone();
    let mut cfg = cfg_for(&event, "ep", 1_000, 3, 20_000);
    cfg.fencing_epoch = 7;
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-ep", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-ep.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 7);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.fencing_epoch = 7;
        f.generation = 2;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);

    // Generation 1 request is stale after monotonic generation advance.
    let TestOutput::Epoch(EpochDecision::Advanced) = writer.submit(
        TestCmd::AdvanceGeneration {
            expected: 1,
            new: 2,
            now_ms: 1_010,
        },
        WorkClass::Settlement,
    ) else {
        panic!("advance generation");
    };
    let TestOutput::Mark(stale_gen) = writer.submit(
        mark_cmd(&cfg, "exec-old", 0, 1, 500, 1_020),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("stale gen mark");
    };
    assert!(matches!(
        stale_gen,
        AttemptDecision::Refused("stale_generation")
    ));

    // Receiver persisted epoch 8 before the new epoch owner's first request; stale 7 is refused.
    receiver.set_epoch(8).expect("receiver barrier");
    let probe = AttemptView {
        event_id: &cfg.event_id,
        attempt_id: "att:old-epoch-probe",
        attempt_no: 1,
        executor_id: "exec-old",
        fencing_epoch: 7,
        recipient: &cfg.recipient,
        action_sha256: cfg.action_sha256,
        effect_key: &cfg.effect_key,
        billing_key: &cfg.billing_key,
        reservation_id: "rsv:old-probe",
        deadline_ms: cfg.deadline_ms,
        dedup_until_ms: None,
    };
    match receiver
        .receive(&probe, 1_030, cfg.dedup_window_ms, ReceiverBehavior::Accept)
        .expect("stale probe")
    {
        ReceiverOutcome::StaleEpoch => {}
        _ => panic!("stale epoch must not apply"),
    }
    assert_eq!(receiver.counters(), (8, 0, 0, 1));

    // Epoch handoff keeps operation/event identity; old epoch request is refused.
    let TestOutput::Epoch(EpochDecision::Advanced) = writer.submit(
        TestCmd::AdvanceEpoch {
            method: cfg.method.clone(),
            operation_key: cfg.operation_key.clone(),
            event_id: cfg.event_id.clone(),
            expected: 7,
            new: 8,
            now_ms: 1_040,
        },
        WorkClass::Settlement,
    ) else {
        panic!("advance epoch");
    };
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.fencing_epoch = 8;
    }
    let TestOutput::Mark(stale_epoch) = writer.submit(
        mark_cmd(&cfg, "exec-old", 0, 2, 500, 1_050),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("stale epoch mark");
    };
    assert!(matches!(
        stale_epoch,
        AttemptDecision::Refused("stale_epoch")
    ));
    let mut new_epoch_cfg = cfg.clone();
    new_epoch_cfg.fencing_epoch = 8;
    let ack = try_send(
        &writer,
        &mut receiver,
        &new_epoch_cfg,
        1,
        0,
        "exec-new",
        2,
        500,
        1_060,
        ReceiverBehavior::Accept,
        true,
    );
    assert_eq!(ack, Some(AckDecision::Settled));
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.state, "acknowledged");
    assert_eq!(status.attempts_recorded, 1);
    assert_eq!(receiver.counters(), (8, 1, 1, 2));
    // Acknowledged event is never reanimated; stale generation/epoch/duplicate writes refuse.
    let TestOutput::Registration(acked) = writer.submit(
        register_cmd(&new_epoch_cfg, 2, 1_070),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("acked register");
    };
    assert_eq!(acked, RegistrationOutcome::Refused("already_acked"));
    let TestOutput::Mark(reanimate) = writer.submit(
        mark_cmd(&cfg, "exec-old", 1, 2, 500, 1_080),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("reanimate mark");
    };
    assert!(matches!(
        reanimate,
        AttemptDecision::Refused("already_acknowledged") | AttemptDecision::Refused("stale_epoch")
    ));
    assert_eq!(receiver.counters(), (8, 1, 1, 2));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (99, 1, 1, 0));
    storage.close().expect("close");
}

#[test]
fn barrier_denial_before_byte_cancels_without_charge_and_projection_is_maybe_sent() {
    let seeded = seed_events("barrier", &[("task-barrier", 1)]);
    let event = find_event(&seeded, "task-barrier", 1).clone();
    let cfg = cfg_for(&event, "bar", 1_000, 3, 10_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-bar", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-bar.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.authorized = false;
    }
    let TestOutput::Mark(denied) = writer.submit(
        mark_cmd(&cfg, "exec-bar", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("denied mark");
    };
    assert!(matches!(denied, AttemptDecision::Refused("not_authorized")));
    assert_eq!(status_for(&writer, &cfg.event_id).attempts_recorded, 0);
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.authorized = true;
    }
    let TestOutput::Mark(AttemptDecision::Marked(attempt)) = writer.submit(
        mark_cmd(&cfg, "exec-bar", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark");
    };
    // Before marker projection? Marker exists; check via real get_receipt after stopping writer.
    let mut barrier = TestBarrier {
        allow: false,
        reason: "revoked",
    };
    let delivery = deliver_marked_attempt(attempt, &mut barrier, |_view| {
        panic!("transport must not run when barrier denies")
    });
    let FirstByteDelivery::Denied(proof) = delivery else {
        panic!("barrier denial");
    };
    let TestOutput::Abort(abort) = writer.submit(
        TestCmd::Abort {
            method: cfg.method.clone(),
            operation_key: cfg.operation_key.clone(),
            proof,
            now_ms: 1_010,
        },
        WorkClass::Settlement,
    ) else {
        panic!("abort");
    };
    assert_eq!(abort, super::AbortDecision::Cancelled);
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.state, "cancelled");
    assert_eq!(status.reservation_state, "released");
    assert_eq!(status.attempts_recorded, 1);
    assert_eq!(receiver.counters(), (1, 0, 0, 0));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (100, 0, 0, 0));
    storage.close().expect("close");
}

#[test]
fn marker_projection_via_real_get_receipt_is_maybe_sent() {
    let seeded = seed_events("proj", &[("task-proj", 1)]);
    let event = find_event(&seeded, "task-proj", 1).clone();
    let cfg = cfg_for(&event, "pr", 1_000, 3, 10_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);
    let TestOutput::Mark(AttemptDecision::Marked(_attempt)) = writer.submit(
        mark_cmd(&cfg, "exec-pr", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark");
    };
    writer.shutdown().expect("shutdown dispatch writer");

    let storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let atomic = AtomicProfile::start(storage, AdmissionGate::new(), WriterConfig::default())
        .expect("start atomic reader");
    let ctx = TrustedContext::new(OWNER, seeded.pid.clone(), 1).expect("ctx");
    let frame = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": guanxi_contract::rpc::OPERATION_GET_RECEIPT_METHOD,
        "params": {
            "method": cfg.method,
            "operation_key": cfg.operation_key,
        },
    })
    .to_string();
    let prepared = crate::storage::atomic::prepare_get_receipt_frame(frame.as_bytes(), ctx)
        .expect("prepare get_receipt");
    let outcome =
        atomic.get_operation_receipt(prepared, ok_result_byte_budget(Some(&RpcId::Number(7))));
    match outcome {
        crate::storage::atomic::AtomicOutcome::Committed { value, .. } => {
            assert_eq!(value.delivery_state, Some(DeliveryState::MaybeSent));
        }
        _ => panic!("get_receipt failed"),
    }
    atomic.shutdown_drain().expect("shutdown atomic");
}

#[test]
fn dispatch_crash_child_helper() {
    let Ok(db) = std::env::var(CHILD_DB) else {
        return;
    };
    let pid = ProfileId::new(std::env::var(CHILD_PROFILE).unwrap()).unwrap();
    let key_byte: u8 = std::env::var(CHILD_KEY).unwrap().parse().unwrap();
    let recv_db = PathBuf::from(std::env::var(CHILD_RECV_DB).unwrap());
    let recv_pid = ProfileId::new(std::env::var(CHILD_RECV_PROFILE).unwrap()).unwrap();
    let mode = std::env::var(CHILD_MODE).unwrap();
    let event_id = std::env::var(CHILD_EVENT).unwrap();
    let op_key = std::env::var(CHILD_OPKEY).unwrap();
    let effect_key = std::env::var(CHILD_EFFECT).unwrap();
    let recipient = "local-recipient-crash".to_owned();
    let action = test_action(&recipient, &effect_key);
    let cfg = EventCfg {
        method: ATOMIC_METHOD_APPEND_JOURNAL.to_owned(),
        operation_key: op_key,
        event_id,
        chain_id: "task-crash".to_owned(),
        chain_seq: 1,
        recipient,
        action_sha256: action,
        effect_key: effect_key.clone(),
        billing_key: "billing-crash".to_owned(),
        dedup_window_ms: 10_000,
        deadline_ms: 10_000,
        max_attempts: 3,
        base_backoff_ms: 100,
        max_backoff_ms: 1_000,
        reserve_units: 1,
        fencing_epoch: 1,
        authority_revision: 1,
        policy_revision: 1,
    };
    let storage = open_storage_key(Path::new(&db), &pid, OpenMode::OpenExisting, key_byte);
    let facts = Arc::new(Mutex::new(Facts::new(&pid)));
    if mode == "before_mark" {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.crash_in_mark = true;
    }
    let writer = TestWriter::start(storage, pid, facts);
    let attempt = match mark(&writer, &cfg, "exec-crash", 0, 1, 500, 1_000) {
        AttemptDecision::Marked(attempt) => attempt,
        AttemptDecision::Refused(code) => {
            println!("CHILD_REFUSED:{code}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            std::process::exit(85);
        }
    };
    if mode == "after_mark" {
        println!("CHILD_AFTER_MARK");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        std::process::exit(86);
    }
    let mut receiver = LocalReceiver::open(&recv_db, recv_pid);
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let _ = deliver_marked_attempt(attempt, &mut barrier, |view| {
        match receiver
            .receive(view, 1_000, cfg.dedup_window_ms, ReceiverBehavior::Accept)
            .expect("receiver apply")
        {
            ReceiverOutcome::Applied(_) => {}
            _ => panic!("child expected apply"),
        }
        SendObservation::Ambiguous {
            code: "ack_lost_after_byte",
        }
    });
    receiver.close().expect("close receiver");
    println!("CHILD_AFTER_BYTE");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    std::process::exit(87);
}

#[test]
fn child_hard_stop_before_after_marker_and_after_first_byte() {
    for mode in ["before_mark", "after_mark", "after_byte"] {
        let seeded = seed_events(&format!("crash-{mode}"), &[("task-crash", 1)]);
        let event = find_event(&seeded, "task-crash", 1).clone();
        let effect_key = format!("effect-crash-{mode}");
        let cfg = EventCfg {
            method: ATOMIC_METHOD_APPEND_JOURNAL.to_owned(),
            operation_key: event.operation_key.clone(),
            event_id: event.event_id.clone(),
            chain_id: "task-crash".to_owned(),
            chain_seq: 1,
            recipient: "local-recipient-crash".to_owned(),
            action_sha256: test_action("local-recipient-crash", &effect_key),
            effect_key: effect_key.clone(),
            billing_key: "billing-crash".to_owned(),
            dedup_window_ms: 10_000,
            deadline_ms: 10_000,
            max_attempts: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 1_000,
            reserve_units: 1,
            fencing_epoch: 1,
            authority_revision: 1,
            policy_revision: 1,
        };
        let mut storage =
            open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
        migrate(&mut storage).expect("migrate");
        init_test_ledger(&mut storage).expect("ledger");
        let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
        let recv_pid = ProfileId::new(format!("prof-recv-{}-{mode}", seeded.pid.as_str())).unwrap();
        let recv_db = seeded.tmp.join(&format!("recv-{mode}.db"));
        let receiver = LocalReceiver::create(&recv_db, recv_pid.clone(), 1);
        receiver.close().expect("close receiver before child");
        let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
        writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);
        writer.shutdown().expect("shutdown before child");

        let output = ProcessCommand::new(std::env::current_exe().expect("current exe"))
            .args([
                "--exact",
                "storage::dispatch::tests::dispatch_crash_child_helper",
                "--nocapture",
            ])
            .env(CHILD_DB, seeded.db.to_str().expect("db path"))
            .env(CHILD_PROFILE, seeded.pid.as_str())
            .env(CHILD_KEY, KEY_BYTE.to_string())
            .env(CHILD_RECV_DB, recv_db.to_str().expect("recv path"))
            .env(CHILD_RECV_PROFILE, recv_pid.as_str())
            .env(CHILD_MODE, mode)
            .env(CHILD_EFFECT, &effect_key)
            .env(CHILD_EVENT, &cfg.event_id)
            .env(CHILD_OPKEY, &cfg.operation_key)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn crash child");
        let code = output.status.code();
        if mode == "before_mark" || mode == "after_mark" {
            assert_eq!(
                code,
                Some(86),
                "stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        } else {
            assert_eq!(
                code,
                Some(87),
                "stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
        let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
        let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
        let mut receiver = LocalReceiver::open(&recv_db, recv_pid);
        if mode == "before_mark" {
            let status = status_for(&writer, &cfg.event_id);
            assert_eq!(status.attempts_recorded, 0);
            assert_eq!(status.reservation_state, "none");
            let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
                mark_cmd(&cfg, "exec-parent", 0, 1, 500, 1_100),
                WorkClass::DeliveryAssign,
            ) else {
                panic!("mark after pre-marker crash");
            };
            receiver.close().expect("close receiver");
            writer.shutdown().expect("shutdown");
            let mut storage =
                open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
            assert_eq!(ledger_summary(&mut storage), (99, 0, 0, 1));
            storage.close().expect("close");
            continue;
        }
        // Recover expired lease deterministically; reservation stays held and unknown.
        let TestOutput::Recovered(count) = writer.submit(
            TestCmd::Recover {
                now_ms: 1_600,
                limit: 10,
            },
            WorkClass::DeliveryAssign,
        ) else {
            panic!("recover");
        };
        assert_eq!(count, 1);
        let status = status_for(&writer, &cfg.event_id);
        assert_eq!(status.state, "unknown");
        assert_eq!(status.reservation_state, "held");
        assert_eq!(status.attempts_recorded, 1);
        assert_eq!(status.current_attempt_state.as_deref(), Some("maybe_sent"));
        let receiver_counts = receiver.counters();
        if mode == "after_mark" {
            assert_eq!(receiver_counts, (1, 0, 0, 0));
        } else {
            assert_eq!(receiver_counts, (1, 1, 1, 1));
        }
        // Without coverage the outcome stays unresolved with held reservation.
        {
            let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
            f.coverage_enabled = false;
        }
        let TestOutput::Mark(no_cov) = writer.submit(
            mark_cmd(&cfg, "exec-parent", 1, 1, 500, 1_700),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("retry nocov");
        };
        assert!(matches!(
            no_cov,
            AttemptDecision::Refused("coverage_missing")
        ));
        assert_eq!(status_for(&writer, &cfg.event_id).state, "manual_reconcile");

        // Separate fresh event-style recovery is covered by other tests; here check no duplicate
        // application occurred without coverage.
        assert_eq!(receiver.counters(), receiver_counts);
        receiver.close().expect("close receiver");
        writer.shutdown().expect("shutdown");
        let mut storage =
            open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
        let (_, charged, charge_count, held) = ledger_summary(&mut storage);
        assert_eq!(charged, 0);
        assert_eq!(charge_count, 0);
        assert_eq!(held, 1);
        storage.close().expect("close");
    }
}

#[test]
fn safe_retry_after_first_byte_crash_dedups_application_and_charge() {
    let seeded = seed_events("crash-safe", &[("task-crash", 1)]);
    let event = find_event(&seeded, "task-crash", 1).clone();
    let effect_key = "effect-crash-safe";
    let cfg = EventCfg {
        method: ATOMIC_METHOD_APPEND_JOURNAL.to_owned(),
        operation_key: event.operation_key.clone(),
        event_id: event.event_id.clone(),
        chain_id: "task-crash".to_owned(),
        chain_seq: 1,
        recipient: "local-recipient-crash".to_owned(),
        action_sha256: test_action("local-recipient-crash", effect_key),
        effect_key: effect_key.to_owned(),
        billing_key: "billing-crash".to_owned(),
        dedup_window_ms: 10_000,
        deadline_ms: 10_000,
        max_attempts: 3,
        base_backoff_ms: 100,
        max_backoff_ms: 1_000,
        reserve_units: 1,
        fencing_epoch: 1,
        authority_revision: 1,
        policy_revision: 1,
    };
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let recv_pid = ProfileId::new(format!("prof-recv-{}-safe", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-safe.db");
    let receiver = LocalReceiver::create(&recv_db, recv_pid.clone(), 1);
    receiver.close().expect("close receiver");
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
    writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);
    writer.shutdown().expect("shutdown");

    let output = ProcessCommand::new(std::env::current_exe().expect("current exe"))
        .args([
            "--exact",
            "storage::dispatch::tests::dispatch_crash_child_helper",
            "--nocapture",
        ])
        .env(CHILD_DB, seeded.db.to_str().expect("db"))
        .env(CHILD_PROFILE, seeded.pid.as_str())
        .env(CHILD_KEY, KEY_BYTE.to_string())
        .env(CHILD_RECV_DB, recv_db.to_str().expect("recv db"))
        .env(CHILD_RECV_PROFILE, recv_pid.as_str())
        .env(CHILD_MODE, "after_byte")
        .env(CHILD_EFFECT, effect_key)
        .env(CHILD_EVENT, &cfg.event_id)
        .env(CHILD_OPKEY, &cfg.operation_key)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn child");
    assert_eq!(output.status.code(), Some(87));

    let storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 9_000;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
    let mut receiver = LocalReceiver::open(&recv_db, recv_pid);
    assert_eq!(receiver.counters(), (1, 1, 1, 1));
    let TestOutput::Recovered(1) = writer.submit(
        TestCmd::Recover {
            now_ms: 1_600,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover");
    };
    let ack = try_send(
        &writer,
        &mut receiver,
        &cfg,
        2,
        1,
        "exec-parent",
        1,
        500,
        1_700,
        ReceiverBehavior::Accept,
        true,
    );
    assert_eq!(ack, Some(AckDecision::Settled));
    let status = status_for(&writer, &cfg.event_id);
    assert_eq!(status.state, "acknowledged");
    assert_eq!(status.attempts_recorded, 2);
    assert_eq!(receiver.counters(), (1, 1, 1, 2));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (99, 1, 1, 0));
    storage.close().expect("close");
}

#[test]
fn reconcile_no_effect_releases_reservation_only_with_trusted_proof() {
    let seeded = seed_events("reconcile", &[("task-rec", 1), ("task-rec-exp", 1)]);
    let event = find_event(&seeded, "task-rec", 1).clone();
    let exp_event = find_event(&seeded, "task-rec-exp", 1).clone();
    let cfg = cfg_for(&event, "rec", 1_000, 3, 10_000);
    let exp_cfg = cfg_for(&exp_event, "rec-exp", 1_000, 3, 10_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
    writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign);
    writer.submit(register_cmd(&exp_cfg, 1, 1_000), WorkClass::DeliveryAssign);
    let TestOutput::Mark(AttemptDecision::Marked(_attempt)) = writer.submit(
        mark_cmd(&cfg, "exec-rec", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark");
    };
    // Active lease must block no-effect reconciliation until expiry or cancellation.
    for now_ms in [1_100u64, 1_499u64] {
        let TestOutput::Reconcile(blocked) = writer.submit(
            TestCmd::Reconcile(ReconcileCmd {
                method: cfg.method.clone(),
                operation_key: cfg.operation_key.clone(),
                event_id: cfg.event_id.clone(),
                attempt_id: format!("att:{}:1", cfg.event_id),
                attempt_no: 1,
                executor_id: "exec-rec".to_owned(),
                fencing_epoch: 1,
                reservation_id: format!("rsv:{}", cfg.event_id),
                recipient: cfg.recipient.clone(),
                action_sha256: cfg.action_sha256,
                effect_key: cfg.effect_key.clone(),
                billing_key: cfg.billing_key.clone(),
                reconciliation_id: "recon:local-1".to_owned(),
                now_ms,
            }),
            WorkClass::Settlement,
        ) else {
            panic!("active lease reconcile");
        };
        assert_eq!(blocked, ReconcileDecision::Disputed("active_lease"));
        let st = status_for(&writer, &cfg.event_id);
        assert_eq!(st.state, "in_flight");
        assert_eq!(st.reservation_state, "held");
    }
    // Recover expired lease, then reconcile once with trusted proof.
    let TestOutput::Recovered(1) = writer.submit(
        TestCmd::Recover {
            now_ms: 1_600,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover before reconcile");
    };
    let TestOutput::Reconcile(ReconcileDecision::Reconciled) = writer.submit(
        TestCmd::Reconcile(ReconcileCmd {
            method: cfg.method.clone(),
            operation_key: cfg.operation_key.clone(),
            event_id: cfg.event_id.clone(),
            attempt_id: format!("att:{}:1", cfg.event_id),
            attempt_no: 1,
            executor_id: "exec-rec".to_owned(),
            fencing_epoch: 1,
            reservation_id: format!("rsv:{}", cfg.event_id),
            recipient: cfg.recipient.clone(),
            action_sha256: cfg.action_sha256,
            effect_key: cfg.effect_key.clone(),
            billing_key: cfg.billing_key.clone(),
            reconciliation_id: "recon:local-1".to_owned(),
            now_ms: 1_600,
        }),
        WorkClass::Settlement,
    ) else {
        panic!("reconcile");
    };
    let TestOutput::Reconcile(ReconcileDecision::AlreadyReconciled) = writer.submit(
        TestCmd::Reconcile(ReconcileCmd {
            method: cfg.method.clone(),
            operation_key: cfg.operation_key.clone(),
            event_id: cfg.event_id.clone(),
            attempt_id: format!("att:{}:1", cfg.event_id),
            attempt_no: 1,
            executor_id: "exec-rec".to_owned(),
            fencing_epoch: 1,
            reservation_id: format!("rsv:{}", cfg.event_id),
            recipient: cfg.recipient.clone(),
            action_sha256: cfg.action_sha256,
            effect_key: cfg.effect_key.clone(),
            billing_key: cfg.billing_key.clone(),
            reconciliation_id: "recon:local-1".to_owned(),
            now_ms: 1_610,
        }),
        WorkClass::Settlement,
    ) else {
        panic!("reconcile duplicate");
    };
    let st = status_for(&writer, &cfg.event_id);
    assert_eq!(st.state, "reconciled_no_effect");
    assert_eq!(st.reservation_state, "released");

    // Direct reconciliation at the exact lease expiry boundary succeeds without prior recover_tx.
    let TestOutput::Mark(AttemptDecision::Marked(_attempt_exp)) = writer.submit(
        mark_cmd(&exp_cfg, "exec-rec-exp", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark exp");
    };
    let TestOutput::Reconcile(ReconcileDecision::Reconciled) = writer.submit(
        TestCmd::Reconcile(ReconcileCmd {
            method: exp_cfg.method.clone(),
            operation_key: exp_cfg.operation_key.clone(),
            event_id: exp_cfg.event_id.clone(),
            attempt_id: format!("att:{}:1", exp_cfg.event_id),
            attempt_no: 1,
            executor_id: "exec-rec-exp".to_owned(),
            fencing_epoch: 1,
            reservation_id: format!("rsv:{}", exp_cfg.event_id),
            recipient: exp_cfg.recipient.clone(),
            action_sha256: exp_cfg.action_sha256,
            effect_key: exp_cfg.effect_key.clone(),
            billing_key: exp_cfg.billing_key.clone(),
            reconciliation_id: "recon:local-exp".to_owned(),
            now_ms: 1_500,
        }),
        WorkClass::Settlement,
    ) else {
        panic!("reconcile expired in_flight");
    };
    let exp_st = status_for(&writer, &exp_cfg.event_id);
    assert_eq!(exp_st.state, "reconciled_no_effect");
    assert_eq!(exp_st.reservation_state, "released");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (100, 0, 0, 0));
    storage.close().expect("close");
}

#[test]
fn second_executor_cannot_clear_active_lease_on_exhaustion_or_deadline() {
    let seeded = seed_events("lease-cas", &[("task-lease-ex", 1), ("task-lease-dl", 1)]);
    let ex_cfg = cfg_for(
        find_event(&seeded, "task-lease-ex", 1),
        "lex",
        1_000,
        1,
        10_000,
    );
    let dl_cfg = cfg_for(
        find_event(&seeded, "task-lease-dl", 1),
        "ldl",
        1_000,
        3,
        1_500,
    );
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
    writer.submit(register_cmd(&ex_cfg, 1, 1_000), WorkClass::DeliveryAssign);
    writer.submit(register_cmd(&dl_cfg, 1, 1_000), WorkClass::DeliveryAssign);

    // max_attempts = 1: active lease held by exec-a must stay intact when exec-b probes.
    let TestOutput::Mark(AttemptDecision::Marked(_a_ex)) = writer.submit(
        mark_cmd(&ex_cfg, "exec-a", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark ex a");
    };
    let TestOutput::Mark(b_ex) = writer.submit(
        mark_cmd(&ex_cfg, "exec-b", 1, 1, 500, 1_100),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark ex b");
    };
    assert!(matches!(b_ex, AttemptDecision::Refused("lease_held")));
    let st_ex = status_for(&writer, &ex_cfg.event_id);
    assert_eq!(st_ex.state, "in_flight");
    assert_eq!(st_ex.reservation_state, "held");
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &ex_cfg,
            1,
            "exec-a",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_150,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("exec-a outcome after lease_held");
    };
    assert_eq!(status_for(&writer, &ex_cfg.event_id).state, "unknown");

    // Past deadline: active lease held by exec-a must stay intact when exec-b probes.
    let TestOutput::Mark(AttemptDecision::Marked(_a_dl)) = writer.submit(
        mark_cmd(&dl_cfg, "exec-a", 0, 1, 500, 1_200),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark dl a");
    };
    let TestOutput::Mark(b_dl) = writer.submit(
        mark_cmd(&dl_cfg, "exec-b", 1, 1, 500, 1_550),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark dl b");
    };
    assert!(matches!(b_dl, AttemptDecision::Refused("lease_held")));
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &dl_cfg,
            1,
            "exec-a",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_560,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("exec-a dl outcome");
    };
    let TestOutput::Mark(after_dl) = writer.submit(
        mark_cmd(&dl_cfg, "exec-b", 1, 1, 500, 1_570),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark after release");
    };
    assert!(matches!(
        after_dl,
        AttemptDecision::Refused("deadline_expired")
    ));
    let st_dl = status_for(&writer, &dl_cfg.event_id);
    assert_eq!(st_dl.state, "manual_reconcile");
    assert_eq!(st_dl.reservation_state, "held");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (98, 0, 0, 2));
    storage.close().expect("close");
}

#[test]
fn register_idempotency_checks_backoff_dedup_and_generation() {
    let seeded = seed_events("reg-idem", &[("task-idem", 1)]);
    let cfg = cfg_for(find_event(&seeded, "task-idem", 1), "id", 1_000, 3, 10_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
    let TestOutput::Registration(RegistrationOutcome::Registered) =
        writer.submit(register_cmd(&cfg, 1, 1_000), WorkClass::DeliveryAssign)
    else {
        panic!("register");
    };
    let TestOutput::Registration(RegistrationOutcome::AlreadyRegistered) =
        writer.submit(register_cmd(&cfg, 1, 1_001), WorkClass::DeliveryAssign)
    else {
        panic!("same spec");
    };

    let mut diff_dedup = cfg.clone();
    diff_dedup.dedup_window_ms += 1;
    let mut diff_base = cfg.clone();
    diff_base.base_backoff_ms += 1;
    let mut diff_max = cfg.clone();
    diff_max.max_backoff_ms += 1;
    for variant in [diff_dedup, diff_base, diff_max] {
        let TestOutput::Registration(out) =
            writer.submit(register_cmd(&variant, 1, 1_002), WorkClass::DeliveryAssign)
        else {
            panic!("variant register");
        };
        assert_eq!(out, RegistrationOutcome::Refused("idempotency_conflict"));
    }
    let TestOutput::Epoch(EpochDecision::Advanced) = writer.submit(
        TestCmd::AdvanceGeneration {
            expected: 1,
            new: 2,
            now_ms: 1_010,
        },
        WorkClass::Settlement,
    ) else {
        panic!("advance generation");
    };
    let TestOutput::Registration(stale) =
        writer.submit(register_cmd(&cfg, 1, 1_020), WorkClass::DeliveryAssign)
    else {
        panic!("stale gen register");
    };
    assert_eq!(stale, RegistrationOutcome::Refused("stale_generation"));
    let TestOutput::Registration(diff_gen) =
        writer.submit(register_cmd(&cfg, 2, 1_020), WorkClass::DeliveryAssign)
    else {
        panic!("diff gen register");
    };
    assert_eq!(
        diff_gen,
        RegistrationOutcome::Refused("idempotency_conflict")
    );
    writer.shutdown().expect("shutdown");
}

#[test]
fn key_and_dedup_window_expiry_and_terminal_rejection_with_prior_ambiguous() {
    let seeded = seed_events(
        "expiry",
        &[
            ("task-cov-exp", 1),
            ("task-cov-over", 1),
            ("task-key-exp", 1),
            ("task-ambig-rej", 1),
        ],
    );
    let mut cov_exp = cfg_for(
        find_event(&seeded, "task-cov-exp", 1),
        "ce",
        1_000,
        3,
        10_000,
    );
    cov_exp.dedup_window_ms = 2_000;
    let mut cov_over = cfg_for(
        find_event(&seeded, "task-cov-over", 1),
        "co",
        1_000,
        3,
        10_000,
    );
    cov_over.dedup_window_ms = 2_000;
    let key_exp = cfg_for(
        find_event(&seeded, "task-key-exp", 1),
        "ke",
        1_000,
        3,
        10_000,
    );
    let ambig_rej = cfg_for(
        find_event(&seeded, "task-ambig-rej", 1),
        "ar",
        1_000,
        2,
        10_000,
    );
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-exp", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-exp.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());

    for cfg in [&cov_exp, &cov_over, &key_exp, &ambig_rej] {
        writer.submit(register_cmd(cfg, 1, 1_000), WorkClass::DeliveryAssign);
        let TestOutput::Mark(AttemptDecision::Marked(att)) = writer.submit(
            mark_cmd(cfg, "exec-1", 0, 1, 500, 1_000),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("initial mark");
        };
        let mut barrier = TestBarrier {
            allow: true,
            reason: "revoked",
        };
        let _ = deliver_marked_attempt(att, &mut barrier, |view| {
            let _ = receiver
                .receive(view, 1_000, cfg.dedup_window_ms, ReceiverBehavior::Accept)
                .expect("apply");
            SendObservation::Ambiguous { code: "ack_lost" }
        });
        writer.submit(
            outcome_cmd(
                cfg,
                1,
                "exec-1",
                SendObservation::Ambiguous { code: "ack_lost" },
                1_010,
            ),
            WorkClass::DeliveryAssign,
        );
    }

    // Coverage expired at exact boundary (dedup_until_ms == now_ms).
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 2_500;
    }
    let TestOutput::Mark(ce) = writer.submit(
        mark_cmd(&cov_exp, "exec-2", 1, 1, 500, 2_500),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("cov exp mark");
    };
    assert!(matches!(ce, AttemptDecision::Refused("coverage_expired")));
    let st_ce = status_for(&writer, &cov_exp.event_id);
    assert_eq!(st_ce.state, "manual_reconcile");
    assert_eq!(st_ce.reservation_state, "held");

    // Coverage exceeding original dedup window (created_ms + dedup_window_ms = 3_000) is refused.
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_until_ms = 4_000;
    }
    let TestOutput::Mark(co) = writer.submit(
        mark_cmd(&cov_over, "exec-2", 1, 1, 500, 1_200),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("cov over mark");
    };
    assert!(matches!(co, AttemptDecision::Refused("coverage_expired")));
    let st_co = status_for(&writer, &cov_over.event_id);
    assert_eq!(st_co.state, "manual_reconcile");
    assert_eq!(st_co.reservation_state, "held");

    // Expired key/authorization blocks retry and holds reservation for reconciliation.
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.authorized = false;
        f.coverage_until_ms = 9_000;
    }
    let TestOutput::Mark(ke) = writer.submit(
        mark_cmd(&key_exp, "exec-2", 1, 1, 500, 1_200),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("key exp mark");
    };
    assert!(matches!(ke, AttemptDecision::Refused("not_authorized")));
    let st_ke = status_for(&writer, &key_exp.event_id);
    assert_eq!(st_ke.state, "manual_reconcile");
    assert_eq!(st_ke.reservation_state, "held");

    // Permanent rejection on a retry after an earlier ambiguous attempt keeps reservation held.
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.authorized = true;
    }
    let TestOutput::Mark(AttemptDecision::Marked(att2)) = writer.submit(
        mark_cmd(&ambig_rej, "exec-2", 1, 1, 500, 1_100),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ambig rej mark2");
    };
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let _ = deliver_marked_attempt(att2, &mut barrier, |view| {
        let _ = receiver
            .receive(
                view,
                1_100,
                ambig_rej.dedup_window_ms,
                ReceiverBehavior::PermReject,
            )
            .expect("perm reject");
        SendObservation::RejectedNoEffect {
            code: "permanent_error",
            retryable: false,
            retry_after_ms: 0,
        }
    });
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &ambig_rej,
            2,
            "exec-2",
            SendObservation::RejectedNoEffect {
                code: "permanent_error",
                retryable: false,
                retry_after_ms: 0,
            },
            1_110,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ambig rej outcome");
    };
    let st_ar = status_for(&writer, &ambig_rej.event_id);
    assert_eq!(st_ar.state, "manual_reconcile");
    assert_eq!(st_ar.last_error_code, "permanent_error");
    assert_eq!(st_ar.reservation_state, "held");

    assert_eq!(receiver.counters(), (1, 4, 4, 5));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (96, 0, 0, 4));
    storage.close().expect("close");
}

#[test]
fn old_snapshot_restore_and_generation_return_aba_do_not_reanimate() {
    let seeded = seed_events("snap-aba", &[("task-snap", 1), ("task-aba", 1)]);
    let snap_cfg = cfg_for(find_event(&seeded, "task-snap", 1), "sn", 1_000, 3, 20_000);
    let aba_cfg = cfg_for(find_event(&seeded, "task-aba", 1), "ab", 1_000, 3, 20_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-sn", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-sn.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    writer.submit(register_cmd(&snap_cfg, 1, 1_000), WorkClass::DeliveryAssign);
    writer.submit(register_cmd(&aba_cfg, 1, 1_000), WorkClass::DeliveryAssign);

    // Apply snap before ACK save, then snapshot sender DB at generation 1.
    let TestOutput::Mark(AttemptDecision::Marked(att)) = writer.submit(
        mark_cmd(&snap_cfg, "exec-snap", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("snap mark");
    };
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let mut captured: Option<AckData> = None;
    let _ = deliver_marked_attempt(att, &mut barrier, |view| {
        if let ReceiverOutcome::Applied(ack) = receiver
            .receive(
                view,
                1_000,
                snap_cfg.dedup_window_ms,
                ReceiverBehavior::Accept,
            )
            .expect("apply snap")
        {
            captured = Some(ack);
        }
        SendObservation::Ambiguous { code: "captured" }
    });
    let snap_ack = captured.expect("snap ack");
    writer.shutdown().expect("shutdown before snapshot");

    let snapshot_db = seeded.tmp.join("sender-gen1.db");
    fs::copy(&seeded.db, &snapshot_db).expect("copy gen1 snapshot");

    // Live DB moves A(1) -> B(2), settles snap, sends aba registered in gen 1 under gen 2.
    let storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.generation = 2;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    let TestOutput::Epoch(EpochDecision::Advanced) = writer.submit(
        TestCmd::AdvanceGeneration {
            expected: 1,
            new: 2,
            now_ms: 1_010,
        },
        WorkClass::Settlement,
    ) else {
        panic!("advance 1->2");
    };
    let TestOutput::Ack(AckDecision::Settled) = writer.submit(
        ack_cmd(&snap_cfg, 1, "exec-snap", &snap_ack, 1_020),
        WorkClass::Settlement,
    ) else {
        panic!("settle snap");
    };
    let TestOutput::Mark(stale_aba) = writer.submit(
        mark_cmd(&aba_cfg, "exec-old", 0, 1, 500, 1_030),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("stale aba gen1");
    };
    assert!(matches!(
        stale_aba,
        AttemptDecision::Refused("stale_generation")
    ));
    let aba_ack = try_send(
        &writer,
        &mut receiver,
        &aba_cfg,
        1,
        0,
        "exec-aba",
        2,
        500,
        1_040,
        ReceiverBehavior::Accept,
        true,
    );
    assert_eq!(aba_ack, Some(AckDecision::Settled));

    // Decrementing generation B(2) -> A(1) is rejected; returning to A requires monotonic 3.
    let TestOutput::Epoch(rollback_gen) = writer.submit(
        TestCmd::AdvanceGeneration {
            expected: 2,
            new: 1,
            now_ms: 1_050,
        },
        WorkClass::Settlement,
    ) else {
        panic!("rollback gen");
    };
    assert_eq!(rollback_gen, EpochDecision::Refused("invalid_generation"));
    let TestOutput::Epoch(EpochDecision::Advanced) = writer.submit(
        TestCmd::AdvanceGeneration {
            expected: 2,
            new: 3,
            now_ms: 1_060,
        },
        WorkClass::Settlement,
    ) else {
        panic!("advance 2->3");
    };
    for old_gen in [1u64, 2u64, 3u64] {
        let TestOutput::Mark(refused) = writer.submit(
            mark_cmd(&snap_cfg, "exec-re", 1, old_gen, 500, 1_070),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("reanimate snap");
        };
        assert!(matches!(
            refused,
            AttemptDecision::Refused("stale_generation")
                | AttemptDecision::Refused("already_acknowledged")
        ));
    }
    let TestOutput::Registration(re_reg) =
        writer.submit(register_cmd(&snap_cfg, 3, 1_080), WorkClass::DeliveryAssign)
    else {
        panic!("re-register snap");
    };
    assert_eq!(re_reg, RegistrationOutcome::Refused("already_acked"));
    assert_eq!(receiver.counters(), (1, 2, 2, 2));
    writer.shutdown().expect("shutdown live");
    let mut live_storage =
        open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut live_storage), (98, 2, 2, 0));
    live_storage.close().expect("close live");

    // Restored old snapshot (gen 1) checked against current core generation 3 fails closed.
    let snap_storage =
        open_storage_key(&snapshot_db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let snap_facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = snap_facts.lock().unwrap_or_else(|e| e.into_inner());
        f.generation = 3;
    }
    let snap_writer = TestWriter::start(snap_storage, seeded.pid.clone(), snap_facts);
    let TestOutput::Recovered(1) = snap_writer.submit(
        TestCmd::Recover {
            now_ms: 1_600,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover snapshot");
    };
    let TestOutput::Mark(snap_refused) = snap_writer.submit(
        mark_cmd(&snap_cfg, "exec-snap-old", 1, 1, 500, 1_700),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("snapshot snap mark");
    };
    assert!(matches!(
        snap_refused,
        AttemptDecision::Refused("stale_revision")
    ));
    assert_eq!(
        status_for(&snap_writer, &snap_cfg.event_id).state,
        "manual_reconcile"
    );
    let TestOutput::Mark(aba_old_refused) = snap_writer.submit(
        mark_cmd(&aba_cfg, "exec-aba-old", 0, 1, 500, 1_700),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("snapshot aba old mark");
    };
    assert!(matches!(
        aba_old_refused,
        AttemptDecision::Refused("stale_revision")
    ));
    assert_eq!(
        status_for(&snap_writer, &aba_cfg.event_id).attempts_recorded,
        0
    );
    let TestOutput::Mark(aba_new_refused) = snap_writer.submit(
        mark_cmd(&aba_cfg, "exec-aba-new", 0, 3, 500, 1_700),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("snapshot aba gen3 mark");
    };
    assert!(matches!(
        aba_new_refused,
        AttemptDecision::Refused("stale_generation")
    ));
    assert_eq!(receiver.counters(), (1, 2, 2, 2));
    receiver.close().expect("close receiver");
    snap_writer.shutdown().expect("shutdown snapshot");
}

#[test]
fn backoff_shift_max_retry_after_and_prior_ambiguous_fact() {
    let row = super::EventRow {
        method: ATOMIC_METHOD_APPEND_JOURNAL.to_owned(),
        operation_key: "op".to_owned(),
        event_id: "ev-backoff".to_owned(),
        chain_id: "ch".to_owned(),
        chain_seq: 1,
        recipient: "r".to_owned(),
        action_sha256: [0u8; 32],
        effect_key: "ef".to_owned(),
        billing_key: "bk".to_owned(),
        dedup_window_ms: 10_000,
        deadline_ms: 20_000,
        max_attempts: 64,
        base_backoff_ms: 100,
        max_backoff_ms: 1_000,
        reserve_units: 1,
        fencing_epoch: 1,
        authority_revision: 1,
        policy_revision: 1,
        generation: 1,
        state: super::EV_IN_FLIGHT.to_owned(),
        current_attempt: 64,
        lease_owner: None,
        lease_epoch: None,
        lease_expires_ms: None,
        reservation_id: None,
        reservation_state: "held".to_owned(),
        last_error_code: String::new(),
        retry_after_ms: 0,
        next_attempt_ms: 0,
        created_ms: 1_000,
        updated_ms: 1_000,
    };
    for attempt_no in [63u64, 64u64] {
        let next = super::backoff_next_ms(&row, attempt_no, 0, 1_000);
        assert!(
            (2_000..=2_250).contains(&next),
            "attempt={attempt_no} next={next}"
        );
    }
    let mut row_1000 = row.clone();
    row_1000.base_backoff_ms = 1_000;
    let next_62 = super::backoff_next_ms(&row_1000, 62, 0, 1_000);
    assert!(
        (2_000..=2_250).contains(&next_62),
        "attempt=62 next={next_62}"
    );
    let mut row_zero = row.clone();
    row_zero.base_backoff_ms = 0;
    assert_eq!(super::backoff_next_ms(&row_zero, 64, 0, 1_000), 1_000);
    assert_eq!(
        super::backoff_next_ms(&row, 64, 9_007_199_254_740_991, 1_000),
        20_000
    );

    let seeded = seed_events(
        "regress",
        &[("task-cns", 1), ("task-rej", 1), ("task-amb", 1)],
    );
    let cns = cfg_for(find_event(&seeded, "task-cns", 1), "cns", 1_000, 3, 20_000);
    let rej = cfg_for(find_event(&seeded, "task-rej", 1), "rej", 1_000, 3, 20_000);
    let amb = cfg_for(find_event(&seeded, "task-amb", 1), "amb", 1_000, 3, 20_000);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 10_000;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());
    for cfg in [&cns, &rej, &amb] {
        writer.submit(register_cmd(cfg, 1, 1_000), WorkClass::DeliveryAssign);
    }

    // ConfirmedNotSent with JS-safe max retry_after_ms records and closes cleanly.
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&cns, "exec-cns", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("cns mark");
    };
    let cns_out = writer.submit_result(
        outcome_cmd(
            &cns,
            1,
            "exec-cns",
            SendObservation::ConfirmedNotSent {
                code: "not_sent",
                retry_after_ms: 9_007_199_254_740_991,
            },
            1_000,
        ),
        WorkClass::DeliveryAssign,
    );
    assert!(matches!(
        cns_out,
        Ok(TestOutput::Outcome(OutcomeDecision::Recorded))
    ));
    let st_cns = status_for(&writer, &cns.event_id);
    assert_eq!(st_cns.state, "blocked");
    assert_eq!(st_cns.last_error_code, "deadline_expired");
    assert_eq!(st_cns.next_attempt_ms, 0);
    assert_eq!(st_cns.reservation_state, "released");
    assert_eq!(st_cns.current_attempt_state.as_deref(), Some("cancelled"));

    // Retryable RejectedNoEffect with JS-safe max retry_after_ms records and closes cleanly.
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&rej, "exec-rej", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("rej mark");
    };
    let rej_out = writer.submit_result(
        outcome_cmd(
            &rej,
            1,
            "exec-rej",
            SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 9_007_199_254_740_991,
            },
            1_000,
        ),
        WorkClass::DeliveryAssign,
    );
    assert!(matches!(
        rej_out,
        Ok(TestOutput::Outcome(OutcomeDecision::Recorded))
    ));
    let st_rej = status_for(&writer, &rej.event_id);
    assert_eq!(st_rej.state, "blocked");
    assert_eq!(st_rej.last_error_code, "deadline_expired");
    assert_eq!(st_rej.reservation_state, "released");
    assert_eq!(st_rej.next_attempt_ms, 0);
    assert_eq!(
        st_rej.current_attempt_state.as_deref(),
        Some("rejected_no_effect")
    );
    let TestOutput::Recovered(recovered) = writer.submit(
        TestCmd::Recover {
            now_ms: 2_000,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover check");
    };
    assert_eq!(recovered, 0);

    // Attempt 1 ambiguous -> Attempt 2 ConfirmedNotSent (retry_wait, held) -> Attempt 3 sees true.
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&amb, "exec-amb-1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb mark1");
    };
    assert_eq!(
        facts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_prior_outcome_ambiguous,
        Some(false)
    );
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &amb,
            1,
            "exec-amb-1",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_010,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb outcome1");
    };
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&amb, "exec-amb-2", 1, 1, 500, 1_100),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb mark2");
    };
    assert_eq!(
        facts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_prior_outcome_ambiguous,
        Some(true)
    );
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &amb,
            2,
            "exec-amb-2",
            SendObservation::ConfirmedNotSent {
                code: "not_sent",
                retry_after_ms: 10,
            },
            1_110,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb outcome2");
    };
    let st_amb2 = status_for(&writer, &amb.event_id);
    assert_eq!(st_amb2.state, "retry_wait");
    assert_eq!(st_amb2.reservation_state, "held");
    facts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .last_prior_outcome_ambiguous = None;
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&amb, "exec-amb-3", 2, 1, 500, st_amb2.next_attempt_ms),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb mark3");
    };
    assert_eq!(
        facts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_prior_outcome_ambiguous,
        Some(true)
    );
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (99, 0, 0, 1));
    storage.close().expect("close");
}

#[test]
fn expired_lease_refuses_outcome_and_abort_and_retry_clamps_lease_to_dedup_window() {
    struct WindowBarrier {
        now_ms: u64,
        seen_dedup_until: Option<u64>,
        seen_deadline: u64,
    }

    impl FirstByteBarrier for WindowBarrier {
        fn allow_first_byte(&mut self, view: &AttemptView<'_>) -> Result<(), &'static str> {
            self.seen_dedup_until = view.dedup_until_ms;
            self.seen_deadline = view.deadline_ms;
            if let Some(until) = view.dedup_until_ms {
                if self.now_ms >= until {
                    return Err("dedup_expired");
                }
            }
            Ok(())
        }
    }

    let seeded = seed_events(
        "lease-dedup",
        &[
            ("task-exp-cns", 1),
            ("task-exp-rej", 1),
            ("task-exp-amb", 1),
            ("task-exp-abt", 1),
            ("task-cov-clamp", 1),
        ],
    );
    let cns = cfg_for(
        find_event(&seeded, "task-exp-cns", 1),
        "ecns",
        1_000,
        3,
        10_000,
    );
    let rej = cfg_for(
        find_event(&seeded, "task-exp-rej", 1),
        "erej",
        1_000,
        3,
        10_000,
    );
    let amb = cfg_for(
        find_event(&seeded, "task-exp-amb", 1),
        "eamb",
        1_000,
        3,
        10_000,
    );
    let abt = cfg_for(
        find_event(&seeded, "task-exp-abt", 1),
        "eabt",
        1_000,
        3,
        10_000,
    );
    let mut clamp = cfg_for(
        find_event(&seeded, "task-cov-clamp", 1),
        "clamp",
        1_000,
        3,
        10_000,
    );
    clamp.dedup_window_ms = 2_000;

    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());

    for cfg in [&cns, &rej, &amb, &abt, &clamp] {
        writer.submit(register_cmd(cfg, 1, 1_000), WorkClass::DeliveryAssign);
    }

    // Expired lease (now_ms >= 1_500) must refuse record_outcome_tx before recover_tx.
    for (cfg, executor, obs, check_at) in [
        (
            &cns,
            "exec-cns",
            SendObservation::ConfirmedNotSent {
                code: "not_sent",
                retry_after_ms: 10,
            },
            1_500u64,
        ),
        (
            &rej,
            "exec-rej",
            SendObservation::RejectedNoEffect {
                code: "permanent_error",
                retryable: false,
                retry_after_ms: 0,
            },
            2_000u64,
        ),
        (
            &amb,
            "exec-amb",
            SendObservation::Ambiguous { code: "late" },
            1_500u64,
        ),
    ] {
        let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
            mark_cmd(cfg, executor, 0, 1, 500, 1_000),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("mark for expired outcome");
        };
        let TestOutput::Outcome(decision) = writer.submit(
            outcome_cmd(cfg, 1, executor, obs, check_at),
            WorkClass::DeliveryAssign,
        ) else {
            panic!("expired outcome decision");
        };
        assert_eq!(decision, OutcomeDecision::Disputed("lease_expired"));
        let st = status_for(&writer, &cfg.event_id);
        assert_eq!(st.state, "in_flight");
        assert_eq!(st.reservation_state, "held");
        assert_eq!(st.current_attempt_state.as_deref(), Some("marked"));
    }

    // Expired lease (now_ms >= 1_500) must refuse abort_confirmed_not_sent_tx with NotSentProof.
    let TestOutput::Mark(AttemptDecision::Marked(abt_att)) = writer.submit(
        mark_cmd(&abt, "exec-abt", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("mark for expired abort");
    };
    let mut deny_barrier = TestBarrier {
        allow: false,
        reason: "revoked",
    };
    let FirstByteDelivery::Denied(proof) =
        deliver_marked_attempt(abt_att, &mut deny_barrier, |_| {
            panic!("transport must not run when barrier denies")
        })
    else {
        panic!("expected barrier denial");
    };
    let TestOutput::Abort(abort_decision) = writer.submit(
        TestCmd::Abort {
            method: abt.method.clone(),
            operation_key: abt.operation_key.clone(),
            proof,
            now_ms: 2_000,
        },
        WorkClass::Settlement,
    ) else {
        panic!("expired abort decision");
    };
    assert_eq!(
        abort_decision,
        super::AbortDecision::Refused("lease_expired")
    );
    let st_abt = status_for(&writer, &abt.event_id);
    assert_eq!(st_abt.state, "in_flight");
    assert_eq!(st_abt.reservation_state, "held");
    assert_eq!(st_abt.current_attempt_state.as_deref(), Some("marked"));

    // All four expired attempts remain recoverable with reservations still held.
    let TestOutput::Recovered(4) = writer.submit(
        TestCmd::Recover {
            now_ms: 2_000,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover expired four");
    };

    // First launch has dedup_until_ms == None; retry clamps lease_expires_ms <= dedup_until_ms.
    let TestOutput::Mark(AttemptDecision::Marked(clamp_att1)) = writer.submit(
        mark_cmd(&clamp, "exec-clamp-1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("clamp mark1");
    };
    let mut first_barrier = WindowBarrier {
        now_ms: 1_000,
        seen_dedup_until: Some(1),
        seen_deadline: 0,
    };
    let delivery1 = deliver_marked_attempt(clamp_att1, &mut first_barrier, |_| {
        SendObservation::Ambiguous { code: "ack_lost" }
    });
    assert!(matches!(delivery1, FirstByteDelivery::Observed(_)));
    assert_eq!(first_barrier.seen_dedup_until, None);
    assert_eq!(first_barrier.seen_deadline, 10_000);
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &clamp,
            1,
            "exec-clamp-1",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_010,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("clamp outcome1");
    };
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 3_000;
    }
    let TestOutput::Mark(AttemptDecision::Marked(clamp_att2)) = writer.submit(
        mark_cmd(&clamp, "exec-clamp-2", 1, 1, 500, 2_800),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("clamp mark2");
    };
    let mut delayed_barrier = WindowBarrier {
        now_ms: 3_050,
        seen_dedup_until: None,
        seen_deadline: 0,
    };
    let delivery2 = deliver_marked_attempt(clamp_att2, &mut delayed_barrier, |_| {
        panic!("delayed retry past dedup_until_ms must be denied by barrier")
    });
    assert!(matches!(delivery2, FirstByteDelivery::Denied(_)));
    assert_eq!(delayed_barrier.seen_dedup_until, Some(3_000));
    assert_eq!(delayed_barrier.seen_deadline, 10_000);
    // Lease expires strictly at dedup_until_ms (3_000), not 2_800 + 500 (3_300).
    let TestOutput::Recovered(0) = writer.submit(
        TestCmd::Recover {
            now_ms: 2_999,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover before dedup boundary");
    };
    let TestOutput::Recovered(1) = writer.submit(
        TestCmd::Recover {
            now_ms: 3_000,
            limit: 10,
        },
        WorkClass::DeliveryAssign,
    ) else {
        panic!("recover at dedup boundary");
    };
    let st_clamp = status_for(&writer, &clamp.event_id);
    assert_eq!(st_clamp.state, "unknown");
    assert_eq!(st_clamp.reservation_state, "held");
    assert_eq!(
        st_clamp.current_attempt_state.as_deref(),
        Some("maybe_sent")
    );
    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (95, 0, 0, 5));
    storage.close().expect("close");
}

#[test]
fn retry_rejected_no_effect_without_dedup_window_and_receipt_projection() {
    let seeded = seed_events(
        "rej-nodedup",
        &[("task-retry", 1), ("task-perm", 1), ("task-ambig-rej", 1)],
    );
    let mut retry_cfg = cfg_for(
        find_event(&seeded, "task-retry", 1),
        "rnd",
        1_000,
        3,
        30_000,
    );
    retry_cfg.dedup_window_ms = 0;
    let mut perm_cfg = cfg_for(find_event(&seeded, "task-perm", 1), "pnd", 1_000, 3, 30_000);
    perm_cfg.dedup_window_ms = 0;
    let mut ambig_cfg = cfg_for(
        find_event(&seeded, "task-ambig-rej", 1),
        "arnd",
        1_000,
        3,
        30_000,
    );
    ambig_cfg.dedup_window_ms = 2_000;

    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let recv_pid = ProfileId::new(format!("prof-recv-{}-rnd", seeded.pid.as_str())).unwrap();
    let recv_db = seeded.tmp.join("recv-rnd.db");
    let mut receiver = LocalReceiver::create(&recv_db, recv_pid, 1);
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts.clone());

    for cfg in [&retry_cfg, &perm_cfg, &ambig_cfg] {
        writer.submit(register_cmd(cfg, 1, 1_000), WorkClass::DeliveryAssign);
    }

    // Retryable RejectedNoEffect with dedup_window_ms = 0 and coverage disabled must retry.
    let TestOutput::Mark(AttemptDecision::Marked(retry_att1)) = writer.submit(
        mark_cmd(&retry_cfg, "exec-1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("retry mark1");
    };
    let mut barrier = TestBarrier {
        allow: true,
        reason: "revoked",
    };
    let _ = deliver_marked_attempt(retry_att1, &mut barrier, |view| {
        let _ = receiver
            .receive(
                view,
                1_000,
                retry_cfg.dedup_window_ms,
                ReceiverBehavior::TempReject { retry_after_ms: 50 },
            )
            .expect("temp reject");
        SendObservation::RejectedNoEffect {
            code: "temporary_error",
            retryable: true,
            retry_after_ms: 50,
        }
    });
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &retry_cfg,
            1,
            "exec-1",
            SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 50,
            },
            1_005,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("retry outcome1");
    };
    let retry_wait = status_for(&writer, &retry_cfg.event_id);
    assert_eq!(retry_wait.state, "retry_wait");
    assert_eq!(retry_wait.reservation_state, "held");
    assert!(retry_wait.next_attempt_ms >= 1_155);

    facts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .last_prior_outcome_ambiguous = None;
    let at = retry_wait.next_attempt_ms;
    let TestOutput::Mark(AttemptDecision::Marked(retry_att2)) = writer.submit(
        mark_cmd(&retry_cfg, "exec-2", 1, 1, 500, at),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("retry mark2 without coverage");
    };
    assert_eq!(retry_att2.view().dedup_until_ms, None);
    assert_eq!(
        facts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_prior_outcome_ambiguous,
        Some(false)
    );
    let mut captured: Option<AckData> = None;
    let _ = deliver_marked_attempt(retry_att2, &mut barrier, |view| {
        if let ReceiverOutcome::Applied(ack) = receiver
            .receive(
                view,
                at,
                retry_cfg.dedup_window_ms,
                ReceiverBehavior::Accept,
            )
            .expect("retry apply")
        {
            captured = Some(ack);
        }
        SendObservation::Ambiguous { code: "captured" }
    });
    let TestOutput::Ack(AckDecision::Settled) = writer.submit(
        ack_cmd(&retry_cfg, 2, "exec-2", &captured.expect("ack"), at),
        WorkClass::Settlement,
    ) else {
        panic!("settle retry");
    };
    let retry_done = status_for(&writer, &retry_cfg.event_id);
    assert_eq!(retry_done.state, "acknowledged");
    assert_eq!(retry_done.reservation_state, "settled");
    assert_eq!(retry_done.attempts_recorded, 2);

    // Permanent RejectedNoEffect must stay out of MaybeSent in get_receipt projection.
    let TestOutput::Mark(AttemptDecision::Marked(perm_att1)) = writer.submit(
        mark_cmd(&perm_cfg, "exec-p1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("perm mark1");
    };
    let _ = deliver_marked_attempt(perm_att1, &mut barrier, |view| {
        let _ = receiver
            .receive(
                view,
                1_000,
                perm_cfg.dedup_window_ms,
                ReceiverBehavior::PermReject,
            )
            .expect("perm reject");
        SendObservation::RejectedNoEffect {
            code: "permanent_error",
            retryable: false,
            retry_after_ms: 0,
        }
    });
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &perm_cfg,
            1,
            "exec-p1",
            SendObservation::RejectedNoEffect {
                code: "permanent_error",
                retryable: false,
                retry_after_ms: 0,
            },
            1_005,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("perm outcome1");
    };
    let perm_status = status_for(&writer, &perm_cfg.event_id);
    assert_eq!(perm_status.state, "blocked");
    assert_eq!(perm_status.reservation_state, "released");
    assert_eq!(
        perm_status.current_attempt_state.as_deref(),
        Some("rejected_no_effect")
    );

    // Prior ambiguous attempt followed by retryable RejectedNoEffect still requires coverage.
    let TestOutput::Mark(AttemptDecision::Marked(ambig_att1)) = writer.submit(
        mark_cmd(&ambig_cfg, "exec-a1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ambig mark1");
    };
    let _ = deliver_marked_attempt(ambig_att1, &mut barrier, |view| {
        let _ = receiver
            .receive(
                view,
                1_000,
                ambig_cfg.dedup_window_ms,
                ReceiverBehavior::Accept,
            )
            .expect("ambig apply");
        SendObservation::Ambiguous { code: "ack_lost" }
    });
    writer.submit(
        outcome_cmd(
            &ambig_cfg,
            1,
            "exec-a1",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_005,
        ),
        WorkClass::DeliveryAssign,
    );
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 2_000;
    }
    let TestOutput::Mark(AttemptDecision::Marked(ambig_att2)) = writer.submit(
        mark_cmd(&ambig_cfg, "exec-a2", 1, 1, 500, 1_050),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ambig mark2");
    };
    let _ = deliver_marked_attempt(ambig_att2, &mut barrier, |view| {
        let _ = receiver
            .receive(
                view,
                1_050,
                ambig_cfg.dedup_window_ms,
                ReceiverBehavior::TempReject { retry_after_ms: 10 },
            )
            .expect("ambig temp reject");
        SendObservation::RejectedNoEffect {
            code: "temporary_error",
            retryable: true,
            retry_after_ms: 10,
        }
    });
    writer.submit(
        outcome_cmd(
            &ambig_cfg,
            2,
            "exec-a2",
            SendObservation::RejectedNoEffect {
                code: "temporary_error",
                retryable: true,
                retry_after_ms: 10,
            },
            1_055,
        ),
        WorkClass::DeliveryAssign,
    );
    let ambig_wait = status_for(&writer, &ambig_cfg.event_id);
    assert_eq!(ambig_wait.state, "retry_wait");
    assert_eq!(ambig_wait.reservation_state, "held");
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = false;
        f.last_prior_outcome_ambiguous = None;
    }
    let TestOutput::Mark(ambig_refused) = writer.submit(
        mark_cmd(&ambig_cfg, "exec-a3", 2, 1, 500, ambig_wait.next_attempt_ms),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ambig mark3");
    };
    assert!(matches!(
        ambig_refused,
        AttemptDecision::Refused("coverage_missing")
    ));
    assert_eq!(
        facts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_prior_outcome_ambiguous,
        Some(true)
    );
    let ambig_status = status_for(&writer, &ambig_cfg.event_id);
    assert_eq!(ambig_status.state, "manual_reconcile");
    assert_eq!(ambig_status.reservation_state, "held");

    assert_eq!(receiver.counters(), (1, 2, 2, 5));
    receiver.close().expect("close receiver");
    writer.shutdown().expect("shutdown writer");

    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (98, 1, 1, 1));
    storage.close().expect("close sender before atomic");

    let storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    let atomic = AtomicProfile::start(storage, AdmissionGate::new(), WriterConfig::default())
        .expect("start atomic reader");
    for (id, cfg, expected) in [
        (1u64, &perm_cfg, DeliveryState::NotSent),
        (2u64, &ambig_cfg, DeliveryState::MaybeSent),
        (3u64, &retry_cfg, DeliveryState::Acked),
    ] {
        let ctx = TrustedContext::new(OWNER, seeded.pid.clone(), 1).expect("ctx");
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": guanxi_contract::rpc::OPERATION_GET_RECEIPT_METHOD,
            "params": {
                "method": cfg.method,
                "operation_key": cfg.operation_key,
            },
        })
        .to_string();
        let prepared = crate::storage::atomic::prepare_get_receipt_frame(frame.as_bytes(), ctx)
            .expect("prepare get_receipt");
        let outcome =
            atomic.get_operation_receipt(prepared, ok_result_byte_budget(Some(&RpcId::Number(id))));
        match outcome {
            crate::storage::atomic::AtomicOutcome::Committed { value, .. } => {
                assert_eq!(value.delivery_state, Some(expected));
            }
            _ => panic!("get_receipt failed for id={id}"),
        }
    }
    atomic.shutdown_drain().expect("shutdown atomic");
}

#[test]
fn inspect_events_surfaces_non_terminal_past_100_and_paginates() {
    let seeded = seed_events("inspect-page", &[("task-seed", 1)]);
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    let ctx = TrustedContext::new(OWNER, seeded.pid.clone(), 1).expect("ctx");
    storage
        .with_transaction(|tx| {
            for idx in 0..103u32 {
                let chain_id = format!("c-{idx:03}");
                let event_id = format!("ev-{chain_id}");
                let op_key = format!("op-{chain_id}");
                let (state, reservation_id, reservation_state) = match idx {
                    100 => ("unknown", SqlValue::Text(format!("rsv:{event_id}")), "held"),
                    101 => (
                        "manual_reconcile",
                        SqlValue::Text(format!("rsv:{event_id}")),
                        "held",
                    ),
                    102 => ("blocked", SqlValue::Null, "released"),
                    _ => ("acknowledged", SqlValue::Null, "settled"),
                };
                tx.execute(
                    "INSERT INTO dispatch_events (
                        owner_id, profile_id, method, operation_key, event_id, chain_id, chain_seq,
                        recipient, action_sha256, effect_key, billing_key, dedup_window_ms,
                        deadline_ms, max_attempts, base_backoff_ms, max_backoff_ms, reserve_units,
                        fencing_epoch, authority_revision, policy_revision, generation, state,
                        current_attempt, lease_owner, lease_epoch, lease_expires_ms,
                        reservation_id, reservation_state, last_error_code, retry_after_ms,
                        next_attempt_ms, created_ms, updated_ms
                     ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, 1, 'r', ?7, ?8, ?9, 0, 30000, 3, 100, 1000, 1,
                        1, 1, 1, 1, ?10, 0, NULL, NULL, NULL, ?11, ?12, '', 0, 0, 1000, 1000
                     );",
                    &[
                        SqlValue::Text(OWNER.to_owned()),
                        SqlValue::Text(seeded.pid.as_str().to_owned()),
                        SqlValue::Text(ATOMIC_METHOD_APPEND_JOURNAL.to_owned()),
                        SqlValue::Text(op_key),
                        SqlValue::Text(event_id),
                        SqlValue::Text(chain_id.clone()),
                        SqlValue::Blob(vec![0x42u8; 32]),
                        SqlValue::Text(format!("ef-{chain_id}")),
                        SqlValue::Text(format!("bk-{chain_id}")),
                        SqlValue::Text(state.to_owned()),
                        reservation_id,
                        SqlValue::Text(reservation_state.to_owned()),
                    ],
                )?;
            }

            let first_100 = inspect_events_tx(tx, &ctx, 100)?;
            assert_eq!(first_100.len(), 100);
            let leading: Vec<&str> = first_100[..3]
                .iter()
                .map(|event| event.chain_id.as_str())
                .collect();
            assert_eq!(leading, vec!["c-100", "c-101", "c-102"]);

            let nt_page1 = inspect_events_page_tx(tx, &ctx, EventFilter::NonTerminal, None, 2)?;
            let nt_ids1: Vec<&str> = nt_page1
                .iter()
                .map(|event| event.chain_id.as_str())
                .collect();
            assert_eq!(nt_ids1, vec!["c-100", "c-101"]);
            let nt_cursor = EventCursor {
                chain_id: nt_page1[1].chain_id.clone(),
                chain_seq: nt_page1[1].chain_seq,
                event_id: nt_page1[1].event_id.clone(),
            };
            let nt_page2 =
                inspect_events_page_tx(tx, &ctx, EventFilter::NonTerminal, Some(&nt_cursor), 2)?;
            let nt_ids2: Vec<&str> = nt_page2
                .iter()
                .map(|event| event.chain_id.as_str())
                .collect();
            assert_eq!(nt_ids2, vec!["c-102"]);
            let nt_end = EventCursor {
                chain_id: nt_page2[0].chain_id.clone(),
                chain_seq: nt_page2[0].chain_seq,
                event_id: nt_page2[0].event_id.clone(),
            };
            assert!(
                inspect_events_page_tx(tx, &ctx, EventFilter::NonTerminal, Some(&nt_end), 2)?
                    .is_empty()
            );

            let all_page1 = inspect_events_page_tx(tx, &ctx, EventFilter::All, None, 100)?;
            assert_eq!(all_page1.len(), 100);
            let all_cursor = EventCursor {
                chain_id: all_page1[99].chain_id.clone(),
                chain_seq: all_page1[99].chain_seq,
                event_id: all_page1[99].event_id.clone(),
            };
            let all_page2 =
                inspect_events_page_tx(tx, &ctx, EventFilter::All, Some(&all_cursor), 100)?;
            let all_ids2: Vec<&str> = all_page2
                .iter()
                .map(|event| event.chain_id.as_str())
                .collect();
            assert_eq!(all_ids2, vec!["c-100", "c-101", "c-102"]);

            let bad_cursor = EventCursor {
                chain_id: "c-000".to_owned(),
                chain_seq: 0,
                event_id: "ev-c-000".to_owned(),
            };
            assert!(matches!(
                inspect_events_page_tx(tx, &ctx, EventFilter::All, Some(&bad_cursor), 10),
                Err(StorageError::InvalidConfig("invalid diagnostics cursor"))
            ));
            Ok(())
        })
        .expect("inspect pagination tx");
    storage.close().expect("close");
}

#[test]
fn confirmed_not_sent_terminal_blocks_or_holds_for_reconcile() {
    let seeded = seed_events("cns-term", &[("task-cns-ex", 2), ("task-cns-amb", 1)]);
    let ex1 = cfg_for(
        find_event(&seeded, "task-cns-ex", 1),
        "ce",
        1_000,
        1,
        20_000,
    );
    let ex2 = cfg_for(
        find_event(&seeded, "task-cns-ex", 2),
        "ce",
        1_000,
        1,
        20_000,
    );
    let amb = cfg_for(
        find_event(&seeded, "task-cns-amb", 1),
        "ca",
        1_000,
        2,
        20_000,
    );
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    migrate(&mut storage).expect("migrate");
    init_test_ledger(&mut storage).expect("ledger");
    let facts = Arc::new(Mutex::new(Facts::new(&seeded.pid)));
    {
        let mut f = facts.lock().unwrap_or_else(|e| e.into_inner());
        f.coverage_enabled = true;
        f.coverage_until_ms = 9_000;
    }
    let writer = TestWriter::start(storage, seeded.pid.clone(), facts);
    for cfg in [&ex1, &ex2, &amb] {
        writer.submit(register_cmd(cfg, 1, 1_000), WorkClass::DeliveryAssign);
    }

    // max_attempts = 1 with no prior ambiguous attempt blocks and releases reservation.
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&ex1, "exec-ex1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ex1 mark");
    };
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &ex1,
            1,
            "exec-ex1",
            SendObservation::ConfirmedNotSent {
                code: "conn_refused",
                retry_after_ms: 50,
            },
            1_010,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ex1 outcome");
    };
    let st_ex1 = status_for(&writer, &ex1.event_id);
    assert_eq!(st_ex1.state, "blocked");
    assert_eq!(st_ex1.last_error_code, "attempts_exhausted");
    assert_eq!(st_ex1.reservation_state, "released");
    assert_eq!(st_ex1.retry_after_ms, 0);
    assert_eq!(st_ex1.next_attempt_ms, 0);
    assert_eq!(st_ex1.current_attempt_state.as_deref(), Some("cancelled"));
    let TestOutput::Mark(dep) = writer.submit(
        mark_cmd(&ex2, "exec-ex2", 0, 1, 500, 1_020),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("ex2 mark");
    };
    assert!(matches!(dep, AttemptDecision::Refused("chain_blocked")));

    // Prior ambiguous attempt moves to manual_reconcile with reservation held.
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&amb, "exec-a1", 0, 1, 500, 1_000),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb mark1");
    };
    writer.submit(
        outcome_cmd(
            &amb,
            1,
            "exec-a1",
            SendObservation::Ambiguous { code: "ack_lost" },
            1_010,
        ),
        WorkClass::DeliveryAssign,
    );
    let TestOutput::Mark(AttemptDecision::Marked(_)) = writer.submit(
        mark_cmd(&amb, "exec-a2", 1, 1, 500, 1_100),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb mark2");
    };
    let TestOutput::Outcome(OutcomeDecision::Recorded) = writer.submit(
        outcome_cmd(
            &amb,
            2,
            "exec-a2",
            SendObservation::ConfirmedNotSent {
                code: "conn_refused",
                retry_after_ms: 50,
            },
            1_110,
        ),
        WorkClass::DeliveryAssign,
    ) else {
        panic!("amb outcome2");
    };
    let st_amb = status_for(&writer, &amb.event_id);
    assert_eq!(st_amb.state, "manual_reconcile");
    assert_eq!(st_amb.last_error_code, "attempts_exhausted");
    assert_eq!(st_amb.reservation_state, "held");
    assert_eq!(st_amb.retry_after_ms, 0);
    assert_eq!(st_amb.next_attempt_ms, 0);
    assert_eq!(st_amb.current_attempt_state.as_deref(), Some("cancelled"));

    writer.shutdown().expect("shutdown");
    let mut storage = open_storage_key(&seeded.db, &seeded.pid, OpenMode::OpenExisting, KEY_BYTE);
    assert_eq!(ledger_summary(&mut storage), (99, 0, 0, 1));
    storage.close().expect("close");
}
