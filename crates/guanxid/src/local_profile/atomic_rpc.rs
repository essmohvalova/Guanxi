//! Opt-in Stage 2 (`#109`) integration of `storage::atomic` (`#102`) into `--local-test-profile`.
//!
//! Strictly gated behind bootstrap v2 (`atomic_enabled = true`) so Part 1 (v1 bootstrap and the
//! 10 existing Unix tests) stays completely isolated and unchanged. Handles raw NDJSON frames for
//! `task.create`, `task.append_journal`, `task.get_handoff`, and `operation.get_receipt` without
//! touching `guanxi-contract`, `rpc.rs`, external APIs, or `MockEngine`.

use std::io::Write;
use std::sync::Arc;

use guanxi_contract::parse_json_unique;
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, EgressZone, PolicyEffect, TaintLevel, TrustLevel,
};
use guanxi_contract::rpc::{
    RpcErrorCode, RpcId, RpcRequestId, JSONRPC_VERSION, MAX_FRAME_BYTES,
    OPERATION_GET_RECEIPT_METHOD,
};
use serde::Serialize;

use crate::authorization::{
    ActionFactsProvider, DecisionPolicyEvaluator, OwnerContext, TrustedActionFacts,
};
use crate::rpc::{encode_error_frame, BoundedVecWriter};
use crate::storage::atomic::{
    migrate, prepare_append_journal_frame, prepare_create_task_frame, prepare_get_handoff_frame,
    prepare_get_receipt_frame, set_authority_tx, verify_migrated_for_local_test, AtomicError,
    AtomicLimits, AtomicOutcome, AtomicProfile, LocalTestFault, TrustedContext,
    ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE, ATOMIC_METHOD_GET_HANDOFF,
};
use crate::storage::{
    AdmissionGate, CoalescePolicy, OpenMode, ProfileId, ProfileStorage, SourceId, WorkClass,
    WorkSpec, WriterConfig,
};

use super::imp::{
    build_evaluator_with_facts, fail, fixed_synthetic_envelope, is_forbidden_context_key,
    now_unix_ms, reject_protected_profile_tables, LocalPolicy, ProfileResult, SYNTHETIC_GRANT_ID,
    SYNTHETIC_PROJECT_ID,
};

const FLAG_ATOMIC_ENABLE: u8 = 0x01;
const FLAG_REVOKE_CREATE: u8 = 0x02;
const FLAG_REVOKE_APPEND: u8 = 0x04;
const FLAG_REVOKE_GET_HANDOFF: u8 = 0x08;
const ALLOWED_FLAGS_MASK: u8 =
    FLAG_ATOMIC_ENABLE | FLAG_REVOKE_CREATE | FLAG_REVOKE_APPEND | FLAG_REVOKE_GET_HANDOFF;

const ATOMIC_METHODS: &[&str] = &[
    ATOMIC_METHOD_CREATE,
    ATOMIC_METHOD_APPEND_JOURNAL,
    ATOMIC_METHOD_GET_HANDOFF,
    OPERATION_GET_RECEIPT_METHOD,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FaultTarget {
    None,
    Create,
    AppendJournal,
    GetHandoff,
    Any,
}

impl FaultTarget {
    fn from_byte(raw: u8) -> Result<Self, &'static str> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Create),
            2 => Ok(Self::AppendJournal),
            3 => Ok(Self::GetHandoff),
            4 => Ok(Self::Any),
            _ => Err("invalid bootstrap fault target"),
        }
    }

    fn matches(self, method: &str) -> bool {
        match self {
            Self::None => false,
            Self::Create => method == ATOMIC_METHOD_CREATE,
            Self::AppendJournal => method == ATOMIC_METHOD_APPEND_JOURNAL,
            Self::GetHandoff => method == ATOMIC_METHOD_GET_HANDOFF,
            Self::Any => ATOMIC_METHODS.contains(&method),
        }
    }

    fn storage_method(self) -> Option<&'static str> {
        match self {
            Self::Create => Some(ATOMIC_METHOD_CREATE),
            Self::AppendJournal => Some(ATOMIC_METHOD_APPEND_JOURNAL),
            Self::GetHandoff => Some(ATOMIC_METHOD_GET_HANDOFF),
            Self::Any | Self::None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FaultCode {
    None,
    ExitAfterReserve,
    ExitAfterTaskState,
    ExitAfterJournal,
    ExitAfterReceipt,
    ExitAfterMeta,
    DiskFullBeforeCommit,
    ExitAfterCommitBeforeReply,
    RevokeAuthorityBeforeTx,
    BumpTaskVersionBeforeTx,
    CedarFault,
}

impl FaultCode {
    fn from_byte(raw: u8) -> Result<Self, &'static str> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::ExitAfterReserve),
            2 => Ok(Self::ExitAfterTaskState),
            3 => Ok(Self::ExitAfterJournal),
            4 => Ok(Self::ExitAfterReceipt),
            5 => Ok(Self::ExitAfterMeta),
            6 => Ok(Self::DiskFullBeforeCommit),
            7 => Ok(Self::ExitAfterCommitBeforeReply),
            8 => Ok(Self::RevokeAuthorityBeforeTx),
            9 => Ok(Self::BumpTaskVersionBeforeTx),
            10 => Ok(Self::CedarFault),
            _ => Err("invalid bootstrap fault code"),
        }
    }

    fn to_storage_fault(self) -> LocalTestFault {
        match self {
            Self::ExitAfterReserve => LocalTestFault::ExitAfterReserve,
            Self::ExitAfterTaskState => LocalTestFault::ExitAfterTaskState,
            Self::ExitAfterJournal => LocalTestFault::ExitAfterJournal,
            Self::ExitAfterReceipt => LocalTestFault::ExitAfterReceipt,
            Self::ExitAfterMeta => LocalTestFault::ExitAfterMeta,
            Self::DiskFullBeforeCommit => LocalTestFault::DiskFullBeforeCommit,
            Self::None
            | Self::ExitAfterCommitBeforeReply
            | Self::RevokeAuthorityBeforeTx
            | Self::BumpTaskVersionBeforeTx
            | Self::CedarFault => LocalTestFault::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AtomicBootstrapOptions {
    pub(super) enabled: bool,
    pub(super) revoke_create: bool,
    pub(super) revoke_append: bool,
    pub(super) revoke_get_handoff: bool,
    pub(super) fault_target: FaultTarget,
    pub(super) fault_code: FaultCode,
}

impl AtomicBootstrapOptions {
    pub(super) const fn disabled() -> Self {
        Self {
            enabled: false,
            revoke_create: false,
            revoke_append: false,
            revoke_get_handoff: false,
            fault_target: FaultTarget::None,
            fault_code: FaultCode::None,
        }
    }
}

pub(super) fn parse_bootstrap_v2_tail(tail: &[u8]) -> Result<AtomicBootstrapOptions, &'static str> {
    if tail.len() != 3 {
        return Err("invalid bootstrap v2 options length");
    }
    let flags = tail[0];
    if (flags & !ALLOWED_FLAGS_MASK) != 0 {
        return Err("invalid bootstrap v2 authority flags");
    }
    let fault_target = FaultTarget::from_byte(tail[1])?;
    let fault_code = FaultCode::from_byte(tail[2])?;
    let enabled = (flags & FLAG_ATOMIC_ENABLE) != 0;
    if !enabled
        && (flags != 0 || fault_target != FaultTarget::None || fault_code != FaultCode::None)
    {
        return Err("bootstrap v2 flags and faults require atomic opt-in");
    }
    if (fault_target == FaultTarget::None) != (fault_code == FaultCode::None) {
        return Err("bootstrap v2 fault target and fault code must both be set or zero");
    }
    if fault_code == FaultCode::BumpTaskVersionBeforeTx
        && !matches!(fault_target, FaultTarget::AppendJournal | FaultTarget::Any)
    {
        return Err("bump-version fault requires append_journal or any target");
    }
    if fault_code == FaultCode::ExitAfterCommitBeforeReply
        && !matches!(
            fault_target,
            FaultTarget::Create | FaultTarget::AppendJournal | FaultTarget::Any
        )
    {
        return Err("post-commit exit fault requires mutating target");
    }
    if matches!(
        fault_code,
        FaultCode::ExitAfterReserve | FaultCode::ExitAfterJournal
    ) && !matches!(fault_target, FaultTarget::AppendJournal | FaultTarget::Any)
    {
        return Err("append-specific fault requires append_journal or any target");
    }
    Ok(AtomicBootstrapOptions {
        enabled,
        revoke_create: (flags & FLAG_REVOKE_CREATE) != 0,
        revoke_append: (flags & FLAG_REVOKE_APPEND) != 0,
        revoke_get_handoff: (flags & FLAG_REVOKE_GET_HANDOFF) != 0,
        fault_target,
        fault_code,
    })
}

struct AtomicFactsProvider {
    fault_missing_taint: bool,
}

impl ActionFactsProvider for AtomicFactsProvider {
    fn resolve_facts(&self, envelope: &ActionEnvelope) -> Option<TrustedActionFacts> {
        if *envelope != fixed_synthetic_envelope() {
            return None;
        }
        Some(TrustedActionFacts {
            trusted_grant_id: Some(SYNTHETIC_GRANT_ID.to_owned()),
            trusted_action_class: Some(ActionClass::BrowserInput),
            trusted_required_trust: Some(TrustLevel::L2),
            trusted_egress_zone: Some(EgressZone::ZeroEgress),
            trusted_taint_level: Some(TaintLevel::CleanUserIntent),
            taint_fact_present: !self.fault_missing_taint,
            ..TrustedActionFacts::default()
        })
    }
}

pub(super) struct AtomicSession {
    profile: AtomicProfile,
    trusted_ctx: Option<TrustedContext>,
    evaluator: Option<DecisionPolicyEvaluator>,
    fault_evaluator: Option<DecisionPolicyEvaluator>,
    options: AtomicBootstrapOptions,
    pre_tx_fault_fired: bool,
}

impl AtomicSession {
    pub(super) fn start(
        mut storage: ProfileStorage,
        mode: OpenMode,
        policy: &LocalPolicy,
        subject: Option<&str>,
        profile_id: &ProfileId,
        options: AtomicBootstrapOptions,
    ) -> ProfileResult<Self> {
        match mode {
            OpenMode::CreateNew => {
                migrate(&mut storage, AtomicLimits::default())
                    .map_err(|err| fail(format!("failed to migrate local atomic schema: {err}")))?;
            }
            OpenMode::OpenExisting => {
                reject_protected_profile_tables(&mut storage)?;
                verify_migrated_for_local_test(&mut storage)
                    .map_err(|err| fail(format!("local atomic schema check failed: {err}")))?;
            }
        }
        let trusted_ctx = if let Some(subject_id) = subject {
            let ctx = TrustedContext::new(subject_id, profile_id.clone(), 1)
                .map_err(|err| fail(format!("invalid local test trusted context: {err}")))?;
            apply_bootstrap_authority(&mut storage, mode, &ctx, options)?;
            Some(ctx)
        } else {
            None
        };
        let storage_fault = options.fault_code.to_storage_fault();
        let storage_fault_method = if storage_fault == LocalTestFault::None {
            None
        } else {
            options.fault_target.storage_method()
        };
        let profile = AtomicProfile::start_for_local_test(
            storage,
            AdmissionGate::new(),
            WriterConfig::default(),
            storage_fault,
            storage_fault_method,
        )
        .map_err(|err| fail(format!("failed to start local atomic writer: {err}")))?;

        let (evaluator, fault_evaluator) = match subject {
            Some(subject_id) => {
                let owner = OwnerContext {
                    user_id: subject_id.to_owned(),
                    profile_id: profile_id.as_str().to_owned(),
                    project_id: Some(SYNTHETIC_PROJECT_ID.to_owned()),
                    membership_revision: 1,
                    peer_id: None,
                    is_owner_local: true,
                };
                let ok_eval = build_evaluator_with_facts(
                    Arc::clone(&policy.authorizer),
                    &owner,
                    Arc::new(AtomicFactsProvider {
                        fault_missing_taint: false,
                    }),
                );
                let fault_eval = build_evaluator_with_facts(
                    Arc::clone(&policy.authorizer),
                    &owner,
                    Arc::new(AtomicFactsProvider {
                        fault_missing_taint: true,
                    }),
                );
                (Some(ok_eval), Some(fault_eval))
            }
            None => (None, None),
        };
        Ok(Self {
            profile,
            trusted_ctx,
            evaluator,
            fault_evaluator,
            options,
            pre_tx_fault_fired: false,
        })
    }

    pub(super) fn shutdown_drain(self) -> ProfileResult<()> {
        self.profile
            .shutdown_drain()
            .map_err(|err| fail(format!("failed to close local atomic profile: {err}")))
    }

    fn check_cedar(&self, method: &str) -> Result<(), &'static str> {
        let use_fault = self.options.fault_code == FaultCode::CedarFault
            && self.options.fault_target.matches(method);
        let evaluator = if use_fault {
            self.fault_evaluator.as_ref()
        } else {
            self.evaluator.as_ref()
        };
        let Some(evaluator) = evaluator else {
            log_atomic_event(method, "no_confirmed_subject");
            return Err("no confirmed local test subject");
        };
        let eval = evaluator.evaluate_action(&fixed_synthetic_envelope());
        if eval.outcome.allow_execution && eval.decision.effect == PolicyEffect::Allow {
            return Ok(());
        }
        let reason = if eval.outcome.error_class.is_some() {
            "cedar_evaluation_fault"
        } else {
            "cedar_denied"
        };
        log_atomic_event(method, reason);
        Err("policy denied")
    }

    fn maybe_run_pre_tx_fault(
        &mut self,
        ctx: &TrustedContext,
        method: &'static str,
        task_id: Option<&guanxi_contract::task_handoff::TaskId>,
    ) {
        if self.pre_tx_fault_fired || !self.options.fault_target.matches(method) {
            return;
        }
        match self.options.fault_code {
            FaultCode::RevokeAuthorityBeforeTx => {
                self.pre_tx_fault_fired = true;
                let _ = self
                    .profile
                    .revoke_authority_for_local_test(ctx.clone(), method);
            }
            FaultCode::BumpTaskVersionBeforeTx => {
                if let Some(tid) = task_id {
                    self.pre_tx_fault_fired = true;
                    let _ = self
                        .profile
                        .bump_task_version_for_local_test(ctx.clone(), tid.clone());
                }
            }
            _ => {}
        }
    }

    fn maybe_exit_after_commit(&self, method: &str) {
        if self.options.fault_code == FaultCode::ExitAfterCommitBeforeReply
            && self.options.fault_target.matches(method)
        {
            std::process::exit(86);
        }
    }
}

fn apply_bootstrap_authority(
    storage: &mut ProfileStorage,
    mode: OpenMode,
    ctx: &TrustedContext,
    options: AtomicBootstrapOptions,
) -> ProfileResult<()> {
    let entries = [
        (ATOMIC_METHOD_CREATE, options.revoke_create),
        (ATOMIC_METHOD_APPEND_JOURNAL, options.revoke_append),
        (ATOMIC_METHOD_GET_HANDOFF, options.revoke_get_handoff),
    ];
    storage
        .with_transaction(|tx| {
            for (method, revoked) in entries {
                match mode {
                    OpenMode::CreateNew => {
                        set_authority_tx(
                            tx,
                            ctx.owner_id(),
                            ctx.profile_id(),
                            method,
                            ctx.authority_revision(),
                            revoked,
                        )?;
                    }
                    OpenMode::OpenExisting => {
                        // Never grant or reopen revoked authority on OpenExisting.
                        if revoked {
                            set_authority_tx(
                                tx,
                                ctx.owner_id(),
                                ctx.profile_id(),
                                method,
                                ctx.authority_revision(),
                                true,
                            )?;
                        }
                    }
                }
            }
            Ok(())
        })
        .map_err(|err| {
            fail(format!(
                "failed to initialize local atomic authority: {err}"
            ))
        })
}

/// Returns the static method name when `raw_frame` is a unique-key JSON object targeting one of
/// the Stage 2 atomic methods; otherwise returns `None` so Part 1's dispatcher handles it.
pub(super) fn classify_atomic_frame(raw_frame: &[u8]) -> Option<&'static str> {
    let line = strip_crlf(raw_frame);
    let text = std::str::from_utf8(line).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    let value = parse_json_unique(text).ok()?;
    let method = value.as_object()?.get("method")?.as_str()?;
    match method {
        ATOMIC_METHOD_CREATE => Some(ATOMIC_METHOD_CREATE),
        ATOMIC_METHOD_APPEND_JOURNAL => Some(ATOMIC_METHOD_APPEND_JOURNAL),
        ATOMIC_METHOD_GET_HANDOFF => Some(ATOMIC_METHOD_GET_HANDOFF),
        OPERATION_GET_RECEIPT_METHOD => Some(OPERATION_GET_RECEIPT_METHOD),
        _ => None,
    }
}

pub(super) fn handle_atomic_frame(
    session: &mut AtomicSession,
    method: &'static str,
    raw_frame: &[u8],
) -> Option<Vec<u8>> {
    let line = strip_crlf(raw_frame);
    let text = match std::str::from_utf8(line) {
        Ok(s) => s,
        Err(_) => {
            return Some(encode_error_frame(
                None,
                RpcErrorCode::PARSE_ERROR,
                "invalid UTF-8 sequence in JSON-RPC frame".to_owned(),
                None,
            ));
        }
    };
    let value = match parse_json_unique(text) {
        Ok(v) => v,
        Err(_) => {
            return Some(encode_error_frame(
                None,
                RpcErrorCode::PARSE_ERROR,
                "JSON parse error".to_owned(),
                None,
            ));
        }
    };
    let serde_json::Value::Object(map) = value else {
        return Some(encode_error_frame(
            None,
            RpcErrorCode::INVALID_REQUEST,
            "JSON-RPC request must be a JSON object".to_owned(),
            None,
        ));
    };
    let req_id = match map.get("id") {
        None => RpcRequestId::Missing,
        Some(serde_json::Value::Null) => RpcRequestId::Null,
        Some(serde_json::Value::String(s)) => RpcRequestId::Value(RpcId::String(s.clone())),
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(u) => RpcRequestId::Value(RpcId::Number(u)),
            None => {
                return Some(encode_error_frame(
                    None,
                    RpcErrorCode::INVALID_REQUEST,
                    "invalid JSON-RPC id".to_owned(),
                    None,
                ));
            }
        },
        Some(_) => {
            return Some(encode_error_frame(
                None,
                RpcErrorCode::INVALID_REQUEST,
                "invalid JSON-RPC id".to_owned(),
                None,
            ));
        }
    };
    let resp_id = req_id.as_response_id();
    if map.get("jsonrpc").and_then(|v| v.as_str()) != Some(JSONRPC_VERSION) {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_REQUEST,
            "invalid or missing jsonrpc field".to_owned(),
            None,
        ));
    }
    let allowed_top_level: &[&str] = match method {
        ATOMIC_METHOD_CREATE | ATOMIC_METHOD_APPEND_JOURNAL => &[
            "jsonrpc",
            "id",
            "method",
            "params",
            "operation_key",
            "params_schema_version",
        ],
        _ => &["jsonrpc", "id", "method", "params"],
    };
    if map
        .keys()
        .any(|key| !allowed_top_level.contains(&key.as_str()))
    {
        log_atomic_event(method, "forbidden_top_level_field");
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_REQUEST,
            "unsupported top-level request field".to_owned(),
            None,
        ));
    }
    if req_id.is_missing() {
        return None;
    }
    let params = match map.get("params") {
        Some(value @ serde_json::Value::Object(_)) => value,
        Some(
            serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_),
        ) => {
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INVALID_REQUEST,
                "params must be a JSON object".to_owned(),
                None,
            ));
        }
        _ => {
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INVALID_PARAMS,
                "params must be a JSON object".to_owned(),
                None,
            ));
        }
    };
    if let Err(reason) = reject_atomic_forbidden_fields(method, params) {
        log_atomic_event(method, "forbidden_override_field");
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            reason.to_owned(),
            None,
        ));
    }
    let Some(ctx) = session.trusted_ctx.clone() else {
        log_atomic_event(method, "no_confirmed_subject");
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };
    if let Err(msg) = session.check_cedar(method) {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            msg.to_owned(),
            None,
        ));
    }

    let frame_budget = crate::rpc::ok_result_byte_budget(resp_id.as_ref());
    match method {
        ATOMIC_METHOD_CREATE => {
            let created_ms = u64::try_from(now_unix_ms().max(0)).unwrap_or(0);
            let prepared = match prepare_create_task_frame(line, ctx.clone(), created_ms) {
                Ok(p) => p,
                Err(err) => return Some(atomic_error_frame(method, resp_id, err)),
            };
            let spec = match peer_work_spec(&ctx, prepared.operation_key()) {
                Ok(s) => s,
                Err(err) => return Some(atomic_error_frame(method, resp_id, err)),
            };
            session.maybe_run_pre_tx_fault(&ctx, ATOMIC_METHOD_CREATE, None);
            match session
                .profile
                .submit_create_task(spec, prepared, frame_budget)
            {
                AtomicOutcome::Committed { value, .. } => {
                    session.maybe_exit_after_commit(ATOMIC_METHOD_CREATE);
                    Some(encode_ok_value(resp_id, &value))
                }
                AtomicOutcome::Refused { error, .. } => {
                    Some(atomic_error_frame(method, resp_id, error))
                }
                AtomicOutcome::Uncertain { .. } => {
                    log_atomic_event(method, "uncertain_outcome");
                    Some(encode_error_frame(
                        resp_id,
                        RpcErrorCode::INTERNAL_ERROR,
                        "operation outcome uncertain".to_owned(),
                        None,
                    ))
                }
            }
        }
        ATOMIC_METHOD_APPEND_JOURNAL => {
            let prepared = match prepare_append_journal_frame(line, ctx.clone()) {
                Ok(p) => p,
                Err(err) => return Some(atomic_error_frame(method, resp_id, err)),
            };
            let spec = match peer_work_spec(&ctx, prepared.operation_key()) {
                Ok(s) => s,
                Err(err) => return Some(atomic_error_frame(method, resp_id, err)),
            };
            let task_id = prepared.task_id().clone();
            session.maybe_run_pre_tx_fault(&ctx, ATOMIC_METHOD_APPEND_JOURNAL, Some(&task_id));
            match session
                .profile
                .submit_append_journal(spec, prepared, frame_budget)
            {
                AtomicOutcome::Committed { value, .. } => {
                    session.maybe_exit_after_commit(ATOMIC_METHOD_APPEND_JOURNAL);
                    Some(encode_ok_value(resp_id, &value))
                }
                AtomicOutcome::Refused { error, .. } => {
                    Some(atomic_error_frame(method, resp_id, error))
                }
                AtomicOutcome::Uncertain { .. } => {
                    log_atomic_event(method, "uncertain_outcome");
                    Some(encode_error_frame(
                        resp_id,
                        RpcErrorCode::INTERNAL_ERROR,
                        "operation outcome uncertain".to_owned(),
                        None,
                    ))
                }
            }
        }
        ATOMIC_METHOD_GET_HANDOFF => {
            let prepared = match prepare_get_handoff_frame(line, ctx.clone()) {
                Ok(p) => p,
                Err(err) => return Some(atomic_error_frame(method, resp_id, err)),
            };
            session.maybe_run_pre_tx_fault(&ctx, ATOMIC_METHOD_GET_HANDOFF, None);
            match session.profile.get_handoff(prepared, frame_budget) {
                AtomicOutcome::Committed { value, .. } => Some(encode_ok_value(resp_id, &value)),
                AtomicOutcome::Refused { error, .. } => {
                    Some(atomic_error_frame(method, resp_id, error))
                }
                AtomicOutcome::Uncertain { .. } => {
                    log_atomic_event(method, "uncertain_outcome");
                    Some(encode_error_frame(
                        resp_id,
                        RpcErrorCode::INTERNAL_ERROR,
                        "operation outcome uncertain".to_owned(),
                        None,
                    ))
                }
            }
        }
        OPERATION_GET_RECEIPT_METHOD => {
            let prepared = match prepare_get_receipt_frame(line, ctx) {
                Ok(p) => p,
                Err(err) => return Some(atomic_error_frame(method, resp_id, err)),
            };
            match session
                .profile
                .get_operation_receipt(prepared, frame_budget)
            {
                AtomicOutcome::Committed { value, .. } => Some(encode_ok_value(resp_id, &value)),
                AtomicOutcome::Refused { error, .. } => {
                    Some(atomic_error_frame(method, resp_id, error))
                }
                AtomicOutcome::Uncertain { .. } => {
                    log_atomic_event(method, "uncertain_outcome");
                    Some(encode_error_frame(
                        resp_id,
                        RpcErrorCode::INTERNAL_ERROR,
                        "operation outcome uncertain".to_owned(),
                        None,
                    ))
                }
            }
        }
        _ => Some(encode_error_frame(
            resp_id,
            RpcErrorCode::METHOD_NOT_FOUND,
            "method not found".to_owned(),
            None,
        )),
    }
}

fn peer_work_spec(
    ctx: &TrustedContext,
    operation_key: &crate::storage::OperationKey,
) -> Result<WorkSpec, AtomicError> {
    let source_id = SourceId::peer(ctx.owner_id()).map_err(AtomicError::Queue)?;
    Ok(WorkSpec {
        profile_id: ctx.profile_id().clone(),
        source_id,
        work_class: WorkClass::NewCommand,
        operation_key: operation_key.clone(),
        ordering_key: None,
        coalesce: CoalescePolicy::None,
        deadline: None,
        extra_buffer_bytes: 0,
    })
}

fn reject_atomic_forbidden_fields(
    method: &str,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let lower = key.to_ascii_lowercase();
                let is_create_only_override = method == ATOMIC_METHOD_CREATE
                    && matches!(lower.as_str(), "fencing_epoch" | "state");
                let is_always_override = is_forbidden_context_key(key)
                    || matches!(
                        lower.as_str(),
                        "authority_revision" | "revoked" | "deliver_events" | "object_version"
                    );
                if is_always_override || is_create_only_override {
                    return Err("profile, epoch, or authority override field is not permitted");
                }
                reject_atomic_forbidden_fields(method, nested)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                reject_atomic_forbidden_fields(method, item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn atomic_error_frame(method: &str, id: Option<RpcId>, error: AtomicError) -> Vec<u8> {
    let tag = match &error {
        AtomicError::PolicyDenied => "policy_denied",
        AtomicError::ProfileMismatch => "profile_mismatch",
        AtomicError::InvalidParams(_) => "invalid_params",
        AtomicError::NotFound => "not_found",
        AtomicError::ReceiptNotFound => "receipt_not_found",
        AtomicError::FencingConflict => "fencing_conflict",
        AtomicError::IdempotencyConflict => "idempotency_conflict",
        AtomicError::CapacityLimitExceeded(_) => "capacity_limit_exceeded",
        AtomicError::Queue(_) => "queue_rejected",
        AtomicError::Cancelled(_) => "cancelled",
        AtomicError::Storage(_) => "storage_error",
    };
    log_atomic_event(method, tag);
    let port_err = error.port_error();
    encode_error_frame(id, port_err.code, port_err.message, port_err.data)
}

fn encode_ok_value<T: Serialize>(id: Option<RpcId>, value: &T) -> Vec<u8> {
    let mut writer = BoundedVecWriter::new(MAX_FRAME_BYTES);
    let ok = writer.write_all(br#"{"jsonrpc":""#).is_ok()
        && writer.write_all(JSONRPC_VERSION.as_bytes()).is_ok()
        && writer.write_all(br#"","id":"#).is_ok()
        && serde_json::to_writer(&mut writer, &id).is_ok()
        && writer.write_all(br#","result":"#).is_ok()
        && serde_json::to_writer(&mut writer, value).is_ok()
        && writer.write_all(b"}\n").is_ok();
    if ok {
        writer.into_vec()
    } else {
        encode_error_frame(
            id,
            RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
            "response exceeds MAX_FRAME_BYTES".to_owned(),
            None,
        )
    }
}

fn strip_crlf(raw: &[u8]) -> &[u8] {
    let without_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn log_atomic_event(method: &str, reason: &str) {
    let line = serde_json::json!({
        "event": "atomic_denied",
        "method": method,
        "reason": reason,
    });
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}
